# SPDX-License-Identifier: Apache-2.0
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from qauth.audit import Actor, AuditWriter, Events, redact
from qauth.config import RequestContext
from qauth.crypto import KeyedHasher
from qauth.models import AuditLog

SECRET = "a" * 32


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2030, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


def writer(clock: Clock | None = None) -> AuditWriter:
    return AuditWriter("qplan", KeyedHasher(SECRET), clock or Clock())


def test_redact_removes_credentials_recursively() -> None:
    out = redact(
        {
            "password": "hunter2",
            "new_password": "x",
            "refresh_token": "t",
            "totp_code": "123456",
            "Authorization": "Bearer abc",
            "api_key": "k",
            "ok": "fine",
            "nested": {"secret": "s", "keep": 1, "list": [{"token": "t", "n": 2}]},
            "obj": object,
        }
    )
    assert out["password"] == out["new_password"] == out["refresh_token"] == "[redacted]"
    assert out["totp_code"] == out["Authorization"] == out["api_key"] == "[redacted]"
    assert out["ok"] == "fine"
    assert out["nested"] == {
        "secret": "[redacted]",
        "keep": 1,
        "list": [{"token": "[redacted]", "n": 2}],
    }
    assert isinstance(out["obj"], str)


async def test_row_is_written_with_all_fields(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    w = writer()
    async with session_factory() as s:
        w.write(
            s,
            Events.SIGN_IN,
            actor=Actor("user", "u1", "ann@example.com"),
            ctx=RequestContext(ip="10.0.0.1", user_agent="UA", request_id="r1"),
            target_type="session",
            target_id="s1",
            scope_type="workspace",
            scope_id="w1",
            details={"method": "password"},
        )
        await s.commit()
        row = (await s.execute(select(AuditLog))).scalar_one()
    assert (row.event, row.outcome, row.product) == ("auth.sign_in", "success", "qplan")
    assert (row.actor_type, row.actor_id, row.actor_email) == ("user", "u1", "ann@example.com")
    assert (row.ip, row.user_agent, row.request_id) == ("10.0.0.1", "UA", "r1")
    assert (row.target_id, row.scope_id, row.details) == ("s1", "w1", {"method": "password"})


async def test_rollback_removes_the_audit_row(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    async with session_factory() as s:
        writer().write(s, Events.PASSWORD_CHANGED)
        await s.rollback()
        assert (await s.execute(select(func.count()).select_from(AuditLog))).scalar_one() == 0


async def test_failed_login_identifier_is_only_a_keyed_hash(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    async with session_factory() as s:
        writer().write(
            s,
            Events.SIGN_IN_FAILED,
            outcome="failure",
            identifier="Victim@Example.com",
            details={"password": "guess"},
        )
        await s.commit()
        row = (await s.execute(select(AuditLog))).scalar_one()
    text = str(row.details)
    assert "victim" not in text.lower() and "guess" not in text
    assert row.details["identifier_hash"] == KeyedHasher(SECRET).hash("victim@example.com")


async def test_oversized_details_and_long_fields_are_bounded(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    async with session_factory() as s:
        writer().write(
            s,
            Events.SIGN_IN,
            details={"blob": "x" * 10000},
            ctx=RequestContext(ip="i" * 200, user_agent="u" * 900, request_id="r" * 200),
        )
        await s.commit()
        row = (await s.execute(select(AuditLog))).scalar_one()
    assert row.details == {"blob": "x" * 300 + "…", "truncated": True}
    assert len(row.ip) == 64 and len(row.user_agent) == 400 and len(row.request_id) == 64


async def test_oversize_details_keep_the_evidence_and_the_impersonator(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    import uuid

    from qauth.principal import Principal

    admin_id = uuid.uuid4()
    acting = Principal(
        kind="user", user_id=uuid.uuid4(), email="ann@example.com", impersonator_id=admin_id
    )
    async with session_factory() as s:
        writer().write(
            s,
            Events.SIGN_IN_FAILED,
            actor=Actor.of(acting),
            details={f"k{i}": "y" * 250 for i in range(60)},  # too big even when each is cut
            identifier="victim@example.com",
        )
        await s.commit()
        row = (await s.execute(select(AuditLog))).scalar_one()
    assert row.details["truncated"] is True
    assert row.details["identifier_hash"] == KeyedHasher(SECRET).hash("victim@example.com")
    assert row.details["impersonator_id"] == str(admin_id)  # SEC-062 and SEC-067
    assert row.actor_id == str(acting.user_id)


async def test_query_filters_and_paging(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    clock = Clock()
    w = writer(clock)
    async with session_factory() as s:
        for i in range(5):
            clock.now += timedelta(hours=1)
            w.write(s, Events.SIGN_IN, actor=Actor("user", f"u{i % 2}"), target_id=str(i))
        w.write(s, Events.LOCKOUT, outcome="failure", actor=Actor("user", "u0"))
        await s.commit()

        everything = await w.query(s)
        assert len(everything) == 6 and everything[0].event == Events.LOCKOUT  # newest first
        assert len(await w.query(s, event=Events.SIGN_IN)) == 5
        assert len(await w.query(s, outcome="failure")) == 1
        assert len(await w.query(s, actor_id="u0")) == 4
        assert len(await w.query(s, target_id="3")) == 1
        since = datetime(2030, 1, 1, 3, tzinfo=UTC)
        assert len(await w.query(s, since=since, event=Events.SIGN_IN)) == 3
        assert len(await w.query(s, until=since, event=Events.SIGN_IN)) == 2

        page1 = await w.query(s, limit=4)
        page2 = await w.query(s, limit=4, before_id=page1[-1].id)
        assert len(page1) == 4 and len(page2) == 2
        assert {r.id for r in page1}.isdisjoint({r.id for r in page2})
        assert len(await w.query(s, limit=0)) == 1  # limit is clamped to at least one


async def test_purge_deletes_only_rows_past_retention(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    clock = Clock()
    w = writer(clock)
    async with session_factory() as s:
        w.write(s, Events.SIGN_IN, target_id="old")
        clock.now += timedelta(days=400)
        w.write(s, Events.SIGN_IN, target_id="new")
        await s.commit()
        assert await w.purge(s, 365) == 1
        (left,) = await w.query(s)
    assert left.target_id == "new"


def test_redact_catches_more_key_names_and_credential_looking_values() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
    out = redact(
        {
            "otp": "1",
            "jti": "j",
            "sig": "s",
            "signature": "x",
            "note": f"got {jwt} here",
            "h": "Bearer abcdefghij",
        }
    )
    assert out["otp"] == out["jti"] == out["sig"] == out["signature"] == "[redacted]"
    assert jwt not in out["note"] and "abcdefghij" not in out["h"]
    assert redact({"design": "kept", "signup": "kept"}) == {"design": "kept", "signup": "kept"}


def test_every_audit_field_is_cut_to_its_column() -> None:
    class Sink:
        def add(self, row: AuditLog) -> None:
            self.row = row

    s = Sink()
    long = "x" * 5000
    row = writer().write(  # type: ignore[arg-type]
        s,
        "e" * 100,
        actor=Actor("user", long, long),
        target_type=long,
        target_id=long,
        scope_type=long,
        scope_id=long,
    )
    for column in AuditLog.__table__.columns:
        value = getattr(row, column.name, None)
        if isinstance(value, str) and hasattr(column.type, "length"):
            assert len(value) <= column.type.length, column.name
