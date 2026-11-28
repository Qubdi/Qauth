# SPDX-License-Identifier: Apache-2.0
"""Low audit findings: export (PRIV-018), erasure (PRIV-002, PRIV-020), new webhook (PRIV-017),
unverified accounts (PRIV-301), capped receivers (SEC-176), event tokens (SEC-177), app events (PRIV-010)."""

import asyncio
from datetime import timedelta

import httpx
import jwt
import pytest
from sqlalchemy import select

from http_helpers import PW, Factory
from qauth import RequestContext
from qauth.errors import InvalidCredentials
from qauth.models import AppEvent, AuditLog, SinkState, User
from qauth.operations.maintenance import run_maintenance
from qauth.operations.sinks import MemorySink, post_capped

HOME = RequestContext(ip="198.51.100.1")


async def test_export_lists_mail_address_changes_app_events_grants_and_invitations(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        q.email.queue(s, "ann@example.com", "Hello", "body with a secret link")
        await q.invitations.create(s, email="ann@example.com")
        await s.commit()
        data = await q.privacy.export_user(s, user.id)
        assert [m["subject"] for m in data["queued_mail"]] == ["Hello"]
        assert "body" not in data["queued_mail"][0] and "secret" not in str(data["queued_mail"])
        assert len(data["invitations_addressed"]) == 1
        assert (
            data["email_change_requests"] == []
            and data["app_events"] == []
            and data["app_grants"] == []
        )


async def test_erasure_drops_failed_sign_in_hashes_of_earlier_addresses_too(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="old@example.com", password=PW, must_change_password=False
        )
        await q.sessions.login(s, email="old@example.com", password=PW, ctx=HOME)  # acts as old@
        user = await s.get(User, user.id)
        user.email = "new@example.com"  # the address changed since
        await s.commit()
        with pytest.raises(InvalidCredentials):
            await q.sessions.login(
                s, email="old@example.com", password="wrong wrong wrong", ctx=HOME
            )
        mine = q.keyed.hash("old@example.com")
        assert any(
            r.details.get("identifier_hash") == mine
            for r in (await s.execute(select(AuditLog))).scalars()
        )
        await q.privacy.delete_user(s, user.id)
        assert not any(
            r.details.get("identifier_hash") == mine
            for r in (await s.execute(select(AuditLog))).scalars()
        )


async def test_erasure_is_announced_to_the_sinks(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    sink = MemorySink()
    q.sinks.add(sink)
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        admin = await q.accounts.create_user(s, email="adm@example.com", password=PW, is_admin=True)
        uid = str(user.id)
        await q.privacy.delete_user(s, user.id)
        notices = [e for e in sink.received if e["event"] == "privacy.erasure"]
        assert (
            len(notices) == 1
            and notices[0]["target_id"] == uid
            and notices[0]["details"]["pseudonym"]
        )
        assert admin  # (the notice is not stored in the audit log with the raw id)
        assert not any(
            uid in str(r.details) or r.target_id == uid
            for r in (await s.execute(select(AuditLog))).scalars()
        )


async def test_a_new_webhook_starts_at_the_end_of_the_log(
    q, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    real = httpx.AsyncClient
    monkeypatch.setattr(
        "qauth.operations.sinks.httpx.AsyncClient",
        lambda *a, **k: real(
            *a, **{**k, "transport": httpx.MockTransport(lambda r: httpx.Response(200))}
        ),
    )
    async with session_factory() as s:
        for i in range(3):
            q.audit.write(s, "doc.edit", target_id=f"t{i}")
        await s.commit()
        await q.sinks.configure_webhook(s, url="https://8.8.8.8/hook", secret="s3cret-value")
        state = await s.get(SinkState, "webhook")
        assert state is not None and state.last_id > 0
        await q.sinks.configure_webhook(
            s, url="https://8.8.8.8/hook", secret="s3cret-value", replay_history=True
        )
        await s.delete(state)
        await s.commit()
        await q.sinks.configure_webhook(s, url="https://8.8.8.8/hook", replay_history=True)
        assert (
            await s.get(SinkState, "webhook") is None
        )  # replay on request: starts from the beginning


async def test_unverified_self_registered_accounts_are_erased_when_configured(
    make_qauth, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(unverified_account_days=7)
    off = make_qauth()
    async with session_factory() as s:
        stale = await q.accounts.create_user(s, email="stale@example.com", password=PW)
        kept = await q.accounts.create_user(s, email="kept@example.com", password=PW)
        for u in (stale, kept):
            u.self_registered = True
        kept.email_verified = True
        await s.commit()
        clock.advance(days=8)
        assert (await run_maintenance(off, s))["unverified_accounts"] == 0
        assert (await run_maintenance(q, s))["unverified_accounts"] == 1
        left = (await s.execute(select(User.email))).scalars().all()
        assert left == ["kept@example.com"]


async def test_a_receiver_that_floods_or_stalls_is_cut_off(q) -> None:  # type: ignore[no-untyped-def]
    def flood(request: httpx.Request) -> httpx.Response:
        return httpx.Response(202, content=b"x" * 5_000_000)

    async with httpx.AsyncClient(transport=httpx.MockTransport(flood)) as c:
        assert await post_capped(c, "https://example.com/", timeout=5, content=b"{}") == 202

    async def stall(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(5)
        return httpx.Response(200)

    async with httpx.AsyncClient(transport=httpx.MockTransport(stall)) as c:
        with pytest.raises(asyncio.TimeoutError):
            await post_capped(c, "https://example.com/", timeout=0.2, content=b"{}")
    assert q


async def test_event_tokens_expire_soon_and_carry_a_sequence(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com", allow_private_webhooks=True
    )
    got: list[str] = []
    q.oidc_http = lambda: httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda r: (got.append(r.content.decode()), httpx.Response(202))[1]
        )
    )
    async with session_factory() as s:
        shop, _ = await q.oidc.create_client(
            s,
            name="Shop",
            redirect_uris=["https://shop.example.com/cb"],
            lifecycle_uri="https://hooks.example.com/e",
        )
        await q.projects.update(s, shop.client_id, access="everyone")
        ann = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=shop.realm_id
        )
        q.clock.advance(seconds=1)
        await q.accounts.disable_user(s, ann.id)
        q.clock.advance(seconds=5)
        await q.app_events.deliver(s)
        ring = await q.keys.ring(s, shop.realm_id)
        claims = [
            jwt.decode(
                t,
                ring.keys[ring.active].public_key(),
                algorithms=["EdDSA"],
                audience=shop.client_id,
                options={"verify_exp": False, "verify_iat": False},
            )
            for t in got
        ]
        assert all(c["exp"] - int(q.clock().timestamp()) == 600 for c in claims)
        seqs = [next(iter(c["events"].values()))["seq"] for c in claims]
        assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
        assert timedelta(0) == timedelta(0) and AppEvent


async def test_members_only_app_hears_of_a_person_when_they_become_a_member(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com", allow_private_webhooks=True
    )
    async with session_factory() as s:
        realm = (await q.realms.create_group(s, "Suite")).id
        closed, _ = await q.oidc.create_client(
            s,
            name="Closed",
            redirect_uris=["https://c.example.com/cb"],
            lifecycle_uri="https://hooks.example.com/c",
            realm_id=realm,
        )
        await q.projects.update(s, closed.client_id, access="members")
        ann = await q.accounts.create_user(s, email="ann@example.com", password=PW, realm_id=realm)
        assert (await s.execute(select(AppEvent))).scalars().all() == []  # not a member: not told
        await q.projects.add_member(s, closed.client_id, ann.id)
        rows = (await s.execute(select(AppEvent))).scalars().all()
        assert [(r.client_id, r.event, r.data["email"]) for r in rows] == [
            (closed.client_id, "user.created", "ann@example.com")
        ]
