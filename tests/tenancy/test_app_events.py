# SPDX-License-Identifier: Apache-2.0
"""Apps are told when a person of their pool is created, disabled, enabled or deleted."""

import httpx
import jwt
import pytest
from sqlalchemy import select

from http_helpers import PW, Factory
from qauth.errors import AuthError
from qauth.models import INSTANCE_REALM_ID, AppEvent

HOOK = "https://shop.example.com/events"
CREATED, DISABLED = "urn:qauth:events:user-created", "urn:qauth:events:user-disabled"
ENABLED, DELETED = "urn:qauth:events:user-enabled", "urn:qauth:events:user-deleted"


class Receiver:
    """The app's endpoint: remembers what it was sent and answers with a chosen status."""

    def __init__(self) -> None:
        self.got: list[tuple[str, str, str]] = []  # (url, content type, body)
        self.status = 202

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.got.append(
            (str(request.url), request.headers["content-type"], request.content.decode())
        )
        return httpx.Response(self.status)


@pytest.fixture
def qs(make_qauth):  # type: ignore[no-untyped-def]
    q = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com", allow_private_webhooks=True
    )
    q.receiver = Receiver()
    q.oidc_http = lambda: httpx.AsyncClient(transport=httpx.MockTransport(q.receiver.handler))
    return q


async def an_app(q, s, name="Shop", realm_id=None, uri=HOOK):  # type: ignore[no-untyped-def]
    client, _ = await q.oidc.create_client(
        s,
        name=name,
        redirect_uris=["https://shop.example.com/cb"],
        lifecycle_uri=uri,
        realm_id=realm_id,
    )
    return client


async def read(q, s, client, token):  # type: ignore[no-untyped-def]
    ring = await q.keys.ring(s, client.realm_id)
    public = ring.keys[ring.active].public_key()
    return jwt.decode(
        token,
        public,
        algorithms=["EdDSA"],
        audience=client.client_id,
        options={"verify_iat": False},  # the test clock is not the wall clock
    )


async def test_an_app_is_told_about_the_people_of_its_pool(qs, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        shop = await an_app(qs, s)
        ann = await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, display_name="Ann", realm_id=shop.realm_id
        )
        await qs.accounts.disable_user(s, ann.id)
        qs.clock.advance(seconds=1)
        await qs.accounts.enable_user(s, ann.id)
        assert await qs.app_events.deliver(s) == (3, 0)
        assert [r[0] for r in qs.receiver.got] == [HOOK] * 3
        assert {r[1] for r in qs.receiver.got} == {"application/secevent+jwt"}
        claims = [await read(qs, s, shop, r[2]) for r in qs.receiver.got]
        kinds = {next(iter(c["events"])) for c in claims}
        assert kinds == {CREATED, DISABLED, ENABLED}
        made = next(c for c in claims if CREATED in c["events"])
        body = made["events"][CREATED]
        assert body["subject"] == {"format": "iss_sub", "iss": made["iss"], "sub": str(ann.id)}
        assert body["email"] == "ann@example.com" and body["name"] == "Ann"
        assert made["iss"] == f"https://id.example.com/auth/oidc/realms/{shop.realm_id}"
        assert "email" not in next(c for c in claims if DISABLED in c["events"])["events"][DISABLED]


async def test_a_person_who_is_deleted_is_still_announced(qs, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        shop = await an_app(qs, s)
        ann = await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=shop.realm_id
        )
        await qs.app_events.deliver(s)
        qs.receiver.got.clear()
        qs.clock.advance(seconds=1)
        await qs.privacy.delete_user(s, ann.id)
        assert await qs.app_events.deliver(s) == (1, 0)
        gone = await read(qs, s, shop, qs.receiver.got[0][2])
        gone["events"][DELETED].pop("seq")  # the order marker says nothing about the person
        assert gone["events"][DELETED] == {
            "subject": {"format": "iss_sub", "iss": gone["iss"], "sub": str(ann.id)}
        }  # the id the app knows, and nothing else about the person


async def test_only_apps_that_ask_hear_and_qauths_own_people_are_not_announced(
    qs, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        realm = (await qs.realms.create_group(s, "Suite")).id
        listening = await an_app(qs, s, "Listens", realm)
        await qs.projects.update(
            s, listening.client_id, access="everyone"
        )  # PRIV-010: a group's members-only app waits for membership
        await an_app(qs, s, "Silent", realm, uri=None)
        await qs.accounts.create_user(s, email="own@example.com", password=PW)  # QAuth's own pool
        await qs.accounts.create_user(s, email="ann@example.com", password=PW, realm_id=realm)
        rows = (await s.execute(select(AppEvent))).scalars().all()
        assert [(r.client_id, r.event) for r in rows] == [(listening.client_id, "user.created")]
        assert INSTANCE_REALM_ID != realm


async def test_failures_are_retried_in_order_and_a_refusal_is_final(
    qs, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        shop = await an_app(qs, s)
        ann = await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=shop.realm_id
        )
        qs.clock.advance(seconds=1)
        await qs.accounts.disable_user(s, ann.id)
        qs.receiver.status = 503  # the app is down
        assert await qs.app_events.deliver(s) == (0, 1)  # the second waits behind the first
        assert len(qs.receiver.got) == 1
        first = (await s.execute(select(AppEvent).order_by(AppEvent.created_at))).scalars().first()
        assert first.status == "pending" and first.attempts == 1 and "503" in first.last_error
        assert await qs.app_events.deliver(s) == (0, 0)  # not yet time to try again
        qs.receiver.status = 202
        qs.clock.advance(seconds=61)
        assert await qs.app_events.deliver(s) == (2, 0)  # in the order they happened
        order = [next(iter((await read(qs, s, shop, r[2]))["events"])) for r in qs.receiver.got[1:]]
        assert order == [CREATED, DISABLED]
        # a refusal is not retried
        qs.clock.advance(seconds=1)
        await qs.accounts.enable_user(s, ann.id)
        qs.receiver.status = 400
        assert await qs.app_events.deliver(s) == (0, 1)
        gone = (
            (await s.execute(select(AppEvent).order_by(AppEvent.created_at.desc())))
            .scalars()
            .first()
        )
        assert gone.status == "failed"


async def test_the_address_is_checked_and_can_be_removed(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    strict = make_qauth(oidc_provider_enabled=True, public_url="https://id.example.com")
    async with session_factory() as s:
        for bad in (
            "http://shop.example.com/events",
            "https://localhost/events",
            "https://10.0.0.5/e",
        ):
            with pytest.raises(AuthError) as err:
                await an_app(strict, s, uri=bad)
            assert err.value.code == "invalid_lifecycle_uri"
    q = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com", allow_private_webhooks=True
    )
    async with session_factory() as s:
        shop = await an_app(q, s)
        await q.accounts.create_user(s, email="a@example.com", password=PW, realm_id=shop.realm_id)
        client, _ = await q.oidc.update_client(s, shop.client_id, lifecycle_uri="")
        assert client.lifecycle_uri is None
        await q.accounts.create_user(s, email="b@example.com", password=PW, realm_id=shop.realm_id)
        assert len((await s.execute(select(AppEvent))).scalars().all()) == 1  # none queued after


async def test_a_404_is_retried_and_a_switched_off_app_keeps_its_events(
    qs, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SRV-088: 401/403/404 and a disabled app do not lose the event."""
    async with session_factory() as s:
        shop = await an_app(qs, s)
        await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=shop.realm_id
        )
        qs.receiver.status = 404
        assert await qs.app_events.deliver(s) == (0, 1)
        row = (await s.execute(select(AppEvent))).scalars().one()
        assert row.status == "pending"  # not final
        await qs.oidc.update_client(s, shop.client_id, enabled=False)
        qs.clock.advance(seconds=3600 * 24)
        assert await qs.app_events.deliver(s) == (0, 0)
        row = (await s.execute(select(AppEvent))).scalars().one()
        assert row.status == "pending"  # kept while the app is off
        await qs.oidc.update_client(s, shop.client_id, enabled=True)
        qs.receiver.status = 202
        qs.clock.advance(seconds=3600 * 2)
        assert await qs.app_events.deliver(s) == (1, 0)


async def test_a_dns_failure_is_a_retry_not_a_loss(
    qs, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """SRV-098."""
    from qauth.operations import sinks

    async with session_factory() as s:
        shop = await an_app(qs, s)
        await qs.accounts.create_user(
            s, email="ann@example.com", password=PW, realm_id=shop.realm_id
        )

        async def blip(host, *, allow_private=False):  # type: ignore[no-untyped-def]
            raise sinks.HostLookupFailed()

        monkeypatch.setattr("qauth.tenancy.app_events.ensure_public_host", blip)
        assert await qs.app_events.deliver(s) == (0, 1)
        row = (await s.execute(select(AppEvent))).scalars().one()
        assert row.status == "pending" and "DNS" in row.last_error
