# SPDX-License-Identifier: Apache-2.0
"""Two copies of the server share a database and a bus: a change made through one is seen by the other at
once, not when its cache expires. Without a bus, or when a message is lost, the expiry time still applies."""

import asyncio
import os
import uuid
from collections.abc import AsyncIterator

import pytest
from redis.asyncio import Redis

from http_helpers import Factory
from qauth.stores import MemoryEphemeralStore, MemoryThrottleStore, NullRevocationCache
from qauth.stores.factory import Stores
from qauth.stores.redis_store import RedisBus


class MemoryBus:
    """What Redis pub/sub does between copies, inside one process. `fail_publish`: a lost announcement."""

    def __init__(self) -> None:
        self.listeners: list[asyncio.Queue[str]] = []
        self.fail_publish = False
        self.subscriptions = 0

    async def publish(self, message: str) -> None:
        if self.fail_publish:
            raise ConnectionError("redis is away")
        for queue in self.listeners:
            queue.put_nowait(message)

    async def subscribe(self) -> AsyncIterator[str]:
        queue: asyncio.Queue[str] = asyncio.Queue()
        self.listeners.append(queue)
        self.subscriptions += 1
        try:
            while True:
                yield await queue.get()
        finally:
            self.listeners.remove(queue)


def copy_of(make_qauth, bus):  # type: ignore[no-untyped-def]
    stores = Stores(
        MemoryThrottleStore(), MemoryEphemeralStore(), NullRevocationCache(), "memory", None, bus
    )
    return make_qauth(
        stores=stores, oidc_provider_enabled=True, public_url="https://id.example.com"
    )


@pytest.fixture
async def two(make_qauth):  # type: ignore[no-untyped-def]
    bus = MemoryBus()
    a, b = copy_of(make_qauth, bus), copy_of(make_qauth, bus)
    tasks = [asyncio.create_task(c.invalidation.listen()) for c in (a, b)]
    await asyncio.sleep(0.05)  # both are subscribed
    yield a, b, bus
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def settle() -> None:
    await asyncio.sleep(0.05)


async def an_app(q, s):  # type: ignore[no-untyped-def]
    client, _ = await q.oidc.create_client(
        s, name="Shop", redirect_uris=["https://shop.example.com/cb"], scopes=["openid"]
    )
    return client.client_id


async def test_a_change_to_the_allowed_websites_is_seen_by_the_other_copy_at_once(
    two, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    a, b, _ = two
    async with session_factory() as s:
        cid = await an_app(a, s)
        assert (
            await b.projects.allowed_origins(s) == frozenset()
        )  # b has looked, and remembers it for 10 s
        await a.projects.set_origins(s, cid, ["https://shop.example.com"])
        await settle()
        assert await b.projects.allowed_origins(s) == frozenset(
            {"https://shop.example.com"}
        )  # not 10 s later
        await a.oidc.update_client(
            s, cid, enabled=False
        )  # turning the app off takes its websites away
        await settle()
        assert await b.projects.allowed_origins(s) == frozenset()


async def test_a_role_an_administrator_defined_is_known_to_the_other_copy_at_once(
    two, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    a, b, _ = two
    async with session_factory() as s:
        await b.rbac.sync_roles(s)  # b loaded its roles just now and would not look again for 10 s
        a.registry.register("tickets", {"tickets.read": "Read", "tickets.close": "Close"})
        b.registry.register("tickets", {"tickets.read": "Read", "tickets.close": "Close"})
        await a.rbac.create_role(s, "triager", ["tickets.read"])
        await settle()
        await b.rbac.sync_roles(s)
        assert b.registry.has_role("triager")
        await a.rbac.delete_role(s, "triager")
        await settle()
        await b.rbac.sync_roles(s)
        assert not b.registry.has_role("triager")


async def test_a_rotated_signing_key_is_picked_up_by_the_other_copy_at_once(
    two, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    a, b, _ = two
    async with session_factory() as s:
        before = (await b.keys.ring(s)).active  # b holds the key table for up to 60 s
        kid = await a.keys.rotate(s)
        await settle()
        assert (
            kid != before and (await b.keys.ring(s)).active == kid
        )  # it signs with the new key now
        await a.keys.retire(s, before)
        await settle()
        assert before not in (await b.keys.ring(s)).keys  # and no longer trusts the retired one


async def test_a_copy_does_not_react_to_its_own_announcement_twice(
    two, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    a, _, _ = two
    forgot = []
    a.invalidation.on("probe", lambda: forgot.append(1))
    await a.invalidation.announce("probe")
    await settle()
    assert forgot == [1]  # once, at the call; the message that comes back is recognised as its own


async def test_without_a_bus_or_when_the_message_is_lost_the_expiry_time_still_applies(
    make_qauth, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    lone = make_qauth(oidc_provider_enabled=True, public_url="https://id.example.com")
    other = make_qauth(
        oidc_provider_enabled=True, public_url="https://id.example.com"
    )  # no bus between them: the way two copies behave without Redis
    async with session_factory() as s:
        cid = await an_app(lone, s)
        assert await other.projects.allowed_origins(s) == frozenset()
        await lone.projects.set_origins(
            s, cid, ["https://shop.example.com"]
        )  # the copy itself forgets at once
        assert await lone.projects.allowed_origins(s) == frozenset({"https://shop.example.com"})
        assert (
            await other.projects.allowed_origins(s) == frozenset()
        )  # the other waits for its cache to expire
        other.projects._origins_cache = None  # which is what ten seconds do
        assert await other.projects.allowed_origins(s) == frozenset({"https://shop.example.com"})


async def test_a_lost_announcement_does_not_fail_the_change(two, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    a, b, bus = two
    bus.fail_publish = True
    async with session_factory() as s:
        cid = await an_app(a, s)
        assert await b.projects.allowed_origins(s) == frozenset()
        await a.projects.set_origins(s, cid, ["https://shop.example.com"])  # does not raise
        assert await a.projects.allowed_origins(s) == frozenset({"https://shop.example.com"})
        await settle()
        assert (
            await b.projects.allowed_origins(s) == frozenset()
        )  # b is told nothing: its cache expires on its own


async def test_a_copy_that_lost_its_connection_forgets_everything_when_it_returns(
    make_qauth,
) -> None:  # type: ignore[no-untyped-def]
    class Flaky(MemoryBus):
        tries = 0

        async def subscribe(self) -> AsyncIterator[str]:
            self.tries += 1
            if self.tries == 1:
                raise ConnectionError("redis restarted")
            async for message in super().subscribe():
                yield message

    bus = Flaky()
    q = copy_of(make_qauth, bus)
    forgot = []
    q.invalidation.on("origins", lambda: forgot.append("origins"))
    task = asyncio.create_task(q.invalidation.listen())
    for _ in range(100):  # the first connection fails; it tries again after a second
        if bus.tries >= 2 and forgot:
            break
        await asyncio.sleep(0.1)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert bus.tries == 2 and forgot == [
        "origins"
    ]  # forgot once, in case something was missed meanwhile


REDIS_URL = os.environ.get("QAUTH_TEST_REDIS_URL")


@pytest.mark.skipif(not REDIS_URL, reason="needs QAUTH_TEST_REDIS_URL")
async def test_over_real_redis_a_message_reaches_the_other_copy_and_only_after_it_subscribed() -> (
    None
):
    client = Redis.from_url(REDIS_URL)  # type: ignore[arg-type]
    prefix = f"qauth-test-{uuid.uuid4().hex[:8]}:"
    one, two = RedisBus(client, REDIS_URL, prefix), RedisBus(client, REDIS_URL, prefix)  # type: ignore[arg-type]
    await one.publish("before|origins")  # nobody is listening: gone
    got: list[str] = []

    async def listen() -> None:
        async for message in two.subscribe():
            if message:  # "" only says it is subscribed
                got.append(message)

    task = asyncio.create_task(listen())
    await asyncio.sleep(0.3)
    await one.publish("abc|origins")
    await one.publish("abc|keys")
    for _ in range(40):
        if len(got) == 2:
            break
        await asyncio.sleep(0.05)
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await client.aclose()
    assert got == ["abc|origins", "abc|keys"]


async def test_listening_is_true_once_subscribed_before_any_message(make_qauth) -> None:  # type: ignore[no-untyped-def]
    class Ready(MemoryBus):
        async def subscribe(self) -> AsyncIterator[str]:
            yield ""  # what RedisBus says right after subscribing
            async for message in super().subscribe():
                yield message

    q = copy_of(make_qauth, Ready())
    forgot: list[str] = []
    q.invalidation.on("origins", lambda: forgot.append("x"))
    task = asyncio.create_task(q.invalidation.listen())
    for _ in range(50):
        if q.invalidation.listening:
            break
        await asyncio.sleep(0.02)
    was_listening = q.invalidation.listening
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    assert was_listening and forgot == []  # the marker is not a message
