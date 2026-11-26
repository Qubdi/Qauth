# SPDX-License-Identifier: Apache-2.0
"""Audit Low fixes: DB-036 (reload one pool), SRV-341 (publish a new key before it signs)."""

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.ext.asyncio import async_sessionmaker

from qauth.crypto import SecretBox
from qauth.keys import KeyStore

SECRET = "s" * 32


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2030, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


async def test_a_pool_is_read_without_reading_the_others(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    ks = KeyStore(SecretBox(SECRET), "i", Clock())
    shop, docs = uuid.uuid4(), uuid.uuid4()
    async with session_factory() as s:
        await ks.ring(s, shop)
        await ks.ring(s, docs)
        ks.forget()
        decrypted = dict(ks._decrypted)
        ks._rings.clear()
        ks._kid_realm.clear()
        ks._decrypted = {}
        await ks.reload(s, ensure=shop)
        assert set(ks._rings) == {shop}  # the other pool was not read
        assert set(ks._decrypted) <= set(decrypted)
        assert set(await ks.realms_with_keys(s)) >= {shop, docs}


async def test_a_new_key_is_published_first_and_signs_after_the_delay(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    clock = Clock()
    a = KeyStore(SecretBox(SECRET), "i", clock, activation_delay=65)
    b = KeyStore(SecretBox(SECRET), "i", clock, activation_delay=65)
    async with session_factory() as s:
        first = (await a.ring(s)).active  # the first key signs at once: nothing came before it
        clock.now += timedelta(seconds=1)
        new = await a.rotate(s)
        ring = await a.ring(s)
        assert ring.current == new and ring.active == first
        assert new in ring.keys  # published already
        # a peer that has not met the key can still verify what the old key signed
        token = a.issue(ring, sub="u", typ="access", ttl=60)
        assert (await b.verify(s, token, typ="access"))["sub"] == "u"
        assert new in (await b.ring(s)).keys
        clock.now += timedelta(seconds=66)
        a.forget()
        ring = await a.ring(s)
        assert ring.active == new
        token = a.issue(ring, sub="u", typ="access", ttl=60)
        assert (await b.verify(s, token, typ="access"))["sub"] == "u"
