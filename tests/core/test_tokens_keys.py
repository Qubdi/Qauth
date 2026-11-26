# SPDX-License-Identifier: Apache-2.0
import base64
import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker

from qauth.crypto import KeyedHasher, SecretBox
from qauth.errors import AuthError, InvalidToken, NotFound
from qauth.keys import KeyStore
from qauth.models import SigningKey
from qauth.tokens import hash_token, new_opaque_token, tokens_equal

SECRET = "s" * 32


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2030, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now


def store(clock: Clock | None = None, secret: str = SECRET) -> KeyStore:
    return KeyStore(SecretBox(secret), "qauth-test", clock or Clock())


def b64(data: dict) -> str:  # type: ignore[type-arg]
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


# ---- opaque tokens ----


def test_opaque_tokens_are_random_and_hash_is_stable() -> None:
    a, b = new_opaque_token(), new_opaque_token()
    assert a != b and len(a) >= 43
    assert hash_token(a) == hash_token(a) != hash_token(b)
    assert len(hash_token(a)) == 64
    assert tokens_equal(a, a) and not tokens_equal(a, b)


# ---- crypto ----


def test_secretbox_roundtrip_and_wrong_key() -> None:
    box = SecretBox(SECRET)
    enc = box.encrypt("JBSWY3DPEHPK3PXP")
    assert "JBSWY3" not in enc
    assert box.decrypt(enc) == "JBSWY3DPEHPK3PXP"
    with pytest.raises(AuthError):
        SecretBox("t" * 32).decrypt(enc)
    with pytest.raises(AuthError):
        box.decrypt(enc[:-3] + "AAA")


def test_keyed_hash_is_stable_normalized_and_key_dependent() -> None:
    h = KeyedHasher(SECRET)
    assert h.hash("A@b.com ") == h.hash("a@b.com")
    assert h.hash("a@b.com") != KeyedHasher("t" * 32).hash("a@b.com")
    assert "a@b.com" not in h.hash("a@b.com")


# ---- key store ----


async def test_issue_and_verify_roundtrip(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    ks = store()
    async with session_factory() as s:
        ring = await ks.ring(s)
        token = ks.issue(ring, sub="u1", typ="access", ttl=600, claims={"sid": "s1"})
        claims = await ks.verify(s, token, typ="access")
    assert claims["sub"] == "u1" and claims["sid"] == "s1"


async def test_private_keys_are_encrypted_at_rest(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    async with session_factory() as s:
        await store().ring(s)
        row = (await s.execute(select(SigningKey))).scalar_one()
    assert "PRIVATE KEY" not in row.private_enc and row.active


async def test_wrong_secret_cannot_load_keys(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    async with session_factory() as s:
        await store().ring(s)
    async with session_factory() as s:
        with pytest.raises(AuthError):
            await store(secret="z" * 32).ring(s)


async def test_expired_token_has_its_own_code(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    clock = Clock()
    ks = store(clock)
    async with session_factory() as s:
        token = ks.issue(await ks.ring(s), sub="u", typ="access", ttl=60)
        clock.now += timedelta(seconds=61)
        with pytest.raises(InvalidToken) as err:
            await ks.verify(s, token, typ="access")
    assert err.value.code == "token_expired"


async def test_alg_none_and_hs256_confusion_are_rejected(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    ks = store()
    async with session_factory() as s:
        ring = await ks.ring(s)
        good = ks.issue(ring, sub="u", typ="access", ttl=600)
        kid = jwt.get_unverified_header(good)["kid"]
        payload = jwt.decode(good, options={"verify_signature": False})
        none_token = f"{b64({'alg': 'none', 'typ': 'JWT', 'kid': kid})}.{b64(payload)}."
        public_raw = ring.keys[kid].public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        hs_token = jwt.encode(payload, public_raw, algorithm="HS256", headers={"kid": kid})
        for bad in (none_token, hs_token, "garbage", good[:-4] + "AAAA"):
            with pytest.raises(InvalidToken):
                await ks.verify(s, bad, typ="access")


async def test_wrong_type_issuer_and_unknown_kid_are_rejected(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    ks = store()
    other_issuer = KeyStore(SecretBox(SECRET), "someone-else", Clock())
    async with session_factory() as s:
        ring = await ks.ring(s)
        mfa = ks.issue(ring, sub="u", typ="mfa", ttl=60)
        with pytest.raises(InvalidToken):
            await ks.verify(s, mfa, typ="access")  # an MFA ticket is not an access token
        foreign = other_issuer.issue(await other_issuer.ring(s), sub="u", typ="access", ttl=60)
        with pytest.raises(InvalidToken):
            await ks.verify(s, foreign, typ="access")
        forged = jwt.encode(
            {"iss": "qauth-test", "sub": "u", "typ": "access", "exp": 9999999999},
            Ed25519PrivateKey.generate(),
            algorithm="EdDSA",
            headers={"kid": "nope"},
        )
        with pytest.raises(InvalidToken):
            await ks.verify(s, forged, typ="access")


async def test_rotation_keeps_old_tokens_valid_until_retired(
    session_factory: async_sessionmaker,  # type: ignore[type-arg]
) -> None:
    ks = store()
    async with session_factory() as s:
        old_ring = await ks.ring(s)
        old_token = ks.issue(old_ring, sub="u", typ="access", ttl=600)
        old_kid = old_ring.active
        new_kid = await ks.rotate(s)
        assert new_kid != old_kid
        new_ring = await ks.ring(s)
        assert new_ring.active == new_kid and old_kid in new_ring.keys
        assert (await ks.verify(s, old_token, typ="access"))["sub"] == "u"
        new_token = ks.issue(new_ring, sub="u", typ="access", ttl=600)
        assert jwt.get_unverified_header(new_token)["kid"] == new_kid
        with pytest.raises(AuthError):
            await ks.retire(s, new_kid)  # the active key cannot be retired
        with pytest.raises(NotFound):
            await ks.retire(s, "no-such-kid")
        await ks.retire(s, old_kid)
        with pytest.raises(InvalidToken):
            await ks.verify(s, old_token, typ="access")
        assert (await ks.verify(s, new_token, typ="access"))["sub"] == "u"


async def test_another_process_sees_a_rotation(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    process_a, process_b = store(), store()
    async with session_factory() as s:
        await process_b.ring(s)  # B has loaded the old ring
        await process_a.rotate(s)
        token = process_a.issue(await process_a.ring(s), sub="u", typ="access", ttl=60)
        assert (await process_b.verify(s, token, typ="access"))["sub"] == "u"


async def test_unknown_key_ids_cannot_force_a_reload_every_time(  # type: ignore[no-untyped-def]
    session_factory: async_sessionmaker,
    monkeypatch,  # type: ignore[type-arg]
) -> None:
    ks = store()
    async with session_factory() as s:
        await ks.ring(s)
        reloads = []
        real = s.execute

        async def counting(*args, **kwargs):  # type: ignore[no-untyped-def]
            reloads.append(1)
            return await real(*args, **kwargs)

        monkeypatch.setattr(s, "execute", counting)  # the one lookup of the unknown key id
        forged = jwt.encode(
            {"iss": "qauth-test", "sub": "u", "typ": "access", "exp": 9999999999, "iat": 1},
            Ed25519PrivateKey.generate(),
            algorithm="EdDSA",
            headers={"kid": "nope"},
        )
        for _ in range(5):
            with pytest.raises(InvalidToken):
                await ks.verify(s, forged, typ="access")
        assert len(reloads) == 1  # not one database read per forged token


async def test_a_token_without_a_sane_iat_is_refused(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    clock = Clock()
    ks = store(clock)
    async with session_factory() as s:
        ring = await ks.ring(s)
        kid, now = ring.active, int(clock().timestamp())

        def make(**over):  # type: ignore[no-untyped-def]
            claims = {"iss": "qauth-test", "sub": "u", "typ": "access", "exp": now + 600, **over}
            claims = {k: v for k, v in claims.items() if v is not None}
            return jwt.encode(claims, ring.keys[kid], algorithm="EdDSA", headers={"kid": kid})

        assert (await ks.verify(s, make(iat=now), typ="access"))["sub"] == "u"
        assert (await ks.verify(s, make(iat=now + 20), typ="access"))["sub"] == "u"  # leeway
        for bad in (make(), make(iat=now + 3600), make(iat="yesterday")):
            with pytest.raises(InvalidToken):
                await ks.verify(s, bad, typ="access")


async def test_jwks_exposes_public_keys_only(session_factory: async_sessionmaker) -> None:  # type: ignore[type-arg]
    ks = store()
    async with session_factory() as s:
        jwks = await ks.jwks(s)
    (key,) = jwks["keys"]
    assert key["kty"] == "OKP" and key["crv"] == "Ed25519" and key["alg"] == "EdDSA"
    assert "d" not in key and len(base64.urlsafe_b64decode(key["x"] + "==")) == 32
