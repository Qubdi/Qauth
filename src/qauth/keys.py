# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signing keys: stored encrypted in the database, rotated without downtime.

Only EdDSA tokens are accepted, which closes `alg=none` and HS256-with-public-key attacks.
"""

from __future__ import annotations

import base64
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_pem_private_key,
)
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from .crypto import SecretBox
from .errors import AuthError, InvalidToken
from .models import SigningKey

REFRESH_INTERVAL = 60.0  # seconds before a process re-reads the key table
UNKNOWN_KID_RELOAD = 5.0  # an unknown key id forces a re-read at most this often
IAT_LEEWAY = 30  # seconds a token may be dated in the future (TOKEN-CONTRACT.md)


@dataclass
class KeyRing:
    keys: dict[str, Ed25519PrivateKey] = field(default_factory=dict)
    active: str = ""


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class KeyStore:
    def __init__(self, box: SecretBox, issuer: str, clock: Callable[[], datetime]) -> None:
        self._box = box
        self._issuer = issuer
        self._clock = clock
        self._ring: KeyRing | None = None
        self._loaded_at = 0.0
        self._forced_at = -UNKNOWN_KID_RELOAD - 1.0

    # ---- persistence ----

    async def ring(self, session: AsyncSession) -> KeyRing:
        """The key ring, created on first use and re-read every minute (so a rotation made by
        another process is picked up)."""
        if self._ring is None or time.monotonic() - self._loaded_at > REFRESH_INTERVAL:
            await self.reload(session)
        assert self._ring is not None
        return self._ring

    async def reload(self, session: AsyncSession) -> KeyRing:
        rows = (
            (
                await session.execute(
                    select(SigningKey)
                    .where(SigningKey.retired_at.is_(None))
                    .order_by(SigningKey.created_at.desc(), SigningKey.kid)
                )
            )
            .scalars()
            .all()
        )
        if not rows:
            try:
                await self._create(session)
                await session.commit()
            except IntegrityError:  # another process made the first key at the same moment
                await session.rollback()
            return await self.reload(session)
        ring = KeyRing()
        for row in rows:
            key = load_pem_private_key(self._box.decrypt(row.private_enc).encode(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise AuthError("bad_signing_key", status=500)
            ring.keys[row.kid] = key
        # newest active key signs (two processes creating the first key at once is harmless)
        ring.active = next((r.kid for r in rows if r.active), rows[0].kid)
        self._ring, self._loaded_at = ring, time.monotonic()
        return ring

    async def _create(self, session: AsyncSession) -> str:
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
        kid = uuid.uuid4().hex[:16]
        await session.execute(update(SigningKey).values(active=False))
        session.add(
            SigningKey(
                kid=kid, private_enc=self._box.encrypt(pem), active=True, created_at=self._clock()
            )
        )
        await session.flush()
        return kid

    async def rotate(self, session: AsyncSession) -> str:
        """New active key. The old keys keep verifying until they are retired."""
        try:
            kid = await self._create(session)
            await session.commit()
        except IntegrityError:  # a concurrent rotation holds the one active slot: try once more
            await session.rollback()
            kid = await self._create(session)
            await session.commit()
        await self.reload(session)
        return kid

    async def retire(self, session: AsyncSession, kid: str) -> None:
        ring = await self.ring(session)
        if kid == ring.active:
            raise AuthError("cannot_retire_active_key", status=409)
        await session.execute(
            update(SigningKey).where(SigningKey.kid == kid).values(retired_at=self._clock())
        )
        await session.commit()
        await self.reload(session)

    # ---- tokens ----

    def issue(
        self,
        ring: KeyRing,
        *,
        sub: str,
        typ: str,
        ttl: int,
        claims: dict[str, Any] | None = None,
    ) -> str:
        now = int(self._clock().timestamp())
        body = {
            **(claims or {}),
            "iss": self._issuer,
            "sub": sub,
            "typ": typ,
            "iat": now,
            "exp": now + ttl,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(
            body, ring.keys[ring.active], algorithm="EdDSA", headers={"kid": ring.active}
        )

    async def verify(self, session: AsyncSession, token: str, *, typ: str) -> dict[str, Any]:
        """Check signature, issuer, type and expiry. Raises InvalidToken (`invalid_token` or
        `token_expired`)."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidToken() from exc
        if header.get("alg") != "EdDSA":
            raise InvalidToken()
        kid = header.get("kid", "")
        ring = await self.ring(session)
        if kid not in ring.keys and time.monotonic() - self._forced_at > UNKNOWN_KID_RELOAD:
            self._forced_at = time.monotonic()  # one forced read per interval, whatever is sent
            ring = await self.reload(session)  # may have been rotated by another process
        key = ring.keys.get(kid)
        if key is None:
            raise InvalidToken()
        return self._decode(token, key.public_key(), typ)

    def _decode(self, token: str, public: Ed25519PublicKey, typ: str) -> dict[str, Any]:
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                public,
                algorithms=["EdDSA"],
                issuer=self._issuer,
                options={
                    "require": ["exp", "iat", "sub", "iss", "typ"],
                    "verify_exp": False,
                    "verify_iat": False,
                    # tokens are told apart by `typ`; an `aud` (OpenID Connect tokens carry one) is
                    # for the product that receives it, not something this verifier checks
                    "verify_aud": False,
                },
            )
        except jwt.PyJWTError as exc:
            raise InvalidToken() from exc
        if claims.get("typ") != typ:
            raise InvalidToken()
        now = self._clock().timestamp()
        if not isinstance(claims["iat"], (int, float)) or claims["iat"] > now + IAT_LEEWAY:
            raise InvalidToken()
        if claims["exp"] <= now:
            raise InvalidToken("token_expired")
        return claims

    async def jwks(self, session: AsyncSession) -> dict[str, Any]:
        """Public keys in JWKS form, for products that verify tokens themselves."""
        ring = await self.ring(session)
        return {
            "keys": [
                {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "alg": "EdDSA",
                    "use": "sig",
                    "kid": kid,
                    "x": _b64(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),
                }
                for kid, key in ring.keys.items()
            ]
        }
