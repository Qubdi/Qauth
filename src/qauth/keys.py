# SPDX-License-Identifier: Apache-2.0
"""Ed25519 signing keys: stored encrypted in the database, rotated without downtime.

Only EdDSA tokens are accepted, which closes `alg=none` and HS256-with-public-key attacks.
"""

from __future__ import annotations

import base64
import time
import uuid
from collections.abc import Awaitable, Callable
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
from .errors import AuthError, InvalidToken, NotFound
from .models import INSTANCE_REALM_ID, SigningKey

REFRESH_INTERVAL = 60.0  # seconds before a process re-reads the key table
UNKNOWN_KID_RELOAD = 5.0  # an unknown key id forces a re-read at most this often
IAT_LEEWAY = 30  # seconds a token may be dated in the future (TOKEN-CONTRACT.md)


@dataclass
class KeyRing:
    """The signing keys of one pool of people (QAuth's own, or an app's or group's)."""

    keys: dict[str, Ed25519PrivateKey] = field(default_factory=dict)
    active: str = ""  # the key that signs now
    # the newest key (the one marked active in the table). It signs once it has been published
    # for `activation_delay` seconds (SRV-341); until then `active` is the key before it.
    current: str = ""
    realm_id: uuid.UUID = INSTANCE_REALM_ID


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class KeyStore:
    """Each pool of people signs with its own keys and publishes its own key set, so a token of one
    pool does not verify with another pool's keys. The issuer name is shared; a token of a pool
    also carries `rlm` (the pool), which must match the pool of the key that signed it."""

    def __init__(
        self,
        box: SecretBox,
        issuer: str,
        clock: Callable[[], datetime],
        activation_delay: float = 0.0,
    ) -> None:
        self._box = box
        # SRV-341: a new key is published at once but signs only this many seconds later, so every
        # copy has read it into its key set before any token carries its id. 0 signs at once.
        self._activation_delay = activation_delay
        self._issuer = issuer
        self._clock = clock
        self._rings: dict[uuid.UUID, KeyRing] = {}
        self._kid_realm: dict[str, uuid.UUID] = {}
        self._loaded: dict[uuid.UUID, float] = {}  # DB-036: when each pool was last read
        self._decrypted: dict[
            str, Ed25519PrivateKey
        ] = {}  # SRV-300: kid -> key, skip re-decrypting
        self._forced_at = -UNKNOWN_KID_RELOAD - 1.0
        self.on_change: Callable[[], Awaitable[None]] | None = (
            None  # told after a rotation or retirement
        )

    def forget(self) -> None:
        """Read the key table again on the next use (another copy rotated or retired a key)."""
        self._loaded.clear()

    def _stale(self, realm_id: uuid.UUID) -> bool:
        return (
            time.monotonic() - self._loaded.get(realm_id, -REFRESH_INTERVAL - 1) > REFRESH_INTERVAL
        )

    # ---- persistence ----

    async def ring(self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID) -> KeyRing:
        """The key ring of one pool, created on first use and re-read every minute (so a rotation
        made by another process is picked up). Only this pool's rows are read (DB-036)."""
        if realm_id not in self._rings or self._stale(realm_id):
            await self.reload(session, ensure=realm_id)
        return self._rings[realm_id]

    async def reload(
        self,
        session: AsyncSession,
        ensure: uuid.UUID = INSTANCE_REALM_ID,
        *,
        everything: bool = False,
    ) -> KeyRing:
        """Read the keys of the pool `ensure`, which must have a key afterwards (one is made if it
        has none), or with `everything` of every pool (DB-036: the per-request path reads one
        pool only). Returns the ring of `ensure`."""
        clean = not (session.new or session.dirty or session.deleted)  # before autoflush
        stmt = select(SigningKey).where(SigningKey.retired_at.is_(None))
        if not everything:
            stmt = stmt.where(SigningKey.realm_id == ensure)
        rows = (
            (await session.execute(stmt.order_by(SigningKey.created_at.desc(), SigningKey.kid)))
            .scalars()
            .all()
        )
        if not any(r.realm_id == ensure for r in rows):
            # SRV-044: create inside a savepoint so the caller's pending work is neither committed
            # nor rolled back by a lost race. Commit only when the caller had nothing pending
            # (the old behaviour, so another process sees the key at once); otherwise the key
            # is committed together with the caller's own transaction.
            try:
                async with session.begin_nested():
                    await self._create(session, ensure)
                if clean:
                    await session.commit()
            except IntegrityError:  # another process made the first key at the same moment
                pass  # the savepoint is already rolled back; the caller's work is untouched
            return await self.reload(session, ensure, everything=everything)
        rings: dict[uuid.UUID, KeyRing] = {}
        for row in rows:
            ring = rings.setdefault(row.realm_id, KeyRing(realm_id=row.realm_id))
            key = self._decrypted.get(row.kid)
            if key is None:
                loaded = load_pem_private_key(
                    self._box.decrypt(row.private_enc).encode(), password=None
                )
                if not isinstance(loaded, Ed25519PrivateKey):
                    raise AuthError("bad_signing_key", status=500)
                key = self._decrypted[row.kid] = loaded
            ring.keys[row.kid] = key
            # newest active key is the current one (two processes creating the first key at once
            # is harmless)
            if row.active and not ring.current:
                ring.current = row.kid
        now = self._clock()
        for realm_id, ring in rings.items():
            realm_rows = [r for r in rows if r.realm_id == realm_id]  # newest first
            if not ring.current:
                ring.current = realm_rows[0].kid
            ring.active = ring.current
            if self._activation_delay > 0:
                at = next(i for i, r in enumerate(realm_rows) if r.kid == ring.current)
                if (now - realm_rows[at].created_at).total_seconds() < self._activation_delay:
                    older = realm_rows[at + 1 :]
                    if older:  # the key before it keeps signing until the new one is everywhere
                        ring.active = older[0].kid
        if everything:
            self._rings = rings
            self._kid_realm = {kid: r for r, ring in rings.items() for kid in ring.keys}
            self._loaded = {r: time.monotonic() for r in rings}
        else:
            self._rings[ensure] = rings[ensure]
            self._kid_realm = {k: r for k, r in self._kid_realm.items() if r != ensure}
            self._kid_realm.update({kid: ensure for kid in rings[ensure].keys})
            self._loaded[ensure] = time.monotonic()
        self._decrypted = {kid: k for ring in self._rings.values() for kid, k in ring.keys.items()}
        return self._rings[ensure]

    async def _create(self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID) -> str:
        key = Ed25519PrivateKey.generate()
        pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
        kid = uuid.uuid4().hex[:16]
        await session.execute(
            update(SigningKey).where(SigningKey.realm_id == realm_id).values(active=False)
        )
        session.add(
            SigningKey(
                kid=kid,
                realm_id=realm_id,
                private_enc=self._box.encrypt(pem),
                active=True,
                created_at=self._clock(),
            )
        )
        await session.flush()
        return kid

    async def realms_with_keys(self, session: AsyncSession) -> list[uuid.UUID]:
        await self.reload(session, everything=True)
        return list(self._rings)

    async def rotate(self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID) -> str:
        """New active key for a pool. The old keys keep verifying until they are retired."""
        try:
            kid = await self._create(session, realm_id)
            await session.commit()
        except IntegrityError:  # a concurrent rotation holds the one active slot: try once more
            await session.rollback()
            kid = await self._create(session, realm_id)
            await session.commit()
        await self.reload(session, ensure=realm_id)
        if self.on_change is not None:
            await self.on_change()
        return kid

    async def retire(self, session: AsyncSession, kid: str, *, commit: bool = True) -> None:
        """Retire a key. With commit=False (SRV-049) the caller commits, so it can write its audit
        row in the same transaction, then calls `changed()` to refresh and tell other copies."""
        # SRV-045: the active flag is read from the database, not the up-to-60-second cache
        row = (
            await session.execute(select(SigningKey.active).where(SigningKey.kid == kid))
        ).first()
        if row is None:
            raise NotFound("key_not_found")
        if row[0]:
            raise AuthError("cannot_retire_active_key", status=409)
        # a retired key never signs or verifies again: its secret is dropped with it (SEC-391)
        result = await session.execute(
            update(SigningKey)
            .where(SigningKey.kid == kid)
            .values(retired_at=self._clock(), private_enc="")
        )
        if not result.rowcount:  # type: ignore[attr-defined]
            await session.rollback()
            raise NotFound("key_not_found")
        if commit:
            await session.commit()
            await self.changed(session)

    async def changed(self, session: AsyncSession) -> None:
        """After a committed retirement: re-read the keys and tell the other copies."""
        await self.reload(session, everything=True)
        if self.on_change is not None:
            await self.on_change()

    # ---- tokens ----

    def issue(
        self,
        ring: KeyRing,
        *,
        sub: str,
        typ: str,
        ttl: int,
        claims: dict[str, Any] | None = None,
        issuer: str | None = None,
    ) -> str:
        """Sign a token. `iss` is the instance's issuer unless `issuer` names another (an OpenID
        Connect token of a pool says its pool's issuer, SEC-230). It is set here, after `claims`,
        so a claim can never replace it."""
        now = int(self._clock().timestamp())
        body = {
            **(claims or {}),
            "iss": issuer or self._issuer,
            "sub": sub,
            "typ": typ,
            **({"rlm": str(ring.realm_id)} if ring.realm_id != INSTANCE_REALM_ID else {}),
            "iat": now,
            "exp": now + ttl,
            "jti": uuid.uuid4().hex,
        }
        return jwt.encode(
            body, ring.keys[ring.active], algorithm="EdDSA", headers={"kid": ring.active}
        )

    async def verify(
        self, session: AsyncSession, token: str, *, typ: str, issuer_base: str | None = None
    ) -> dict[str, Any]:
        """Check signature, issuer, type and expiry. Raises InvalidToken (`invalid_token` or
        `token_expired`)."""
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise InvalidToken() from exc
        if header.get("alg") != "EdDSA":
            raise InvalidToken()
        kid = header.get("kid", "")
        if not isinstance(kid, str):
            raise InvalidToken()
        if kid not in self._kid_realm and time.monotonic() - self._forced_at > UNKNOWN_KID_RELOAD:
            self._forced_at = time.monotonic()  # one forced read per interval, whatever is sent
            # may have been rotated by another process: find which pool the key belongs to and
            # read that pool only (DB-036)
            found = (
                await session.execute(
                    select(SigningKey.realm_id).where(
                        SigningKey.kid == kid, SigningKey.retired_at.is_(None)
                    )
                )
            ).first()
            if found is not None:
                await self.reload(session, ensure=found[0])
        realm_id = self._kid_realm.get(kid)
        if realm_id is not None and self._stale(realm_id):
            await self.reload(session, ensure=realm_id)  # picks up a retirement made elsewhere
        key = self._rings[realm_id].keys.get(kid) if realm_id is not None else None
        if realm_id is None or key is None:
            raise InvalidToken()
        claims = self._decode(token, key.public_key(), typ, issuer_base, realm_id)
        # a key signs only for its own pool: the pool in the token must be the key's pool
        claimed = claims.get("rlm")
        if claimed != (None if realm_id == INSTANCE_REALM_ID else str(realm_id)):
            raise InvalidToken()
        return claims

    def _decode(
        self,
        token: str,
        public: Ed25519PublicKey,
        typ: str,
        issuer_base: str | None = None,
        realm_id: uuid.UUID | None = None,
    ) -> dict[str, Any]:
        # `iss` is the instance's issuer, or (when the caller passes `issuer_base`, the OpenID
        # Connect issuer root) the issuer of the pool that signed the token
        issuers = [self._issuer]
        if issuer_base is not None and realm_id is not None:
            issuers.append(
                issuer_base if realm_id == INSTANCE_REALM_ID else f"{issuer_base}/realms/{realm_id}"
            )
        try:
            claims: dict[str, Any] = jwt.decode(
                token,
                public,
                algorithms=["EdDSA"],
                issuer=issuers,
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

    async def jwks(
        self, session: AsyncSession, realm_id: uuid.UUID = INSTANCE_REALM_ID
    ) -> dict[str, Any]:
        """One pool's public keys in JWKS form, for products that verify tokens themselves."""
        ring = await self.ring(session, realm_id)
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
