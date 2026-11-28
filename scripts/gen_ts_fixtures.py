# SPDX-License-Identifier: Apache-2.0
"""Make tokens with the real qauth library for the TypeScript client's interop test.

Run inside the dev image:  docker run --rm -v "$PWD":/app -w /app qauth-dev python scripts/gen_ts_fixtures.py
The clock is fixed (2030-01-01), so the fixtures never expire and the test passes `now` to the verifier.
"""

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from qauth import Qauth, QauthConfig
from qauth.identity.passwords import PasswordHasher
from qauth.migrations import migrate
from qauth.stores import MemoryEphemeralStore, MemoryThrottleStore, NullRevocationCache
from qauth.stores.factory import Stores

NOW = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
OUT = Path("clients/typescript/test/fixtures/qauth-tokens.json")


async def build() -> dict:
    engine = create_async_engine("sqlite+aiosqlite://")
    await migrate(engine)
    q = Qauth(
        QauthConfig(
            secret_key="fixture-secret-key-0123456789-0123", issuer="qauth", clock=lambda: NOW
        ),
        stores=Stores(
            MemoryThrottleStore(), MemoryEphemeralStore(), NullRevocationCache(), "memory"
        ),
        hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1),
    )
    async with async_sessionmaker(engine, expire_on_commit=False)() as s:
        await q.accounts.create_user(
            s,
            email="ann@example.com",
            password="Correct horse battery 7!",
            must_change_password=False,
        )
        login = await q.sessions.login(
            s, email="ann@example.com", password="Correct horse battery 7!"
        )
        ring = await q.keys.ring(s)
        sub = str((await q.accounts.get_by_email(s, "ann@example.com")).id)
        fixtures = {
            "now": int(NOW.timestamp()),
            "issuer": "qauth",
            "jwks": await q.keys.jwks(s),
            "access": login.tokens.access_token,
            "mfa_ticket": q.keys.issue(ring, sub=sub, typ="mfa", ttl=300),
            "expired": q.keys.issue(
                ring, sub=sub, typ="access", ttl=-600, claims={"sid": "s", "sv": 0}
            ),
            "impersonated": q.keys.issue(
                ring,
                sub=sub,
                typ="access",
                ttl=600,
                claims={"sid": "s", "sv": 0, "imp": "00000000-0000-0000-0000-000000000001"},
            ),
            "subject": sub,
        }
    return fixtures


async def main() -> None:
    OUT.write_text(json.dumps(await build(), indent=2) + "\n")
    print("wrote", OUT)


if __name__ == "__main__":
    asyncio.run(main())
