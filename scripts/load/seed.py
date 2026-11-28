# SPDX-License-Identifier: Apache-2.0
"""Make signed-in sessions for the capacity test, without paying for a password hash each.

Runs inside the server container (`docker compose exec -T app python - < seed.py`), reads N and ACCOUNTS from the
environment, and prints JSON on stdout: {"sessions": [{"a": access token, "r": refresh token}, ...], "admin": {...}}.
Sessions are spread over the accounts load0, load1, ...; the administrator is root@example.com. The tokens are real:
they are made by the same code a sign-in uses, after the password check.
"""

import asyncio
import json
import os
import sys

from qauth_server.settings import Settings
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from qauth import Qauth, RequestContext
from qauth.models import User


async def main() -> None:
    n, accounts = int(os.environ["N"]), int(os.environ["ACCOUNTS"])
    settings = Settings.from_env()
    engine = create_async_engine(settings.database_url, pool_size=2)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    q = Qauth(settings.config)
    ctx = RequestContext(ip="198.51.100.7", user_agent="load")
    sessions = []
    async with factory() as s:
        people = (
            (
                await s.execute(
                    select(User)
                    .where(User.email.like("load%@example.com"))
                    .order_by(User.email)
                    .limit(accounts)
                )
            )
            .scalars()
            .all()
        )
        if not people:
            sys.exit("seed: no load accounts found")
        admin_user = (
            await s.execute(select(User).where(User.email == "root@example.com"))
        ).scalar_one()
        admin = await q.sessions.start_session(s, admin_user, ctx, method="password")
        for i in range(n):
            pair = await q.sessions.start_session(
                s, people[i % len(people)], ctx, method="password"
            )
            sessions.append({"a": pair.access_token, "r": pair.refresh_token})
            if i % 200 == 199:
                await s.commit()
        await s.commit()
    await engine.dispose()
    json.dump(
        {"sessions": sessions, "admin": {"a": admin.access_token, "r": admin.refresh_token}},
        sys.stdout,
    )


asyncio.run(main())
