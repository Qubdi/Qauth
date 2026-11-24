# SPDX-License-Identifier: Apache-2.0
"""Shared helpers for the HTTP tests."""

from collections.abc import AsyncIterator
from typing import Annotated

from fastapi import Depends, FastAPI, Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Principal, Scope
from qauth.fastapi import AuthKit

PW = "Correct-horse-battery-9"
NEW = "A-different-long-passphrase-2"
Factory = async_sessionmaker[AsyncSession]


def build(q, factory: Factory, **kit_kwargs):  # type: ignore[no-untyped-def]
    async def get_session() -> AsyncIterator[AsyncSession]:
        async with factory() as session:
            yield session

    q.registry.register("qplan", {"qplan.issue.create": "Create issues", "qplan.issue.delete": "x"})
    q.registry.set_role("member", ["qplan.issue.create"])
    kit_kwargs.setdefault("cookie_secure", False)  # the tests speak plain http
    kit = AuthKit(q, get_session, **kit_kwargs)
    app = FastAPI()
    kit.install(app)

    def workspace(request: Request) -> Scope:
        return Scope("workspace", request.path_params["wid"])

    @app.get("/open")
    async def open_route(p: kit.Principal) -> dict[str, str]:
        return {"who": p.email}

    @app.get("/w/{wid}/issues")
    async def issues(
        p: Annotated[Principal, Depends(kit.require("qplan.issue.create", scope=workspace))],
    ) -> dict[str, str]:
        return {"who": p.email, "kind": p.kind}

    @app.post("/danger")
    async def danger(p: Annotated[Principal, Depends(kit.require_step_up())]) -> dict[str, bool]:
        return {"done": True}

    return app, kit


async def bootstrap(c, email="root@example.com"):  # type: ignore[no-untyped-def]
    r = await c.post(
        "/auth/bootstrap", json={"email": email, "password": PW, "display_name": "Root"}
    )
    assert r.status_code == 201, r.text
    return r.json()


async def login(c, email="root@example.com", password=PW, client_id=None):  # type: ignore[no-untyped-def]
    body = {"email": email, "password": password}
    if client_id:  # sign in among that app's people
        body["client_id"] = client_id
    return await c.post("/auth/login", json=body)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def csrf(c) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {"X-CSRF-Token": c.cookies.get("qauth_csrf", "")}


async def signed_in(c, email="root@example.com", client_id=None):  # type: ignore[no-untyped-def]
    r = await login(c, email, client_id=client_id)
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


async def make_user(c, email, *, password=PW, **kw):  # type: ignore[no-untyped-def]
    """Create an account directly (as an admin would), outside HTTP."""
    async with c.factory() as session:
        return await c.q.accounts.create_user(session, email=email, password=password, **kw)


async def group_id(c):  # type: ignore[no-untyped-def]
    """One shared pool for the apps of a test: people made with `pool_user` can open all of them."""
    if getattr(c, "group_realm", None) is None:
        async with c.factory() as session:
            c.group_realm = (await c.q.realms.create_group(session, "Test group")).id
    return c.group_realm


async def pool_user(c, email, **kw):  # type: ignore[no-untyped-def]
    """An account in the test group's pool (not QAuth's own)."""
    return await make_user(c, email, realm_id=await group_id(c), **kw)
