# SPDX-License-Identifier: Apache-2.0
"""Audit Low fixes SRV-093, SRV-095: the pool row is locked before counting people or checking the
last sign-in method. SQLite cannot show the race, so this checks the lock is requested."""

import httpx
import pytest

from flows import ISSUER_HOST, app_in, group
from http_helpers import Factory, build
from qauth.email import MemoryMailer
from qauth.errors import Conflict


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST, mailer=MemoryMailer())
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


def spy(session):  # type: ignore[no-untyped-def]
    locked: list[str] = []
    real = session.execute

    async def execute(stmt, *a, **kw):  # type: ignore[no-untyped-def]
        if getattr(stmt, "_for_update_arg", None) is not None:
            locked.append(str(stmt.selected_columns).split(" ")[0])
        return await real(stmt, *a, **kw)

    session.execute = execute
    return locked


async def test_group_delete_and_app_move_lock_the_realm_row(idp) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    app = await app_in(idp, "One", realm)
    async with idp.factory() as s:
        locked = spy(s)
        await idp.q.realms.move_client(s, app.client_id, None)
        assert any("qauth_realms" in item for item in locked)
    async with idp.factory() as s:
        locked = spy(s)
        await idp.q.realms.delete_group(s, realm)
        assert any("qauth_realms" in item for item in locked)


async def test_password_login_change_locks_the_pool_row(idp) -> None:  # type: ignore[no-untyped-def]
    realm = await group(idp)
    async with idp.factory() as s:
        locked = spy(s)
        with pytest.raises(Conflict):  # no provider yet: refused, but the lock came first
            await idp.q.sso.set_password_login(s, False, realm_id=realm)
        assert any("qauth_realms" in item for item in locked)
