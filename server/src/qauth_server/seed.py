# SPDX-License-Identifier: Apache-2.0
"""First-start provisioning: what a deployment wants to exist, made when the server starts and it is missing.

`QAUTH_INIT_*` (see docs/SERVER.md) name an instance administrator and one app, with its id if the deployment
needs to know it before QAuth runs, and that app's first administrator. Each part is made only if it is not
there yet, so it is safe on every start and with several copies; nothing that exists is changed (a different
password in the settings later does nothing). Without those settings this does nothing."""

from __future__ import annotations

import logging

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from qauth import Qauth
from qauth.audit import Actor
from qauth.errors import AuthError
from qauth.models import INSTANCE_REALM_ID, OidcClient

from .settings import Settings

log = logging.getLogger("qauth.seed")
SEED_ACTOR = Actor(
    "system", "", "QAUTH_INIT"
)  # an empty id: invitations record who made them as a person id


def wanted(settings: Settings) -> bool:
    return bool(settings.init_admin_email or settings.init_app_name)


async def apply(q: Qauth, factory: async_sessionmaker[AsyncSession], settings: Settings) -> None:
    """Make what the `QAUTH_INIT_*` settings name and the database lacks. A copy that loses a race to another
    copy finds the rows there and goes on; a setting QAuth refuses (a weak password, a bad address) stops the start."""
    try:
        async with factory() as session:
            if settings.init_admin_email and settings.init_admin_password:
                await _admin(q, session, settings.init_admin_email, settings.init_admin_password)
            if settings.init_app_name:
                await _app(q, session, settings)
    except IntegrityError:
        log.info("another copy made the same accounts first; nothing more to do")


async def _admin(q: Qauth, session: AsyncSession, email: str, password: str) -> None:
    if await q.accounts.get_by_email(session, email) is not None:
        log.info("QAUTH_INIT_ADMIN_EMAIL: %s already has an account; left as it is", email)
        return
    await q.accounts.create_user(
        session,
        email=email,
        password=password,
        is_admin=True,
        must_change_password=False,
        actor=SEED_ACTOR,
    )
    log.info("made the instance administrator %s", email)


async def _app(q: Qauth, session: AsyncSession, settings: Settings) -> None:
    assert settings.init_app_name
    found = (
        await session.execute(
            select(OidcClient.client_id).where(
                OidcClient.client_id == settings.init_app_client_id
                if settings.init_app_client_id
                else OidcClient.name == settings.init_app_name.strip()[:120]
            )
        )
    ).scalar_one_or_none()
    if found is None:
        client, _ = await q.oidc.create_client(
            session,
            name=settings.init_app_name,
            redirect_uris=list(settings.init_app_redirect_uris),
            scopes=list(settings.init_app_scopes),
            public=True,
            post_logout_redirect_uris=list(settings.init_app_logout_uris),
            client_id=settings.init_app_client_id,
            actor=SEED_ACTOR,
        )
        found = client.client_id
        log.info("made the app %s (client id %s)", settings.init_app_name, found)
    else:
        log.info(
            "the app %s already exists (client id %s); left as it is", settings.init_app_name, found
        )
    if settings.init_app_admin_email and settings.init_app_admin_password:
        await _app_admin(
            q, session, found, settings.init_app_admin_email, settings.init_app_admin_password
        )


async def _app_admin(
    q: Qauth, session: AsyncSession, client_id: str, email: str, password: str
) -> None:
    realm = await q.realms.of_client(session, client_id)
    if realm is None or realm == INSTANCE_REALM_ID:
        raise AuthError("not_found", status=404)
    if await q.accounts.get_by_email(session, email, realm) is not None:
        log.info(
            "QAUTH_INIT_APP_ADMIN_EMAIL: %s already has an account in %s; left as it is",
            email,
            client_id,
        )
        return
    # the same two steps a person takes: an administrator's invitation to the app, then accepting it
    _, token = await q.invitations.create(
        session,
        project_admin=True,
        scope_type="project",
        scope_id=client_id,
        email=email,
        max_uses=1,
        project=client_id,
        actor=SEED_ACTOR,
    )
    await q.accounts.register(session, token=token, email=email, password=password)
    log.info("made %s the first administrator of %s", email, client_id)
