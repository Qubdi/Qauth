# SPDX-License-Identifier: Apache-2.0
"""qauth as an OpenID Connect provider ("one login for several products"). Off by default.

Authorization code flow with PKCE (S256, required for every client). Clients are registered by an
admin with exact redirect URIs. Tokens are signed with the same Ed25519 keys as everything else
(`id_token_signing_alg_values_supported: ["EdDSA"]`). The ID token says who the person is (`sub`, email, name) and nothing about what they may do:
each product keeps its own roles, keyed on `sub`.

A product opens its own session after verifying the ID token. One that wants to stay signed in
past the short access token asks for the `offline_access` scope (and its client is allowed it) and
gets a refresh token: it is bound to the sign-in it came from, lives while that session does, is
replaced on every use, and is withdrawn if one is used twice. A product can end its session here
(RP-initiated logout: `end_session_endpoint`) and withdraw a refresh token (`revocation_endpoint`).
"""

from __future__ import annotations

import re
import secrets
import uuid
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..config import RequestContext
from ..errors import AuthError, Conflict, NotFound
from ..invalidation import ORIGINS
from ..models import (
    AppEvent,
    InstanceSetting,
    Invitation,
    OidcClient,
    OidcGrant,
    OidcRefreshToken,
    ProjectMember,
    ProjectMfa,
    Realm,
    User,
)
from ..operations.sinks import ensure_public_host
from ..tenancy.app_events import check_uri
from ..tokens import hash_token, new_opaque_token
from .oidc_provider_common import (
    ERASE_BATCH,
    ERASE_PREFIX,
    INLINE_ERASE_LIMIT,
    RETIRED_SCOPES,
    SCOPES,
    valid_redirect_uri,
)

if TYPE_CHECKING:
    from ..app import Qauth


# an id a deployment chooses for an app (QAUTH_INIT_APP_CLIENT_ID): not one that could be taken for a generated "c_<hex>" id
CHOSEN_CLIENT_ID = re.compile(r"(?!c_[0-9a-f]{24}$)[A-Za-z0-9][A-Za-z0-9._-]{2,63}")


class ClientsMixin:
    """OidcProvider: clients (split out of oidc_provider.py, REPO-031)."""

    if TYPE_CHECKING:  # what OidcProvider (the class this is mixed into) provides
        q: Qauth

        def _require_enabled(self) -> None: ...

    # ---- clients (admin) ----

    async def create_client(
        self,
        session: AsyncSession,
        *,
        name: str,
        redirect_uris: list[str],
        scopes: list[str] | None = None,
        public: bool = False,
        backchannel_logout_uri: str | None = None,
        post_logout_redirect_uris: list[str] | None = None,
        lifecycle_uri: str | None = None,
        realm_id: uuid.UUID | None = None,
        client_id: str | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> tuple[OidcClient, str | None]:
        """Register a product. Returns the client and its secret (shown once; None for a public
        client, which relies on PKCE alone). `realm_id` puts it in a group (its people are shared
        with the group's other apps); without it the app gets a pool of its own. `client_id` picks the
        app's id instead of a generated one (for a deployment that knows it before QAuth runs:
        `QAUTH_INIT_APP_CLIENT_ID`); the admin API never takes one."""
        self._require_enabled()
        if client_id is not None:
            if not CHOSEN_CLIENT_ID.fullmatch(client_id):
                raise AuthError("invalid_client_id", status=422)
            if await self.q.realms.of_client(session, client_id) is not None:
                raise AuthError("client_id_taken", status=409)
        if not name.strip() or not redirect_uris or len(redirect_uris) > 10:
            raise AuthError("invalid_client_settings", status=422)
        if not all(valid_redirect_uri(u) for u in redirect_uris):
            raise AuthError("invalid_redirect_uri", status=422)
        granted = [x for x in (scopes or ["openid", "profile", "email"]) if x not in RETIRED_SCOPES]
        if "openid" not in granted or not set(granted) <= set(SCOPES):
            raise AuthError("invalid_scope", status=422)
        if backchannel_logout_uri is not None:
            if not valid_redirect_uri(backchannel_logout_uri):
                raise AuthError("invalid_logout_uri", status=422)
            host = urlsplit(backchannel_logout_uri).hostname or ""
            await ensure_public_host(host, allow_private=self.q.config.allow_private_webhooks)
        logout_to = list(post_logout_redirect_uris or [])
        if len(logout_to) > 10 or not all(valid_redirect_uri(u) for u in logout_to):
            raise AuthError("invalid_redirect_uri", status=422)
        if lifecycle_uri:
            await check_uri(self.q, lifecycle_uri)
        secret = None if public else new_opaque_token(32)
        if realm_id is None:
            realm = await self.q.realms.new_standalone(session, name)
            await session.flush()  # the pool row must exist before the app that points at it
        else:
            realm = await self.q.realms.get(session, realm_id)
            if realm.kind != "group":
                raise AuthError("invalid_realm", status=422)
        client = OidcClient(
            client_id=client_id or "c_" + secrets.token_hex(12),
            realm_id=realm.id,
            name=name.strip()[:120],
            secret_hash=hash_token(secret) if secret else None,
            redirect_uris=list(redirect_uris),
            scopes=granted,
            backchannel_logout_uri=backchannel_logout_uri,
            post_logout_redirect_uris=logout_to,
            lifecycle_uri=lifecycle_uri or None,
            enabled=True,
            created_at=self.q.clock(),
        )
        if realm_id is None:
            # the defaults for new apps are copied into an app with its own people: changing them
            # later leaves it alone (an app that joins a group follows the group's choices)
            client.policy = {"mfa": (await self.q.projects.defaults(session))["mfa"]}
        session.add(client)
        self.q.audit.write(
            session,
            Events.OIDC_CLIENT,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client.client_id,
            details={"name": client.name, "action": "created", "public": public},
            realm_id=client.realm_id,
        )
        await session.commit()
        return client, secret

    async def list_clients(self, session: AsyncSession) -> list[OidcClient]:
        return list((await session.execute(select(OidcClient).order_by(OidcClient.name))).scalars())

    async def _client(
        self, session: AsyncSession, client_id: str, *, lock: bool = False
    ) -> OidcClient | None:
        stmt = select(OidcClient).where(OidcClient.client_id == client_id)
        if lock:
            stmt = stmt.with_for_update()
        return (await session.execute(stmt)).scalar_one_or_none()

    async def update_client(
        self,
        session: AsyncSession,
        client_id: str,
        *,
        redirect_uris: list[str] | None = None,
        enabled: bool | None = None,
        rotate_secret: bool = False,
        lifecycle_uri: str | None = None,
        post_logout_redirect_uris: list[str] | None = None,
        scopes: list[str] | None = None,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> tuple[OidcClient, str | None]:
        """`lifecycle_uri`: an address to set it to, "" to stop sending events, None to leave it."""
        client = await self._client(session, client_id, lock=True)
        if client is None:
            raise NotFound("client_not_found")
        secret = None
        before = {
            "redirect_uris": list(client.redirect_uris or []),
            "scopes": list(client.scopes or []),
        }
        if redirect_uris is not None:
            if (
                not redirect_uris
                or len(redirect_uris) > 10
                or not all(valid_redirect_uri(u) for u in redirect_uris)
            ):
                raise AuthError("invalid_redirect_uri", status=422)
            client.redirect_uris = list(redirect_uris)
        if post_logout_redirect_uris is not None:
            if len(post_logout_redirect_uris) > 10 or not all(
                valid_redirect_uri(u) for u in post_logout_redirect_uris
            ):
                raise AuthError("invalid_redirect_uri", status=422)
            client.post_logout_redirect_uris = list(post_logout_redirect_uris)
        if scopes is not None:
            granted = [x for x in scopes if x not in RETIRED_SCOPES]
            if "openid" not in granted or not set(granted) <= set(SCOPES):
                raise AuthError("invalid_scope", status=422)
            client.scopes = granted
        if lifecycle_uri is not None:
            client.lifecycle_uri = await check_uri(self.q, lifecycle_uri) if lifecycle_uri else None
        if enabled is not None:
            client.enabled = enabled
        if rotate_secret:
            if client.secret_hash is None:
                raise Conflict("public_client_has_no_secret")
            secret = new_opaque_token(32)
            client.secret_hash = hash_token(secret)
        self.q.audit.write(
            session,
            Events.OIDC_CLIENT,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={
                "action": "updated",
                "enabled": client.enabled,
                "rotated": rotate_secret,
                "lifecycle": client.lifecycle_uri is not None,
                "redirect_uris": list(client.redirect_uris or []),
                "scopes": list(client.scopes or []),
                "previous": before,
            },
            realm_id=client.realm_id,
        )
        await session.commit()
        await self.q.invalidation.announce(ORIGINS)  # an app turned on or off changes who may call
        return client, secret

    async def delete_client(
        self,
        session: AsyncSession,
        client_id: str,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        client = await self._client(session, client_id, lock=True)
        if client is None:
            raise NotFound("client_not_found")
        # an open invitation to the project can no longer be redeemed (the member row needs it)
        await session.execute(
            update(Invitation)
            .where(Invitation.project == client_id, Invitation.revoked_at.is_(None))
            .values(revoked_at=self.q.clock())
        )
        await session.execute(delete(OidcGrant).where(OidcGrant.client_id == client_id))
        await session.execute(
            delete(OidcRefreshToken).where(OidcRefreshToken.client_id == client_id)
        )
        await session.execute(delete(ProjectMember).where(ProjectMember.client_id == client_id))
        await session.execute(delete(ProjectMfa).where(ProjectMfa.client_id == client_id))
        await session.execute(delete(AppEvent).where(AppEvent.client_id == client_id))
        realm_id = client.realm_id
        # An app's own pool goes with it, people included (they could not be used anywhere else).
        # A group stays: its other apps and its people are still there. The people are erased
        # first, each in its own commit and while the app still exists, so a failure leaves a
        # app that can be deleted again instead of people nobody can reach (DB-032).
        realm = await session.get(Realm, realm_id)
        standalone = realm is not None and realm.kind == "standalone"
        queued = False
        if standalone:
            await session.commit()
            # SRV-119: a small pool is erased right here. A large one is queued (a marker row in
            # the settings table, no schema change) and the housekeeping job erases its people in
            # batches, so the request does not run thousands of deletions.
            ids = list(
                (
                    await session.execute(
                        select(User.id)
                        .where(User.realm_id == realm_id)
                        .limit(INLINE_ERASE_LIMIT + 1)
                    )
                ).scalars()
            )
            queued = len(ids) > INLINE_ERASE_LIMIT
            if not queued:
                for user_id in ids:
                    await self.q.privacy.delete_user(session, user_id, actor=actor, ctx=ctx)
            client = await self._client(session, client_id, lock=True)
            if client is None:  # deleted by someone else meanwhile
                return
            await session.execute(delete(AppEvent).where(AppEvent.client_id == client_id))
        await session.delete(client)
        await session.execute(
            delete(InstanceSetting).where(InstanceSetting.key == f"email:{client_id}")
        )  # its own SMTP settings go with it
        self.q.audit.write(
            session,
            Events.OIDC_CLIENT,
            actor=actor,
            ctx=ctx,
            target_type="oidc_client",
            target_id=client_id,
            details={"action": "deleted"},
            realm_id=client.realm_id,  # SEC-331: the pool's own log shows it
        )
        if standalone and realm is not None:
            if queued:
                session.add(
                    InstanceSetting(key=ERASE_PREFIX + str(realm_id), value={"queued": True})
                )
            else:
                await self.q.realms.erase_pool_rows(session, realm_id)
                await session.flush()
                await session.delete(realm)
        await session.commit()
        await self.q.invalidation.announce(ORIGINS)

    async def erase_queued_pools(self, session: AsyncSession, *, batch: int = ERASE_BATCH) -> int:
        """Housekeeping for SRV-119: erase up to `batch` people from each queued pool; a pool that
        is empty afterwards is removed with its marker. Returns how many people were erased."""
        erased = 0
        markers = (
            (
                await session.execute(
                    select(InstanceSetting.key).where(InstanceSetting.key.like(ERASE_PREFIX + "%"))
                )
            )
            .scalars()
            .all()
        )
        for key in markers:
            try:
                realm_id = uuid.UUID(key[len(ERASE_PREFIX) :])
            except ValueError:
                continue
            ids = list(
                (
                    await session.execute(
                        select(User.id).where(User.realm_id == realm_id).limit(batch)
                    )
                ).scalars()
            )
            for user_id in ids:
                try:
                    await self.q.privacy.delete_user(session, user_id)
                except NotFound:
                    continue
                erased += 1
            if len(ids) < batch:  # that was the last of them
                await self.q.realms.erase_pool_rows(session, realm_id)
                await session.flush()
                realm = await session.get(Realm, realm_id)
                if realm is not None:
                    await session.delete(realm)
                await session.execute(delete(InstanceSetting).where(InstanceSetting.key == key))
            await session.commit()
        return erased
