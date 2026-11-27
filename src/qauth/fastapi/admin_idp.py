# SPDX-License-Identifier: Apache-2.0
"""Routes of admin: idp (split out of admin.py, REPO-031)."""

import uuid
from typing import Any

from fastapi import Response

from ..errors import NotFound
from ..models import (
    INSTANCE_REALM_ID,
)
from . import schemas as sc


def install(d: Any) -> None:
    """Add these routes. `d` carries what the builder has made so far."""
    CtxDep = d.CtxDep
    IdpWriter = d.IdpWriter
    InstanceAdminReader = d.InstanceAdminReader
    ProjectSsoReader = d.ProjectSsoReader
    ProjectSsoWriter = d.ProjectSsoWriter
    SessionDep = d.SessionDep
    SettingsReader = d.SettingsReader
    SettingsWriter = d.SettingsWriter
    actor_of = d.actor_of
    q = d.q
    realm_of_app = d.realm_of_app
    router = d.router

    # --- risk-based sign-in: what a sign-in from a new device or country leads to ---

    @router.get("/risk")
    async def get_risk(_: SettingsReader, session: SessionDep) -> sc.RiskOut:
        return sc.RiskOut(**await q.risk.policy(session, INSTANCE_REALM_ID))

    @router.put("/risk")
    async def put_risk(
        body: sc.RiskIn, admin: SettingsWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.RiskOut:
        return sc.RiskOut(
            **await q.risk.set_policy(
                session, INSTANCE_REALM_ID, body.mode, actor=actor_of(admin), ctx=ctx
            )
        )

    # an app's or group's own people: their own administrators choose
    @router.get("/projects/{client_id}/risk")
    async def get_project_risk(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> sc.RiskOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return sc.RiskOut(**await q.risk.policy(session, realm))

    @router.put("/projects/{client_id}/risk")
    async def put_project_risk(
        client_id: str,
        body: sc.RiskIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.RiskOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return sc.RiskOut(
            **await q.risk.set_policy(session, realm, body.mode, actor=actor_of(admin), ctx=ctx)
        )

    # --- SCIM: a key for a company directory to keep one pool of people in step ---

    def scim_out(row: Any, token: str | None = None) -> sc.ScimTokenOut:
        base = (q.config.public_url or "").rstrip("/") + "/auth/scim/v2"
        return sc.ScimTokenOut(
            id=str(row.id),
            name=row.name,
            created_at=row.created_at,
            last_used_at=row.last_used_at,
            token=token,
            base_url=base if token else None,
        )

    @router.get("/scim-tokens")
    async def list_scim_tokens(
        _: InstanceAdminReader, session: SessionDep
    ) -> list[sc.ScimTokenOut]:
        return [scim_out(r) for r in await q.scim.tokens(session, INSTANCE_REALM_ID)]

    @router.post("/scim-tokens", status_code=201)
    async def create_scim_token(
        body: sc.ScimTokenIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.ScimTokenOut:
        row, token = await q.scim.create_token(
            session, INSTANCE_REALM_ID, body.name, actor=actor_of(admin), ctx=ctx
        )
        return scim_out(row, token)

    @router.delete("/scim-tokens/{token_id}", status_code=204)
    async def revoke_scim_token(
        token_id: uuid.UUID, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.scim.revoke_token(
            session, INSTANCE_REALM_ID, token_id, actor=actor_of(admin), ctx=ctx
        )
        return Response(status_code=204)

    # an app's pool (its group's, if it is in one): only the pool's own administrators, like its
    # identity provider, because the directory decides who has an account there
    @router.get("/projects/{client_id}/scim-tokens")
    async def list_project_scim_tokens(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> list[sc.ScimTokenOut]:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        return [scim_out(r) for r in await q.scim.tokens(session, realm)]

    @router.post("/projects/{client_id}/scim-tokens", status_code=201)
    async def create_project_scim_token(
        client_id: str,
        body: sc.ScimTokenIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.ScimTokenOut:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        row, token = await q.scim.create_token(
            session, realm, body.name, actor=actor_of(admin), ctx=ctx
        )
        return scim_out(row, token)

    @router.delete("/projects/{client_id}/scim-tokens/{token_id}", status_code=204)
    async def revoke_project_scim_token(
        client_id: str,
        token_id: uuid.UUID,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> Response:
        realm = await q.realms.of_client(session, client_id)
        if realm is None:
            raise NotFound("not_found")
        await q.scim.revoke_token(session, realm, token_id, actor=actor_of(admin), ctx=ctx)
        return Response(status_code=204)

    # --- single sign-on providers (settings permission, step-up for changes) ---

    def provider_out(p: Any) -> sc.SsoProviderOut:
        return sc.SsoProviderOut(
            slug=p.slug,
            label=p.label,
            issuer=p.issuer,
            client_id=p.client_id,
            scopes=p.scopes,
            allowed_domains=p.allowed_domains,
            enabled=p.enabled,
            auto_create=p.auto_create,
        )

    @router.get("/sso-providers")
    async def list_sso_providers(_: SettingsReader, session: SessionDep) -> list[sc.SsoProviderOut]:
        return [provider_out(p) for p in await q.sso.list_providers(session)]

    @router.post("/sso-providers", status_code=201)
    async def create_sso_provider(
        body: sc.SsoProviderIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SsoProviderOut:
        provider = await q.sso.create_provider(
            session,
            slug=body.slug,
            label=body.label,
            issuer=body.issuer,
            client_id=body.client_id,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.patch("/sso-providers/{slug}")
    async def update_sso_provider(
        slug: str,
        body: sc.SsoProviderPatchIn,
        admin: IdpWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.SsoProviderOut:
        provider = await q.sso.update_provider(
            session,
            slug,
            label=body.label,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            realm_id=INSTANCE_REALM_ID,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.delete("/sso-providers/{slug}", status_code=204)
    async def delete_sso_provider(
        slug: str, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.sso.delete_provider(
            session, slug, realm_id=INSTANCE_REALM_ID, actor=actor_of(admin), ctx=ctx
        )
        return Response(status_code=204)

    @router.post("/sso-providers/{slug}/test")
    async def test_sso_provider(
        slug: str, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SsoTestOut:
        return sc.SsoTestOut(
            **await q.sso.test_provider(session, slug, actor=actor_of(admin), ctx=ctx)
        )

    @router.get("/projects/{client_id}/sso-providers")
    async def list_project_sso_providers(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> list[sc.SsoProviderOut]:
        realm = await realm_of_app(session, client_id)
        return [provider_out(p) for p in await q.sso.list_providers(session, realm)]

    @router.post("/projects/{client_id}/sso-providers", status_code=201)
    async def create_project_sso_provider(
        client_id: str,
        body: sc.SsoProviderIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.SsoProviderOut:
        provider = await q.sso.create_provider(
            session,
            slug=body.slug,
            label=body.label,
            issuer=body.issuer,
            client_id=body.client_id,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            realm_id=await realm_of_app(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.patch("/projects/{client_id}/sso-providers/{slug}")
    async def update_project_sso_provider(
        client_id: str,
        slug: str,
        body: sc.SsoProviderPatchIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.SsoProviderOut:
        provider = await q.sso.update_provider(
            session,
            slug,
            label=body.label,
            client_secret=body.client_secret,
            scopes=body.scopes,
            allowed_domains=body.allowed_domains,
            enabled=body.enabled,
            auto_create=body.auto_create,
            realm_id=await realm_of_app(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return provider_out(provider)

    @router.delete("/projects/{client_id}/sso-providers/{slug}", status_code=204)
    async def delete_project_sso_provider(
        client_id: str, slug: str, admin: ProjectSsoWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await q.sso.delete_provider(
            session,
            slug,
            realm_id=await realm_of_app(session, client_id),
            actor=actor_of(admin),
            ctx=ctx,
        )
        return Response(status_code=204)

    @router.post("/projects/{client_id}/sso-providers/{slug}/test")
    async def test_project_sso_provider(
        client_id: str, slug: str, admin: ProjectSsoWriter, session: SessionDep, ctx: CtxDep
    ) -> sc.SsoTestOut:
        return sc.SsoTestOut(
            **await q.sso.test_provider(
                session,
                slug,
                realm_id=await realm_of_app(session, client_id),
                actor=actor_of(admin),
                ctx=ctx,
            )
        )

    async def retention_out(session: Any, client_id: str) -> sc.RetentionOut:
        realm = await realm_of_app(session, client_id)
        custom = await q.audit_retention.custom(session, realm)
        return sc.RetentionOut(
            days=custom or q.config.audit_retention_days,
            custom=custom is not None,
            default_days=q.config.audit_retention_days,
        )

    @router.get("/projects/{client_id}/audit-retention")
    async def get_project_audit_retention(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> sc.RetentionOut:
        return await retention_out(session, client_id)

    @router.put("/projects/{client_id}/audit-retention")
    async def put_project_audit_retention(
        client_id: str,
        body: sc.RetentionIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.RetentionOut:
        """How long this app's (or group's) activity log is kept, 30 days to 10 years. It applies
        to the whole pool; without a number the default of the instance applies."""
        await q.audit_retention.set(
            session,
            await realm_of_app(session, client_id),
            body.days,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return await retention_out(session, client_id)

    @router.get("/projects/{client_id}/password-login")
    async def get_project_password_login(
        client_id: str, _: ProjectSsoReader, session: SessionDep
    ) -> sc.PoolPasswordLoginOut:
        realm = await realm_of_app(session, client_id)
        return sc.PoolPasswordLoginOut(
            enabled=await q.sso.password_login_enabled(session, realm),
            providers=sum(1 for p in await q.sso.list_providers(session, realm) if p.enabled),
        )

    @router.put("/projects/{client_id}/password-login")
    async def put_project_password_login(
        client_id: str,
        body: sc.PasswordLoginIn,
        admin: ProjectSsoWriter,
        session: SessionDep,
        ctx: CtxDep,
    ) -> sc.PoolPasswordLoginOut:
        """Require single sign-on for this app's or group's people (`enabled: false`), or allow
        passwords again. Refused until a provider of this pool works and you have signed in
        through one yourself. The pool's administrators can always still use a password."""
        await q.sso.set_password_login(
            session,
            body.enabled,
            realm_id=await realm_of_app(session, client_id),
            actor_user_id=admin.user_id,
            actor=actor_of(admin),
            ctx=ctx,
        )
        return await get_project_password_login(client_id, admin, session)

    @router.put("/password-login", status_code=204)
    async def put_password_login(
        body: sc.PasswordLoginIn, admin: IdpWriter, session: SessionDep, ctx: CtxDep
    ) -> Response:
        """Switch password sign-in off (SSO only) or on. `qauth enable-password-login` reverses
        it from the command line if the identity provider ever breaks."""
        await q.sso.set_password_login(
            session, body.enabled, actor_user_id=admin.user_id, actor=actor_of(admin), ctx=ctx
        )
        return Response(status_code=204)
