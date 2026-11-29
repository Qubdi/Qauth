# SPDX-License-Identifier: Apache-2.0
"""Account export and deletion (privacy requests)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import TYPE_CHECKING, Any

from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from .. import events
from ..audit import NO_ACTOR, NO_CONTEXT, Actor, Events
from ..audit import realm_of as _realm_of
from ..config import RequestContext
from ..errors import InvalidCredentials, NotFound
from ..identity.impersonation import forbid_impersonated
from ..models import (
    INSTANCE_REALM_ID,
    ApiToken,
    AppEvent,
    AuditLog,
    AuthIdentity,
    AuthSession,
    EmailToken,
    EphemeralKey,
    IdempotencyKey,
    InstanceSetting,
    Invitation,
    InvitationRedemption,
    KnownAddress,
    KnownSignal,
    OidcGrant,
    OutboxMessage,
    PasswordHistory,
    ProjectMember,
    ProjectMfa,
    RecoveryCode,
    RefreshToken,
    RoleAssignment,
    ScimToken,
    ThrottleCounter,
    User,
    WebAuthnCredential,
)
from ..principal import Principal

log = logging.getLogger(__name__)
PENDING_PREFIX = "anonymise-pending:"
# PRIV-307: counters and marks whose key holds the person's id (hex) right after the prefix
THROTTLE_KEY_PREFIXES = (
    "pwchange:",
    "mfa:",
    "mfa-step:",
    "stepup:",
    "selfdelete:",
    "pmfa:",
    "pmfa-step:",
    "resend-verification:",
    "breach-recheck:",
)

if TYPE_CHECKING:
    from ..app import Qauth

EXPORT_AUDIT_PAGE = 1000  # rows read at a time; the export holds all of them


class Privacy:
    def __init__(self, q: Qauth) -> None:
        self.q = q

    async def export_user(self, session: AsyncSession, user_id: uuid.UUID) -> dict[str, Any]:
        """Everything qauth holds about a person, as plain data. Never includes password hashes,
        MFA secrets, recovery codes or token secrets (they are not readable even to us)."""
        user = await session.get(User, user_id)
        if user is None:
            raise NotFound("user_not_found")

        async def rows(model: Any, *where: Any) -> list[Any]:
            return list((await session.execute(select(model).where(*where))).scalars())

        # every row where the person acts or is the subject, a page at a time
        audit_rows: list[AuditLog] = []
        before: int | None = None
        while True:
            stmt = (
                select(AuditLog)
                .where(or_(AuditLog.actor_id == str(user_id), AuditLog.target_id == str(user_id)))
                .order_by(AuditLog.id.desc())
                .limit(EXPORT_AUDIT_PAGE)
            )
            if before is not None:
                stmt = stmt.where(AuditLog.id < before)
            page = list((await session.execute(stmt)).scalars())
            audit_rows.extend(page)
            if len(page) < EXPORT_AUDIT_PAGE:
                break
            before = page[-1].id
        return {
            "exported_at": self.q.clock().isoformat(),
            "profile": {
                "id": str(user.id),
                "email": user.email,
                "display_name": user.display_name,
                "status": user.status,
                "is_admin": user.is_admin,
                "email_verified": user.email_verified,
                "mfa_enabled": user.mfa_enabled,
                "created_at": user.created_at.isoformat(),
                "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
                "password_changed_at": user.password_changed_at.isoformat()
                if user.password_changed_at
                else None,
            },
            "roles": [
                {"role": r.role, "scope_type": r.scope_type, "scope_id": r.scope_id}
                for r in await rows(RoleAssignment, RoleAssignment.user_id == user_id)
            ],
            "sessions": [
                {
                    "id": str(s.id),
                    "auth_method": s.auth_method,
                    "idp_sid": s.idp_sid,
                    "impersonator_id": str(s.impersonator_id) if s.impersonator_id else None,
                    "created_at": s.created_at.isoformat(),
                    "last_seen_at": s.last_seen_at.isoformat(),
                    "ip": s.ip,
                    "user_agent": s.user_agent,
                    "revoked_at": s.revoked_at.isoformat() if s.revoked_at else None,
                }
                for s in await rows(AuthSession, AuthSession.user_id == user_id)
            ],
            "api_tokens": [
                {
                    "id": str(t.id),
                    "name": t.name,
                    "scopes": t.scopes,
                    "created_at": t.created_at.isoformat(),
                    "revoked": t.revoked_at is not None,
                }
                for t in await rows(ApiToken, ApiToken.user_id == user_id)
            ],
            "security_keys": [
                {"name": w.name, "created_at": w.created_at.isoformat()}
                for w in await rows(WebAuthnCredential, WebAuthnCredential.user_id == user_id)
            ],
            "sign_in_providers": [
                {"provider_id": str(i.provider_id), "subject": i.subject, "email": i.email}
                for i in await rows(AuthIdentity, AuthIdentity.user_id == user_id)
            ],
            # PRIV-308: the sign-in signals kept as hashes: only how many of each are listed
            "known_signals": {
                "devices": len(
                    await rows(
                        KnownSignal, KnownSignal.user_id == user_id, KnownSignal.kind == "device"
                    )
                ),
                "countries": len(
                    await rows(
                        KnownSignal, KnownSignal.user_id == user_id, KnownSignal.kind == "country"
                    )
                ),
                "addresses": len(await rows(KnownAddress, KnownAddress.user_id == user_id)),
            },
            "project_memberships": [
                {
                    "client_id": m.client_id,
                    "since": m.created_at.isoformat(),
                    "administrator": m.is_admin,
                }
                for m in await rows(ProjectMember, ProjectMember.user_id == user_id)
            ],
            "project_authenticators": [
                {"client_id": m.client_id, "enabled": m.enabled}
                for m in await rows(ProjectMfa, ProjectMfa.user_id == user_id)
            ],
            "invitations_redeemed": [
                {"invitation_id": str(r.invitation_id), "at": r.redeemed_at.isoformat()}
                for r in await rows(InvitationRedemption, InvitationRedemption.user_id == user_id)
            ],
            "invitations_created": [
                {"id": str(i.id), "role": i.role, "created_at": i.created_at.isoformat()}
                for i in await rows(Invitation, Invitation.created_by == user_id)
            ],
            # PRIV-018: queued mail (subject and state, not the body: it can hold a sign-in or
            # reset link), pending address changes, what was sent to apps, and the apps signed in to
            "queued_mail": [
                {"subject": m.subject, "status": m.status, "created_at": m.created_at.isoformat()}
                for m in await rows(OutboxMessage, OutboxMessage.to_address == user.email)
            ],
            "email_change_requests": [
                {
                    "purpose": t.purpose,
                    "new_email": t.new_email,
                    "created_at": t.created_at.isoformat(),
                    "used": t.used_at is not None,
                }
                for t in await rows(EmailToken, EmailToken.user_id == user_id)
            ],
            "app_events": [
                {
                    "client_id": e.client_id,
                    "event": e.event,
                    "status": e.status,
                    "created_at": e.created_at.isoformat(),
                    "data": e.data,
                }
                for e in await rows(AppEvent, AppEvent.user_id == user_id)
            ],
            "app_grants": [
                {
                    "client_id": g.client_id,
                    "session_id": str(g.session_id),
                    "created_at": g.created_at.isoformat(),
                }
                for g in await rows(
                    OidcGrant,
                    OidcGrant.session_id.in_(
                        select(AuthSession.id).where(AuthSession.user_id == user_id)
                    ),
                )
            ],
            "invitations_addressed": [
                {
                    "id": str(i.id),
                    "role": i.role,
                    "project": i.project,
                    "created_at": i.created_at.isoformat(),
                    "revoked": i.revoked_at is not None,
                }
                for i in await rows(Invitation, Invitation.email == user.email)
            ],
            "audit_events": [
                {
                    "id": r.id,
                    "occurred_at": r.occurred_at.isoformat(),
                    "event": r.event,
                    "outcome": r.outcome,
                    "as": "actor" if r.actor_id == str(user_id) else "subject",
                    # another person's address and browser are not this person's data
                    "ip": r.ip if r.actor_id == str(user_id) else "",
                    "user_agent": r.user_agent if r.actor_id == str(user_id) else "",
                }
                for r in audit_rows
            ],
        }

    async def delete_self(
        self,
        session: AsyncSession,
        principal: Principal,
        *,
        password: str,
        mfa_code: str | None = None,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """A person erases their own account: password (throttled) and, with MFA, a code. An
        account with no password (single sign-on only) proves itself with a fresh step-up, which
        for such a person means signing in again at the identity provider."""
        forbid_impersonated(principal)
        q, cfg = self.q, self.q.config
        user = await session.get(User, principal.user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.password_hash is None:
            q.stepup.require(principal)
            await q.mfa.require_code(session, user, mfa_code, ctx, principal)
            await self.delete_user(
                session,
                user.id,
                actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
                ctx=ctx,
            )
            return
        key = f"selfdelete:{user.id.hex}"
        now = q.clock()
        locked = await q.stores.throttle.check(session, key, now)
        if locked is not None or not await asyncio.to_thread(
            q.hasher.verify_or_dummy, user.password_hash, password
        ):
            if locked is None:
                await q.stores.throttle.fail(
                    session,
                    key,
                    limit=cfg.login_attempts,
                    window=cfg.login_window,
                    lockout=cfg.lockout_seconds,
                    now=now,
                )
            await session.commit()
            raise InvalidCredentials()
        await q.mfa.require_code(session, user, mfa_code, ctx, principal)
        await self.delete_user(
            session,
            user.id,
            actor=Actor("user", str(user.id), user.email, realm_id=_realm_of(user)),
            ctx=ctx,
        )

    async def _anonymise_pending(
        self, session: AsyncSession, pseudonym: str, user_id: str, hashes: list[str]
    ) -> bool:
        """Rewrite the audit rows of an erased person under the maintenance role and clear the
        marker. False when it failed (the marker stays)."""
        q = self.q
        assert q.audit.maintenance_factory is not None
        try:
            async with q.audit.maintenance_factory() as maintenance:
                await q.audit.anonymise(
                    maintenance, uuid.UUID(user_id), pseudonym, hashes, commit_slices=True
                )
                await maintenance.commit()
        except Exception as exc:  # noqa: BLE001
            # PRIV-302: the class only. A traceback's message can carry the SQL parameters
            # (the erased person's id) that this erasure is removing.
            log.error("audit anonymising of %s failed (%s)", pseudonym, type(exc).__name__)
            await session.rollback()
            return False
        await session.execute(
            delete(InstanceSetting).where(InstanceSetting.key == PENDING_PREFIX + pseudonym)
        )
        await session.commit()
        return True

    async def retry_pending_anonymisation(self, session: AsyncSession) -> int:
        """PRIV-016: erasures whose audit rewrite failed are finished here (a maintenance step)."""
        if self.q.audit.maintenance_factory is None:
            return 0
        rows = (
            (
                await session.execute(
                    select(InstanceSetting)
                    .where(InstanceSetting.key.like(PENDING_PREFIX + "%"))
                    .limit(20)
                )
            )
            .scalars()
            .all()
        )
        done = 0
        for row in list(rows):
            pseudonym = row.key.removeprefix(PENDING_PREFIX)
            value = dict(row.value)
            if await self._anonymise_pending(
                session, pseudonym, str(value["user_id"]), list(value["hashes"])
            ):
                done += 1
        return done

    async def delete_user(
        self,
        session: AsyncSession,
        user_id: uuid.UUID,
        *,
        actor: Actor = NO_ACTOR,
        ctx: RequestContext = NO_CONTEXT,
    ) -> None:
        """Erase an account. Its sessions, tokens, roles, MFA and identities are removed, and the
        audit trail is kept but anonymized: the person's id and email become a one-way pseudonym
        and their address and browser details are blanked. Never the last active admin."""
        q = self.q
        await q.accounts.lock_admins(session)
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            raise NotFound("user_not_found")
        if user.is_admin and user.status == "active":
            await q.accounts._require_another_admin(session, user)
        pseudonym = "deleted:" + q.keyed.hash(str(user_id))[:20]
        sids = list(
            (
                await session.execute(select(AuthSession.id).where(AuthSession.user_id == user_id))
            ).scalars()
        )
        live = list(
            (
                await session.execute(
                    select(AuthSession.id).where(
                        AuthSession.user_id == user_id, AuthSession.revoked_at.is_(None)
                    )
                )
            ).scalars()
        )
        # PRIV-015: support sessions this person ran as an admin no longer name them; SEC-442:
        # and they end, or the person they were run as would keep a session that is no longer
        # marked as a support session
        support = list(
            (
                await session.execute(
                    select(AuthSession.id).where(
                        AuthSession.impersonator_id == user_id, AuthSession.revoked_at.is_(None)
                    )
                )
            ).scalars()
        )
        await session.execute(
            update(AuthSession)
            .where(AuthSession.impersonator_id == user_id)
            .values(impersonator_id=None)
        )
        if support:
            await session.execute(
                update(AuthSession)
                .where(AuthSession.id.in_(support))
                .values(revoked_at=q.clock(), revoke_reason="impersonator_erased")
            )
        if sids:
            await session.execute(delete(RefreshToken).where(RefreshToken.session_id.in_(sids)))
        for model in (
            AuthSession,
            RecoveryCode,
            KnownAddress,
            KnownSignal,
            ApiToken,
            RoleAssignment,
            EmailToken,
            PasswordHistory,
            WebAuthnCredential,
            AuthIdentity,
            ProjectMember,
            ProjectMfa,
        ):
            await session.execute(delete(model).where(model.user_id == user_id))
        # PRIV-307: throttle counters and one-time marks keyed with the person's id
        hexid = user_id.hex
        for prefix in THROTTLE_KEY_PREFIXES:
            await session.execute(
                delete(ThrottleCounter).where(ThrottleCounter.key.like(f"{prefix}{hexid}%"))
            )
            await session.execute(
                delete(EphemeralKey).where(EphemeralKey.key.like(f"{prefix}{hexid}%"))
            )
        # PRIV-313: the stored answer to an admin creating this person holds their address and name
        await session.execute(
            delete(IdempotencyKey).where(IdempotencyKey.body.contains(str(user_id)))
        )
        await session.execute(
            update(ProjectMember).where(ProjectMember.added_by == user_id).values(added_by=None)
        )
        await session.execute(
            update(ScimToken).where(ScimToken.created_by == user_id).values(created_by=None)
        )
        # the audit rows are anonymised below (failed sign-ins keep a keyed hash of the address
        # typed, which is dropped for this person too)
        # PRIV-020: every address this person has had, not just the current one: those of earlier
        # address changes (the audit rows they acted in), single sign-on identities and changes
        # still waiting. Each is hashed under the previous secret key too, while it is rotated.
        addresses = {user.email}
        addresses.update(
            a
            for a in (
                await session.execute(
                    select(AuthIdentity.email).where(AuthIdentity.user_id == user_id)
                )
            ).scalars()
            if a
        )
        addresses.update(
            a
            for a in (
                await session.execute(
                    select(EmailToken.new_email).where(EmailToken.user_id == user_id)
                )
            ).scalars()
            if a
        )
        addresses.update(
            a
            for a in (
                await session.execute(
                    select(AuditLog.actor_email)
                    .where(AuditLog.actor_id == str(user_id), AuditLog.actor_email != "")
                    .distinct()
                )
            ).scalars()
            if a
        )
        mine = [h for a in sorted(addresses) for h in q.keyed.hashes(a)]
        separate = q.audit.maintenance_factory is not None
        if not separate:
            await q.audit.anonymise(session, user_id, pseudonym, mine)
        # SEC-116: an invitation that grants rights dies with its creator (once created_by is
        # cleared nobody can be asked whether they still hold the right)
        await session.execute(
            update(Invitation)
            .where(
                Invitation.created_by == user_id,
                Invitation.revoked_at.is_(None),
                or_(
                    Invitation.make_admin.is_(True),
                    Invitation.project_admin.is_(True),
                    Invitation.role.is_not(None),
                ),
            )
            .values(revoked_at=q.clock())
        )
        await session.execute(
            update(Invitation).where(Invitation.created_by == user_id).values(created_by=None)
        )
        # the address sits in other tables too: queued and sent mail, invitations made out to it,
        # and the record of which invitations this person redeemed
        # only this person's own pool: the same address in another pool is another person (SEC-150).
        # Rows made before the pool was recorded (None) are removed as before, to be safe.
        outbox_pool = or_(OutboxMessage.realm_id == user.realm_id, OutboxMessage.realm_id.is_(None))
        invite_pool = or_(Invitation.realm_id == user.realm_id, Invitation.realm_id.is_(None))
        await session.execute(
            delete(OutboxMessage).where(OutboxMessage.to_address.in_(addresses), outbox_pool)
        )
        await session.execute(
            update(Invitation)
            .where(Invitation.email == user.email, invite_pool, Invitation.revoked_at.is_(None))
            .values(revoked_at=q.clock())
        )
        await session.execute(
            update(Invitation)
            .where(Invitation.email == user.email, invite_pool)
            .values(email=pseudonym)
        )
        await session.execute(
            delete(InvitationRedemption).where(InvitationRedemption.user_id == user_id)
        )
        # PRIV-001: events still queued (or kept) about this person must not carry their address
        # and name to an app after the erasure; the event's own identity (the sub) is enough
        await session.execute(update(AppEvent).where(AppEvent.user_id == user_id).values(data={}))
        await q.app_events.enqueue(session, user, "user.deleted")  # before the person is gone
        in_instance_pool = user.realm_id == INSTANCE_REALM_ID
        await session.delete(user)
        if actor.id == str(user_id):
            # self-erasure: the row about it must not bring back the id, address or IP just removed
            actor = Actor("user", pseudonym)
            ctx = NO_CONTEXT
        q.audit.write(
            session,
            Events.USER_DELETED,
            actor=actor,
            ctx=ctx,
            target_type="user",
            target_id=pseudonym,
            details={"sessions_ended": len(live)},
        )
        if separate:
            # PRIV-016: written with the erasure, so a failure below is retried by maintenance
            session.add(
                InstanceSetting(
                    key=PENDING_PREFIX + pseudonym,
                    value={"user_id": str(user_id), "hashes": mine},
                )
            )
        if (
            in_instance_pool
        ):  # sinks only ever see QAuth's own pool; PRIV-314: saved with the erasure
            await q.sinks.queue_erasure_notices(session, user_id, pseudonym)
        await session.commit()
        # the audit rows are rewritten under the maintenance role once the account is gone; if that
        # fails the account stays erased, the error is logged and maintenance tries again
        if separate and not await self._anonymise_pending(session, pseudonym, str(user_id), mine):
            log.error("audit rewrite after erasing %s failed; maintenance retries", pseudonym)
        if support:
            await q.stores.revocation.revoke(support, q.config.access_ttl + 60)
        await q.sessions.notify_revoked(live, user_id, "user_deleted")
        await q.events.emit(events.USER_DELETED, user_id=user_id)
        await q.sinks.retry_erasure_notices(
            session
        )  # PRIV-314: last; the notices are queued already
