# SPDX-License-Identifier: Apache-2.0
import httpx
import pyotp
import pytest
from sqlalchemy import func, select

from http_helpers import PW, Factory, bearer, bootstrap, build, login, make_user, signed_in
from qauth import RequestContext
from qauth.errors import Conflict, InvalidCredentials, InvalidToken, NotFound
from qauth.models import (
    ApiToken,
    AuditLog,
    AuthSession,
    KnownAddress,
    RecoveryCode,
    RefreshToken,
    RoleAssignment,
    User,
)

HOME = RequestContext(ip="198.51.100.1", user_agent="UA-secret-browser")


async def lived_in(q, s, email="ann@example.com", **kw):  # type: ignore[no-untyped-def]
    """A person who has signed in, got a role, an API token, MFA and an invitation sent."""
    user = await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, **kw
    )
    login = await q.sessions.login(s, email=email, password=PW, ctx=HOME)
    principal = await q.sessions.authenticate(s, login.tokens.access_token)
    await q.rbac.assign(s, user.id, "member", None or __import__("qauth").Scope("workspace", "w1"))
    _, secret = await q.api_tokens.create(s, principal, name="ci", scopes=["qauth.audit.read"])
    start = await q.mfa.begin_enrollment(s, principal)
    await q.mfa.confirm_enrollment(
        s, principal, pyotp.TOTP(start.secret).at(int(q.clock().timestamp()))
    )
    await q.invitations.create(
        s, actor=__import__("qauth").audit.Actor("user", str(user.id), email)
    )
    return user, login.tokens, secret


async def count(s, model) -> int:  # type: ignore[no-untyped-def]
    return (await s.execute(select(func.count()).select_from(model))).scalar_one()


async def test_export_has_everything_and_no_secrets(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user, tokens, secret = await lived_in(q, s)
        data = await q.privacy.export_user(s, user.id)
        assert (
            data["profile"]["email"] == "ann@example.com" and data["profile"]["mfa_enabled"] is True
        )
        assert data["roles"] == [{"role": "member", "scope_type": "workspace", "scope_id": "w1"}]
        assert data["sessions"][0]["ip"] == HOME.ip and data["api_tokens"][0]["name"] == "ci"
        assert len(data["invitations_created"]) == 1
        assert {e["event"] for e in data["audit_events"]} >= {
            "auth.sign_in",
            "mfa.enrolled",
            "api_token.created",
        }
        text = str(data)
        row = await s.get(User, user.id)
        for secret_value in (
            row.password_hash,
            row.mfa_secret_enc,
            tokens.refresh_token,
            tokens.access_token,
            secret.split("_", 2)[2],
        ):
            assert secret_value not in text
        assert "$argon2" not in text and "password_hash" not in text
        with pytest.raises(NotFound):
            await q.privacy.export_user(s, __import__("uuid").uuid4())


async def test_deleting_removes_the_account_and_anonymizes_the_audit_trail(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    seen = []
    q.events.on("user.deleted", lambda **kw: seen.append(kw["user_id"]))
    async with session_factory() as s:
        ann, tokens, secret = await lived_in(q, s)
        bob = await q.accounts.create_user(
            s, email="bob@example.com", password=PW, must_change_password=False
        )
        await q.sessions.login(
            s,
            email="bob@example.com",
            password=PW,
            ctx=RequestContext(ip="203.0.113.5", user_agent="UA-bob"),
        )
        ann_id = str(ann.id)
        await q.privacy.delete_user(
            s, ann.id, actor=__import__("qauth").audit.Actor("system", "cli")
        )

        assert await s.get(User, ann.id) is None and seen == [ann.id]
        for model in (AuthSession, RecoveryCode, KnownAddress, ApiToken, RoleAssignment):
            rows = (await s.execute(select(model))).scalars().all()
            assert all(getattr(r, "user_id", None) != ann.id for r in rows), model
        assert await count(s, RefreshToken) == 1  # only Bob's remains
        with pytest.raises(InvalidToken):
            await q.sessions.authenticate(s, tokens.access_token)
        with pytest.raises(InvalidToken):
            await q.sessions.refresh(s, tokens.refresh_token)
        with pytest.raises(InvalidToken):
            await q.api_tokens.authenticate(s, secret, ctx=HOME)
        rows = (await s.execute(select(AuditLog))).scalars().all()
        everything = str(
            [(r.actor_id, r.actor_email, r.target_id, r.ip, r.user_agent, r.details) for r in rows]
        )
        assert ann_id not in everything and "ann@example.com" not in everything
        assert "UA-secret-browser" not in everything and HOME.ip not in everything
        pseudonyms = {r.actor_id for r in rows if r.actor_id.startswith("deleted:")}
        assert len(pseudonyms) == 1  # one stable pseudonym, so the trail still hangs together
        assert any(r.event == "user.deleted" and r.target_id in pseudonyms for r in rows)
        bobs = [r for r in rows if r.actor_id == str(bob.id)]
        assert bobs and all(
            r.actor_email == "bob@example.com" and r.user_agent == "UA-bob" for r in bobs
        )


async def test_the_last_active_admin_cannot_be_deleted(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        a = await q.accounts.create_user(s, email="a@example.com", password=PW, is_admin=True)
        b = await q.accounts.create_user(s, email="b@example.com", password=PW, is_admin=True)
        with pytest.raises(Conflict) as err:
            await q.privacy.delete_user(s, b.id)  # fine: a stays
            await q.privacy.delete_user(s, a.id)  # now a is the last one
        assert err.value.code == "last_admin"
        assert await s.get(User, a.id) is not None


async def test_self_deletion_needs_the_password_and_the_code(
    q, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        login = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        with pytest.raises(InvalidCredentials):
            await q.privacy.delete_self(s, principal, password="wrong wrong wrong")
        assert await s.get(User, user.id) is not None
        start = await q.mfa.begin_enrollment(s, principal)
        await q.mfa.confirm_enrollment(
            s, principal, pyotp.TOTP(start.secret).at(int(clock().timestamp()))
        )
        clock.advance(seconds=30)
        with pytest.raises(Exception, match="mfa_required"):
            await q.privacy.delete_self(s, principal, password=PW)
        await q.privacy.delete_self(
            s,
            principal,
            password=PW,
            mfa_code=pyotp.TOTP(start.secret).at(int(clock().timestamp())),
        )
        assert await s.get(User, user.id) is None


async def test_self_deletion_is_throttled(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(login_attempts=2)
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        login = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        for _ in range(2):
            with pytest.raises(InvalidCredentials):
                await q.privacy.delete_self(s, principal, password="wrong wrong wrong")
        with pytest.raises(InvalidCredentials):  # locked: even the right password is refused
            await q.privacy.delete_self(s, principal, password=PW)
        assert await s.get(User, user.id) is not None


async def test_privacy_endpoints(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        await bootstrap(c)
        admin = await signed_in(c)
        victim = await make_user(c, "v@example.com", must_change_password=False)
        mine = await signed_in(c, "v@example.com")
        early = await c.get("/auth/me/export", headers=bearer(mine))
        assert early.status_code == 403 and early.json()["error"]["code"] == "step_up_required"
        assert (await c.get("/auth/me/export")).status_code == 401

        r = await c.request("DELETE", "/auth/me", headers=bearer(mine), json={"password": PW})
        assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
        await c.post("/auth/step-up", headers=bearer(mine), json={"password": PW})
        export = await c.get("/auth/me/export", headers=bearer(mine))
        assert export.status_code == 200 and export.json()["profile"]["email"] == "v@example.com"
        wrong = await c.request(
            "DELETE", "/auth/me", headers=bearer(mine), json={"password": "wrong wrong wrong"}
        )
        assert wrong.status_code == 401
        assert (
            await c.get("/auth/admin/users/" + str(victim.id) + "/export", headers=bearer(admin))
        ).json()["error"]["code"] == "step_up_required"
        await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
        assert (
            await c.get(f"/auth/admin/users/{victim.id}/export", headers=bearer(admin))
        ).status_code == 200
        gone = await c.request("DELETE", "/auth/me", headers=bearer(mine), json={"password": PW})
        assert gone.status_code == 204
        assert (await c.get("/auth/me", headers=bearer(mine))).status_code == 401
        assert (await login(c, "v@example.com")).status_code == 401

        other = await make_user(c, "o@example.com", must_change_password=False)
        assert (
            await c.delete(f"/auth/admin/users/{other.id}", headers=bearer(admin))
        ).status_code == 204
        me = (await c.get("/auth/me", headers=bearer(admin))).json()["user"]["id"]
        assert (
            await c.delete(f"/auth/admin/users/{me}", headers=bearer(admin))
        ).status_code == 409  # not yourself


async def test_export_covers_memberships_and_rows_about_the_person(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    from qauth.audit import Actor
    from qauth.models import OidcClient, ProjectMember

    async with session_factory() as s:
        user, _, _ = await lived_in(q, s)
        realm = await q.realms.new_standalone(s, "Shop")
        await s.flush()
        s.add(OidcClient(client_id="c_shop", name="Shop", realm_id=realm.id, created_at=q.clock()))
        await s.flush()
        s.add(ProjectMember(user_id=user.id, client_id="c_shop", created_at=q.clock()))
        q.audit.write(
            s,
            "user.disabled",
            actor=Actor("user", "someone-else", "admin@example.com"),
            ctx=RequestContext(ip="203.0.113.9"),
            target_type="user",
            target_id=str(user.id),
        )
        await s.commit()
        data = await q.privacy.export_user(s, user.id)
        assert data["project_memberships"][0]["client_id"] == "c_shop"
        about = [e for e in data["audit_events"] if e["event"] == "user.disabled"]
        assert about and about[0]["as"] == "subject" and about[0]["ip"] == ""  # not their address


async def test_erasure_removes_memberships_added_by_links_and_failed_sign_in_hashes(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    from qauth.models import OidcClient, ProjectMember

    async with session_factory() as s:
        user, _, _ = await lived_in(q, s)
        realm = await q.realms.new_standalone(s, "Shop")
        await s.flush()
        s.add(OidcClient(client_id="c_shop", name="Shop", realm_id=realm.id, created_at=q.clock()))
        await s.flush()
        other = await q.accounts.create_user(
            s, email="o@example.com", password=PW, must_change_password=False
        )
        s.add(
            ProjectMember(
                user_id=other.id, client_id="c_shop", created_at=q.clock(), added_by=user.id
            )
        )
        await s.commit()
        with pytest.raises(InvalidCredentials):
            await q.sessions.login(
                s, email="ann@example.com", password="wrong wrong wrong", ctx=HOME
            )
        mine = q.keyed.hash("ann@example.com")
        rows = (await s.execute(select(AuditLog))).scalars().all()
        assert any(r.details.get("identifier_hash") == mine for r in rows)
        await q.privacy.delete_user(s, user.id)
        rows = (await s.execute(select(AuditLog))).scalars().all()
        assert not any(r.details.get("identifier_hash") == mine for r in rows)
        member = (await s.execute(select(ProjectMember))).scalar_one()
        assert member.added_by is None


async def test_a_single_sign_on_account_erases_itself_after_a_step_up(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await q.accounts.create_user(s, email="sso@example.com", password=None)
        pair = await q.sessions.start_session(s, user, HOME, method="sso:corp")
        await s.commit()
        principal = await q.sessions.authenticate(s, pair.access_token)
        with pytest.raises(Exception, match="step_up_required"):
            await q.privacy.delete_self(s, principal, password="", ctx=HOME)
        sess = await s.get(AuthSession, principal.session_id)
        sess.step_up_at = q.clock()
        await s.commit()
        principal = await q.sessions.authenticate(s, pair.access_token)
        await q.privacy.delete_self(s, principal, password="", ctx=HOME)
        assert await s.get(User, user.id) is None


async def test_erasure_clears_the_address_from_the_outbox_invitations_and_redemptions(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    from qauth.models import InvitationRedemption, OutboxMessage

    async with session_factory() as s:
        user, _, _ = await lived_in(q, s)
        q.email.queue(s, user.email, "Reset your password", "link")
        q.email.queue(s, "other@example.com", "Hello", "kept")
        inv, _ = await q.invitations.create(s, email=user.email)
        used, _ = await q.invitations.create(s, max_uses=3)
        s.add(InvitationRedemption(invitation_id=used.id, user_id=user.id, redeemed_at=q.clock()))
        await s.commit()
        await q.privacy.delete_user(s, user.id)
        assert [m.to_address for m in (await s.execute(select(OutboxMessage))).scalars()] == [
            "other@example.com"
        ]
        await s.refresh(inv)
        row = inv
        assert row.email != user.email and row.revoked_at is not None
        assert (await s.execute(select(InvitationRedemption))).first() is None


async def test_erasure_leaves_the_same_address_in_another_pool_alone(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    """SEC-150: mail and invitations are removed only for the erased person's own pool."""
    import uuid

    from qauth.models import Invitation, OutboxMessage

    other_pool = uuid.uuid4()
    async with session_factory() as s:
        user, _, _ = await lived_in(q, s)
        q.email.queue(s, user.email, "mine", "x", realm_id=user.realm_id)
        q.email.queue(s, user.email, "theirs", "x", realm_id=other_pool)
        s.add(
            Invitation(
                token_hash="h" * 64,
                email=user.email,
                realm_id=other_pool,
                expires_at=q.clock(),
                created_at=q.clock(),
            )
        )
        await s.commit()
        await q.privacy.delete_user(s, user.id)
        left = [m.subject for m in (await s.execute(select(OutboxMessage))).scalars()]
        assert left == ["theirs"]
        inv = (
            await s.execute(select(Invitation).where(Invitation.token_hash == "h" * 64))
        ).scalar_one()
        assert inv.email == user.email and inv.revoked_at is None


async def test_self_erasure_row_brings_back_no_identity(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        user = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        login = await q.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
        await q.privacy.delete_self(s, principal, password=PW, ctx=HOME)
        rows = (await s.execute(select(AuditLog))).scalars().all()
        gone = next(r for r in rows if r.event == "user.deleted")
        assert gone.actor_id.startswith("deleted:") and gone.actor_id == gone.target_id
        assert gone.actor_email == "" and gone.ip == "" and gone.user_agent == ""
        everything = str(
            [(r.actor_id, r.actor_email, r.target_id, r.ip, r.user_agent) for r in rows]
        )
        assert str(user.id) not in everything and "ann@example.com" not in everything
        assert HOME.ip not in everything


async def test_with_a_maintenance_session_the_app_session_never_rewrites_audit_rows(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """SEC-064: erasure and the retention purge touch the audit table only through the maintenance
    factory, so the application's own database role can be INSERT and SELECT only there."""
    from sqlalchemy import event

    used: list[str] = []

    def maintenance():  # type: ignore[no-untyped-def]
        used.append("maintenance")
        return session_factory()

    q.audit.maintenance_factory = maintenance
    async with session_factory() as s:

        def refuse(state):  # type: ignore[no-untyped-def]
            for stmt in (state.statement,):
                table = getattr(stmt, "table", None)
                if (
                    getattr(table, "name", "") == "qauth_audit_log"
                    and state.is_update | state.is_delete
                ):
                    raise AssertionError("app session rewrote an audit row")

        event.listen(s.sync_session, "do_orm_execute", refuse)
        ann, _, _ = await lived_in(q, s)
        ann_id = str(ann.id)
        await q.privacy.delete_user(
            s, ann.id, actor=__import__("qauth").audit.Actor("system", "cli")
        )
        assert used == ["maintenance"]
        rows = (await s.execute(select(AuditLog))).scalars().all()
        everything = str([(r.actor_id, r.actor_email, r.target_id, r.ip, r.details) for r in rows])
        assert ann_id not in everything and "ann@example.com" not in everything
        assert any(r.actor_id.startswith("deleted:") for r in rows)
        await q.audit.purge(s, 0)
        assert used == ["maintenance", "maintenance"]


async def test_erasure_clears_the_erased_admin_from_scim_token_created_by(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    import uuid

    from sqlalchemy import select

    from qauth.models import ScimToken

    async with session_factory() as s:
        keeper = await q.accounts.create_user(
            s, email="k@example.com", password=PW, must_change_password=False
        )
        user, _, _ = await lived_in(q, s)
        s.add(
            ScimToken(
                realm_id=uuid.uuid4(),
                name="dir",
                token_hash="h" * 64,
                created_by=user.id,
                created_at=q.clock(),
            )
        )
        await s.commit()
        await q.privacy.delete_user(s, user.id)
        await s.commit()
        assert (await s.execute(select(ScimToken.created_by))).scalar_one() is None
        assert keeper.id


async def test_anonymise_works_through_many_rows_in_slices(
    q, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """DB-052: more matching rows than one slice are all cleaned."""
    import uuid

    from qauth import audit
    from qauth.models import AuditLog

    monkeypatch.setattr(audit, "ANONYMISE_SLICE", 2)
    async with session_factory() as s:
        for _ in range(5):
            q.audit.write(s, "login.failed", outcome="failure", identifier="ann@example.com")
        q.audit.write(s, "login.failed", outcome="failure", identifier="bob@example.com")
        await s.commit()
        mine = q.keyed.hashes("ann@example.com")
        await q.audit.anonymise(s, uuid.uuid4(), "erased-x", mine)
        await s.commit()
        rows = (await s.execute(select(AuditLog))).scalars().all()
        assert sum("identifier_hash" in r.details for r in rows) == 1  # only bob's is left


async def test_anonymise_can_commit_each_slice_and_finds_rows_by_the_indexed_column(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, monkeypatch
) -> None:
    """DB-030, DB-052."""
    import uuid

    from qauth import audit
    from qauth.audit import Actor
    from qauth.models import AuditLog

    monkeypatch.setattr(audit, "ANONYMISE_SLICE", 2)
    victim = uuid.uuid4()
    async with session_factory() as s:
        for _ in range(5):
            row = q.audit.write(s, "login.failed", outcome="failure", identifier="ann@example.com")
            assert (
                row.identifier_hash == row.details["identifier_hash"]
            )  # the column is kept in step
        for _ in range(5):
            q.audit.write(
                s,
                "doc.edit",
                actor=Actor("user", str(victim), "v@example.com"),
                target_id=str(victim),
            )
        await s.commit()
        await q.audit.anonymise(
            s, victim, "erased-y", q.keyed.hashes("ann@example.com"), commit_slices=True
        )
        await s.rollback()  # nothing is left pending: every slice was committed already
        rows = (await s.execute(select(AuditLog))).scalars().all()
        assert not any(r.identifier_hash or "identifier_hash" in r.details for r in rows)
        assert all(r.actor_id != str(victim) and r.target_id != str(victim) for r in rows)
        assert sum(r.actor_id == "erased-y" for r in rows) == 5


async def test_a_failed_audit_rewrite_is_retried_by_maintenance(
    q, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    """PRIV-016: the account is gone; the audit rewrite fails once, then maintenance finishes it."""
    from qauth.operations.maintenance import run_maintenance

    broken = {"on": True}

    def maintenance():  # type: ignore[no-untyped-def]
        if broken["on"]:
            raise RuntimeError("maintenance role is down")
        return session_factory()

    q.audit.maintenance_factory = maintenance
    async with session_factory() as s:
        ann, _, _ = await lived_in(q, s)
        ann_id = str(ann.id)
        await q.privacy.delete_user(s, ann.id)
        rows = (await s.execute(select(AuditLog))).scalars().all()
        assert ann_id in str([(r.actor_id, r.target_id) for r in rows])  # not yet rewritten
        broken["on"] = False
        removed = await run_maintenance(q, s)
        assert removed["pending_anonymisations"] == 1
        s.expire_all()  # the rewrite was done in another session
        rows = (await s.execute(select(AuditLog))).scalars().all()
        left = [
            (r.event, r.actor_id, r.target_id, r.details)
            for r in rows
            if ann_id in str((r.actor_id, r.actor_email, r.target_id, r.details))
        ]
        assert not left, left
        assert (await run_maintenance(q, s))["pending_anonymisations"] == 0


async def test_erasure_scrubs_the_id_in_audit_details_and_queued_app_events(
    q, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """PRIV-300, PRIV-001."""
    monkeypatch.setattr(q.oidc, "enabled", lambda: True)  # only to register an app for the event
    from qauth.audit import Actor, Events
    from qauth.models import AppEvent

    async with session_factory() as s:
        ann, _, _ = await lived_in(q, s)
        app_client, _ = await q.oidc.create_client(
            s, name="Ev", redirect_uris=["https://ev.example.test/cb"]
        )
        q.audit.write(
            s, Events.API_TOKEN_REVOKED, actor=Actor("system", "x"), details={"owner": str(ann.id)}
        )
        s.add(
            AppEvent(
                client_id=app_client.client_id,
                realm_id=ann.realm_id,
                event="user.created",
                user_id=ann.id,
                data={"email": "ann@example.com", "name": "Ann"},
                next_attempt_at=q.clock(),
                created_at=q.clock(),
            )
        )
        await s.commit()
        await q.privacy.delete_user(s, ann.id)
        rows = (await s.execute(select(AuditLog))).scalars().all()
        assert str(ann.id) not in str([r.details for r in rows])
        created = (
            (await s.execute(select(AppEvent).where(AppEvent.event == "user.created")))
            .scalars()
            .one()
        )
        assert created.data == {}
