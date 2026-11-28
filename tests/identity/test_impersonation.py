# SPDX-License-Identifier: Apache-2.0
import httpx
import pytest
from sqlalchemy import func, select

from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in
from qauth import RequestContext
from qauth.email import MemoryMailer
from qauth.errors import AuthError, Conflict, Forbidden, InvalidToken, NotFound
from qauth.models import AuditLog, OutboxMessage, RefreshToken

HOME = RequestContext(ip="198.51.100.1")
REASON = "Investigating support ticket 4711"


@pytest.fixture
def qi(make_qauth):  # type: ignore[no-untyped-def]
    return make_qauth(impersonation_enabled=True, mailer=MemoryMailer())


async def people(q, s):  # type: ignore[no-untyped-def]
    admin = await q.accounts.create_user(
        s, email="root@example.com", password=PW, is_admin=True, must_change_password=False
    )
    ann = await q.accounts.create_user(
        s, email="ann@example.com", password=PW, must_change_password=False
    )
    login = await q.sessions.login(s, email="root@example.com", password=PW, ctx=HOME)
    principal = await q.sessions.authenticate(s, login.tokens.access_token)
    await q.stepup.perform(s, principal, password=PW)
    fresh = await q.sessions.authenticate(s, login.tokens.access_token)
    return admin, ann, fresh, login.tokens


async def test_off_by_default(q, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann, admin_p, _ = await people(q, s)
        with pytest.raises(Forbidden) as err:
            await q.impersonation.start(s, admin_p, ann.id, reason=REASON)
        assert err.value.code == "impersonation_disabled"


async def test_an_admin_can_act_as_a_user_for_a_limited_time(
    qi, session_factory: Factory, clock
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        admin, ann, admin_p, _ = await people(qi, s)
        tokens_before = (
            await s.execute(select(func.count()).select_from(RefreshToken))
        ).scalar_one()
        result = await qi.impersonation.start(s, admin_p, ann.id, reason=f"  {REASON}  ", ctx=HOME)
        assert result.expires_in == 1800
        principal = await qi.sessions.authenticate(s, result.access_token)
        assert principal.email == "ann@example.com" and principal.impersonator_id == admin.id
        assert not principal.is_admin
        assert (
            await s.execute(select(func.count()).select_from(RefreshToken))
        ).scalar_one() == tokens_before  # no refresh

        started = (
            await s.execute(select(AuditLog).where(AuditLog.event == "impersonation.started"))
        ).scalar_one()
        assert started.actor_email == "root@example.com" and started.target_id == str(ann.id)
        assert started.details["reason"] == REASON
        mail = (
            (
                await s.execute(
                    select(OutboxMessage).where(OutboxMessage.to_address == "ann@example.com")
                )
            )
            .scalars()
            .all()
        )
        assert any(
            "administrator signed in as you" in m.subject and REASON in m.body for m in mail
        )  # she is told

        clock.advance(minutes=29)
        await qi.sessions.authenticate(s, result.access_token)
        clock.advance(minutes=2)  # past the hard limit
        with pytest.raises(InvalidToken):
            await qi.sessions.authenticate(s, result.access_token)


async def test_a_support_session_ends_with_the_admins_authority(
    qi, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        admin, ann, admin_p, _ = await people(qi, s)
        other = await qi.accounts.create_user(
            s, email="two@example.com", password=PW, is_admin=True, must_change_password=False
        )

        async def fresh_support_session():  # type: ignore[no-untyped-def]
            login = await qi.sessions.login(s, email="root@example.com", password=PW, ctx=HOME)
            p = await qi.sessions.authenticate(s, login.tokens.access_token)
            await qi.stepup.perform(s, p, password=PW)
            p = await qi.sessions.authenticate(s, login.tokens.access_token)
            return (
                await qi.impersonation.start(s, p, ann.id, reason=REASON, ctx=HOME)
            ).access_token

        # signed out everywhere
        token = await fresh_support_session()
        await qi.sessions.authenticate(s, token)
        await qi.sessions.logout_all(s, admin_p)
        with pytest.raises(InvalidToken):
            await qi.sessions.authenticate(s, token)

        # demoted
        token = await fresh_support_session()
        await qi.accounts.set_admin(s, admin.id, False)
        with pytest.raises(InvalidToken):
            await qi.sessions.authenticate(s, token)
        await qi.accounts.set_admin(s, admin.id, True)

        # disabled
        token = await fresh_support_session()
        await qi.accounts.disable_user(s, admin.id)
        with pytest.raises(InvalidToken):
            await qi.sessions.authenticate(s, token)
        assert other.id  # a second admin existed, so these changes were allowed


async def test_who_may_impersonate_whom(qi, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        admin, _ann, admin_p, _ = await people(qi, s)
        other_admin = await qi.accounts.create_user(
            s, email="boss@example.com", password=PW, is_admin=True
        )
        off = await qi.accounts.create_user(s, email="off@example.com", password=PW)
        await qi.accounts.disable_user(s, off.id)
        cases = [
            (other_admin.id, Forbidden, "cannot_impersonate_admin"),
            (admin.id, Conflict, "cannot_modify_self"),
            (off.id, Conflict, "user_disabled"),
            (__import__("uuid").uuid4(), NotFound, "user_not_found"),
        ]
        for target, exc, code in cases:
            with pytest.raises(exc) as err:
                await qi.impersonation.start(s, admin_p, target, reason=REASON)
            assert err.value.code == code
        login = await qi.sessions.login(s, email="ann@example.com", password=PW, ctx=HOME)
        ann_p = await qi.sessions.authenticate(s, login.tokens.access_token)
        with pytest.raises(Forbidden) as err2:  # an ordinary user cannot
            await qi.impersonation.start(s, ann_p, off.id, reason=REASON)
        assert err2.value.code == "impersonation_not_allowed"


async def test_needs_a_fresh_step_up_and_a_real_reason(qi, session_factory: Factory, clock) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann, admin_p, tokens = await people(qi, s)
        for reason in ("", "short", "x" * 301):
            with pytest.raises(AuthError) as err:
                await qi.impersonation.start(s, admin_p, ann.id, reason=reason)
            assert err.value.code == "reason_required"
        clock.advance(minutes=6)  # the step-up is stale
        stale = await qi.sessions.authenticate(s, tokens.access_token)  # re-read after time passed
        with pytest.raises(AuthError) as err3:
            await qi.impersonation.start(s, stale, ann.id, reason=REASON)
        assert err3.value.code == "step_up_required"


async def test_no_chaining_and_stop_ends_it(qi, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        admin, ann, admin_p, _ = await people(qi, s)
        result = await qi.impersonation.start(s, admin_p, ann.id, reason=REASON)
        principal = await qi.sessions.authenticate(s, result.access_token)
        with pytest.raises(Forbidden):
            await qi.impersonation.start(s, principal, ann.id, reason=REASON)
        with pytest.raises(Conflict):
            await qi.impersonation.stop(
                s, admin_p
            )  # the admin's own session is not an impersonation
        await qi.impersonation.stop(s, principal, ctx=HOME)
        with pytest.raises(InvalidToken):
            await qi.sessions.authenticate(s, result.access_token)
        ended = (
            await s.execute(select(AuditLog).where(AuditLog.event == "impersonation.ended"))
        ).scalar_one()
        assert ended.actor_id == str(admin.id) and ended.target_id == str(ann.id)


async def test_account_security_actions_are_refused_while_impersonating(
    qi, session_factory: Factory
) -> None:  # type: ignore[no-untyped-def]
    async with session_factory() as s:
        _, ann, admin_p, _ = await people(qi, s)
        result = await qi.impersonation.start(s, admin_p, ann.id, reason=REASON)
        p = await qi.sessions.authenticate(s, result.access_token)
        actions = {
            "change password": qi.credentials.change_password(
                s, p, current_password=PW, new_password="A-new-long-passphrase-4!"
            ),
            "step up": qi.stepup.perform(s, p, password=PW),
            "start MFA": qi.mfa.begin_enrollment(s, p),
            "confirm MFA": qi.mfa.confirm_enrollment(s, p, "123456"),
            "disable MFA": qi.mfa.disable(s, p, password=PW, code="123456"),
            "recovery codes": qi.mfa.regenerate_recovery_codes(s, p, code="123456"),
            "create API token": qi.api_tokens.create(s, p, name="x", scopes=["qauth.audit.read"]),
            "revoke API token": qi.api_tokens.revoke(s, p, __import__("uuid").uuid4()),
            "sign out everywhere": qi.sessions.logout_all(s, p),
            "revoke a device": qi.sessions.revoke_session(s, p, __import__("uuid").uuid4()),
            "delete account": qi.privacy.delete_self(s, p, password=PW),
            "change email": qi.recovery.request_email_change(
                s, p, new_email="x@example.com", password=PW
            ),
        }
        for name, call in actions.items():
            with pytest.raises(Forbidden) as err:
                await call
            assert err.value.code == "not_while_impersonating", name
        # but ordinary use, which is the point of support, works
        assert await qi.sessions.list_sessions(s, ann.id)


async def test_impersonation_over_http(make_qauth, session_factory: Factory) -> None:  # type: ignore[no-untyped-def]
    q = make_qauth(impersonation_enabled=True)
    app, _ = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        await bootstrap(c)
        ann = await make_user(c, "ann@example.com", must_change_password=False)
        admin = await signed_in(c)
        body = {"reason": REASON}
        url = f"/auth/admin/users/{ann.id}/impersonate"
        assert (await c.post(url, headers=bearer(admin), json=body)).json()["error"][
            "code"
        ] == "step_up_required"
        await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
        bad = await c.post(url, headers=bearer(admin), json={"reason": "no"})
        assert bad.status_code == 422 and bad.json()["error"]["code"] == "reason_required"
        r = await c.post(url, headers=bearer(admin), json=body)
        assert (
            r.status_code == 200
            and r.json()["expires_in"] == 1800
            and r.json()["token_type"] == "bearer"
        )
        token = r.json()["access_token"]
        assert not any(
            "qauth_refresh" in h for h in r.headers.get_list("set-cookie")
        )  # no cookie, no refresh

        me = (await c.get("/auth/me", headers=bearer(token))).json()
        assert me["user"]["email"] == "ann@example.com" and me["impersonator_id"]
        assert (await c.get("/auth/sessions", headers=bearer(token))).status_code == 200
        assert (await c.get("/whoami-missing", headers=bearer(token))).status_code == 404
        for method, path, payload in (
            (
                "POST",
                "/auth/change-password",
                {"current_password": PW, "new_password": "Another-long-passphrase-3!"},
            ),
            ("POST", "/auth/logout-all", None),
            ("POST", "/auth/step-up", {"password": PW}),
            ("POST", "/auth/mfa/enroll", None),
            ("POST", "/auth/api-tokens", {"name": "x", "scopes": ["qauth.audit.read"]}),
            ("GET", "/auth/me/export", None),
            ("DELETE", "/auth/me", {"password": PW}),
        ):
            resp = await c.request(method, path, headers=bearer(token), json=payload)
            assert resp.status_code == 403 and resp.json()["error"]["code"] in (
                "not_while_impersonating",
                "step_up_required",
            ), path
        assert (await c.post("/auth/impersonation/stop", headers=bearer(token))).status_code == 204
        assert (await c.get("/auth/me", headers=bearer(token))).status_code == 401
        assert (await c.post("/auth/impersonation/stop", headers=bearer(admin))).status_code == 409
