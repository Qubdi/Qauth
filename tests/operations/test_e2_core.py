# SPDX-License-Identifier: Apache-2.0
"""PRIV-015, SEC-116 (erasure vs impersonation and invitations), DB-324 default."""

import pytest
from sqlalchemy import select

from http_helpers import PW, Factory
from qauth.audit import Actor
from qauth.identity.accounts import InvitationInvalid
from qauth.models import AuditLog, AuthSession, Invitation


async def test_refresh_used_history_default_is_50(q) -> None:  # type: ignore[no-untyped-def]
    from qauth.config import QauthConfig

    assert QauthConfig(secret_key="k" * 40).refresh_used_history == 50


async def test_erasing_an_admin_clears_them_from_impersonated_sessions_and_audit_details(  # type: ignore[no-untyped-def]
    q, session_factory: Factory
) -> None:
    """PRIV-015"""
    async with session_factory() as s:
        keep = await q.accounts.create_user(
            s, email="root@example.com", password=PW, must_change_password=False, is_admin=True
        )
        gone = await q.accounts.create_user(
            s, email="adm@example.com", password=PW, must_change_password=False, is_admin=True
        )
        ann = await q.accounts.create_user(
            s, email="ann@example.com", password=PW, must_change_password=False
        )
        login = await q.sessions.login(s, email="ann@example.com", password=PW)
        sess = await s.get(
            AuthSession, (await q.sessions.authenticate(s, login.tokens.access_token)).session_id
        )
        sess.impersonator_id = gone.id
        q.audit.write(
            s,
            "x.event",
            actor=Actor("user", str(ann.id), ann.email, impersonator_id=str(gone.id)),
        )
        await s.commit()
        await q.privacy.delete_user(s, gone.id)
        await s.refresh(sess)
        assert sess.impersonator_id is None
        rows = (await s.execute(select(AuditLog))).scalars().all()
        assert str(gone.id) not in str([r.details for r in rows])
        assert any(str(r.details.get("impersonator_id", "")).startswith("deleted:") for r in rows)
        assert keep.id != gone.id


async def _register(q, s, token: str) -> None:  # type: ignore[no-untyped-def]
    await q.accounts.register(s, token=token, email="new@example.com", password=PW)


@pytest.mark.parametrize("kind", ["make_admin", "role"])
async def test_erasing_the_creator_revokes_their_rights_granting_invitations(  # type: ignore[no-untyped-def]
    q, session_factory: Factory, kind: str
) -> None:
    """SEC-116"""
    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="root@example.com", password=PW, must_change_password=False, is_admin=True
        )
        boss = await q.accounts.create_user(
            s, email="boss@example.com", password=PW, must_change_password=False, is_admin=True
        )
        extra = (
            {"make_admin": True}
            if kind == "make_admin"
            else {"role": "member", "scope_type": "workspace", "scope_id": "w1"}
        )
        inv, token = await q.invitations.create(
            s, actor=Actor("user", str(boss.id), boss.email), **extra
        )
        plain, _ = await q.invitations.create(s, actor=Actor("user", str(boss.id), boss.email))
        await q.privacy.delete_user(s, boss.id)
        await s.refresh(inv)
        await s.refresh(plain)
        assert inv.revoked_at is not None and inv.created_by is None
        assert plain.revoked_at is None
        with pytest.raises(InvitationInvalid):
            await _register(q, s, token)


async def test_a_project_admin_invitation_is_rechecked_at_redeem(
    q, session_factory: Factory, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """SEC-116: the creator no longer administers the app."""
    from qauth.models import ProjectMember

    monkeypatch.setattr(q.oidc, "enabled", lambda: True)
    async with session_factory() as s:
        await q.accounts.create_user(
            s, email="root@example.com", password=PW, must_change_password=False, is_admin=True
        )
        owner = await q.accounts.create_user(
            s, email="own@example.com", password=PW, must_change_password=False
        )
        client, _ = await q.oidc.create_client(
            s, name="A", redirect_uris=["https://a.example.test/cb"]
        )
        s.add(
            ProjectMember(
                user_id=owner.id, client_id=client.client_id, is_admin=False, created_at=q.clock()
            )
        )
        await s.commit()
        _, token = await q.invitations.create(
            s,
            project=client.client_id,
            project_admin=True,
            actor=Actor("user", str(owner.id), owner.email),
        )
        with pytest.raises(InvitationInvalid):
            await _register(q, s, token)
        assert Invitation  # imported for typing
