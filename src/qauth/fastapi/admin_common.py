# SPDX-License-Identifier: Apache-2.0
"""Admin and audit endpoints. Like kit.py, this file must not use postponed annotations."""

from typing import Annotated

from pydantic import AfterValidator

from ..models import (
    AuditLog,
    Invitation,
    User,
)
from . import schemas as sc

MAX_EXPORT_ROWS = 10_000
PROJECT_INVITE_MAX_USES = 50  # a project invitation makes accounts on the whole instance


def _is_project_invitation(i: Invitation, client_id: str) -> bool:
    """Only invitations made for this project, not instance ones that merely carry its tag."""
    return i.project == client_id and i.scope_type == "project" and i.scope_id == client_id


def _no_nul(value: str) -> str:
    if "\x00" in value:
        raise ValueError("NUL characters are not allowed")
    return value


Text = Annotated[str, AfterValidator(_no_nul)]


def _admin_out(u: User) -> sc.AdminUserOut:
    return sc.AdminUserOut(
        id=u.id,
        email=u.email,
        display_name=u.display_name,
        status=u.status,
        is_admin=u.is_admin,
        mfa_enabled=u.mfa_enabled,
        must_change_password=u.must_change_password,
        email_verified=u.email_verified,
        created_at=u.created_at,
        last_login_at=u.last_login_at,
    )


def _audit_out(r: AuditLog) -> sc.AuditRowOut:
    return sc.AuditRowOut(
        id=r.id,
        occurred_at=r.occurred_at,
        event=r.event,
        outcome=r.outcome,
        product=r.product,
        scope_type=r.scope_type,
        scope_id=r.scope_id,
        actor_type=r.actor_type,
        actor_id=r.actor_id,
        actor_email=r.actor_email,
        target_type=r.target_type,
        target_id=r.target_id,
        ip=r.ip,
        user_agent=r.user_agent,
        request_id=r.request_id,
        details=r.details,
    )
