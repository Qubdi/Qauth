# SPDX-License-Identifier: Apache-2.0
"""no roles for apps and groups: an administrator flag on the membership instead

Revision ID: 0010
Revises: 0009

QAuth only says who a person is; an app keeps its own roles, keyed on `sub`. What is left in
QAuth is a plain "administrator of this app" flag on `qauth_project_members` (and on invitations
to an app).

Existing role assignments scoped to an app are migrated:
- a role that administers QAuth (`owner`, `admin`, or a custom role holding `*` or a `qauth.`
  permission) becomes the flag, and the person is made a member if they were not;
- every other role is dropped. Apps that used them can recreate them from the person's `sub`.
Roles that people of an app's pool held at instance scope (given by open sign-up) are dropped too.
The dropped roles are not restored by a downgrade (DB-051).
QAuth's own administrators keep their roles.
"""

import json
import uuid
from datetime import UTC, datetime

import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

INSTANCE_REALM = uuid.UUID(int=1)  # keep in step with qauth.models.INSTANCE_REALM_ID
BUILTIN_ADMIN_ROLES = {"owner", "admin"}


# SEC-195: a role becomes "administrator of the app" only if it could already manage the app's
# settings, roles or people (or everything); a role with just `qauth.audit.read` or the like is not
# promoted. Back up first: this migration drops the other app roles.
ADMIN_PERMISSIONS = {
    "*",
    "qauth.*",
    "qauth.settings.manage",
    "qauth.role.manage",
    "qauth.user.manage",
}


def _administers(perms: object) -> bool:
    if isinstance(perms, str):
        perms = json.loads(perms)
    return any(str(p) in ADMIN_PERMISSIONS for p in (perms or []))


def upgrade() -> None:
    with op.batch_alter_table("qauth_project_members") as batch:
        batch.add_column(sa.Column("is_admin", sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table("qauth_invitations") as batch:
        batch.add_column(
            sa.Column("project_admin", sa.Boolean(), nullable=False, server_default=sa.false())
        )
    bind = op.get_bind()
    meta = sa.MetaData()
    assignments = sa.Table(
        "qauth_role_assignments",
        meta,
        sa.Column("user_id", sa.Uuid),
        sa.Column("role", sa.String),
        sa.Column("scope_type", sa.String),
        sa.Column("scope_id", sa.String),
    )
    members = sa.Table(
        "qauth_project_members",
        meta,
        sa.Column("user_id", sa.Uuid),
        sa.Column("client_id", sa.String),
        sa.Column("is_admin", sa.Boolean),
        sa.Column("created_at", sa.DateTime(timezone=True)),
    )
    clients = sa.Table(
        "qauth_oidc_clients", meta, sa.Column("client_id", sa.String), sa.Column("scopes", sa.JSON)
    )
    invitations = sa.Table(
        "qauth_invitations",
        meta,
        sa.Column("project", sa.String),
        sa.Column("role", sa.String),
        sa.Column("project_admin", sa.Boolean),
    )
    custom = sa.Table(
        "qauth_custom_roles", meta, sa.Column("name", sa.String), sa.Column("permissions", sa.JSON)
    )
    users = sa.Table(
        "qauth_users", meta, sa.Column("id", sa.Uuid), sa.Column("realm_id", sa.Uuid)
    )

    admin_roles = set(BUILTIN_ADMIN_ROLES)
    for name, perms in bind.execute(sa.select(custom.c.name, custom.c.permissions)):
        if _administers(perms):
            admin_roles.add(name)

    now = datetime.now(UTC)
    rows = bind.execute(
        sa.select(assignments.c.user_id, assignments.c.role, assignments.c.scope_id).where(
            assignments.c.scope_type == "project"
        )
    ).all()
    for user_id, role, client_id in rows:
        if role not in admin_roles:
            continue
        found = bind.execute(
            sa.select(members.c.user_id).where(
                members.c.user_id == user_id, members.c.client_id == client_id
            )
        ).first()
        if found is None:
            exists = bind.execute(
                sa.select(clients.c.client_id).where(clients.c.client_id == client_id)
            ).first()
            if exists is None:
                continue
            bind.execute(
                sa.insert(members).values(
                    user_id=user_id, client_id=client_id, is_admin=True, created_at=now
                )
            )
        else:
            bind.execute(
                sa.update(members)
                .where(members.c.user_id == user_id, members.c.client_id == client_id)
                .values(is_admin=True)
            )
    bind.execute(sa.delete(assignments).where(assignments.c.scope_type == "project"))

    in_apps = sa.select(users.c.id).where(users.c.realm_id != INSTANCE_REALM)
    bind.execute(sa.delete(assignments).where(assignments.c.user_id.in_(in_apps)))

    for client_id, scopes in bind.execute(sa.select(clients.c.client_id, clients.c.scopes)).all():
        if isinstance(scopes, str):
            scopes = json.loads(scopes)
        if "roles" in (scopes or []):  # the `roles` scope is gone: an app keeps its own roles
            kept = [x for x in scopes if x != "roles"]
            bind.execute(
                sa.update(clients).where(clients.c.client_id == client_id).values(scopes=kept)
            )

    bind.execute(
        sa.update(invitations)
        .where(invitations.c.project.is_not(None), invitations.c.role.in_(sorted(admin_roles)))
        .values(project_admin=True)
    )
    bind.execute(
        sa.update(invitations).where(invitations.c.project.is_not(None)).values(role=None)
    )


def downgrade() -> None:
    from qauth.migrations import require_data_loss_ok

    require_data_loss_ok('the app roles its upgrade deleted')  # DB-051
    with op.batch_alter_table("qauth_invitations") as batch:
        batch.drop_column("project_admin")
    with op.batch_alter_table("qauth_project_members") as batch:
        batch.drop_column("is_admin")
