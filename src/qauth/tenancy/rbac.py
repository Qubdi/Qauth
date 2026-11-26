# SPDX-License-Identifier: Apache-2.0
"""Permissions registered by products, and roles as bundles of permissions."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

_PERMISSION = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$")
_PATTERN = re.compile(r"^(\*|[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){0,2}\.\*)$")


class RegistryError(ValueError):
    pass


def is_pattern(value: str) -> bool:
    return value == "*" or value.endswith(".*")


def matches(patterns: Iterable[str], permission: str) -> bool:
    """True if any pattern grants `permission`. Patterns are exact names, `*` (everything), or a
    prefix such as `qplan.*` or `qplan.issue.*`."""
    for p in patterns:
        if p == permission or p == "*":
            return True
        if p.endswith(".*") and permission.startswith(p[:-1]):
            return True
    return False


# permissions qauth itself defines
QAUTH_PERMISSIONS: dict[str, str] = {
    "qauth.user.manage": "Create, disable and administer user accounts",
    "qauth.invitation.manage": "Create and revoke invitations",
    "qauth.role.manage": "Assign and remove roles",
    "qauth.audit.read": "Read the audit log",
    "qauth.session.manage": "See and revoke other people's sessions",
    "qauth.apitoken.manage": "Manage API tokens of other users",
    "qauth.settings.manage": "Change instance settings (email, SSO, audit sinks)",
    "qauth.profile.read": "Let an API token read its owner's profile (address, name, roles) at /auth/me",
}


class PermissionRegistry:
    def __init__(self) -> None:
        self._permissions: dict[str, str] = {}
        self._roles: dict[str, set[str]] = {}  # defined in code by products
        self._custom: dict[str, set[str]] = {}  # created by admins, stored in the database
        self.register("qauth", QAUTH_PERMISSIONS)
        self.set_role("owner", ["*"])
        self.set_role("admin", ["qauth.*"])
        self.set_role("member", [])
        self.set_role("viewer", [])

    def register(self, product: str, permissions: Mapping[str, str]) -> None:
        """Declare a product's permissions as `{name: description}`. Names must start with the
        product name and look like `product.resource.action`."""
        for name, description in permissions.items():
            if not _PERMISSION.match(name):
                raise RegistryError(f"invalid permission name: {name!r}")
            if not name.startswith(product + "."):
                raise RegistryError(f"{name!r} must start with {product + '.'!r}")
            existing = self._permissions.get(name)
            if existing is not None and existing != description:
                raise RegistryError(f"permission {name!r} is already registered differently")
            self._permissions[name] = description

    def set_role(self, role: str, permissions: Iterable[str]) -> None:
        """Add permissions (or patterns) to a role. Calling it again adds more, so each product
        contributes its own part of a shared role such as `member`."""
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", role):
            raise RegistryError(f"invalid role name: {role!r}")
        bucket = self._roles.setdefault(role, set())
        for perm in permissions:
            if is_pattern(perm):
                if not _PATTERN.match(perm):
                    raise RegistryError(f"invalid permission pattern: {perm!r}")
            elif perm not in self._permissions:
                raise RegistryError(f"unknown permission {perm!r}: register it first")
            bucket.add(perm)

    def roles(self) -> list[str]:
        return sorted({*self._roles, *self._custom})

    def has_role(self, role: str) -> bool:
        return role in self._roles or role in self._custom

    def is_builtin(self, role: str) -> bool:
        """Defined in code (by qauth or a product), so it cannot be edited at runtime."""
        return role in self._roles

    def role_patterns(self, role: str) -> frozenset[str]:
        return frozenset(self._roles.get(role, ())) | frozenset(self._custom.get(role, ()))

    def validate_permissions(self, permissions: Iterable[str]) -> list[str]:
        """Check names and patterns; returns them sorted and de-duplicated."""
        clean: set[str] = set()
        for perm in permissions:
            if is_pattern(perm):
                if not _PATTERN.match(perm):
                    raise RegistryError(f"invalid permission pattern: {perm!r}")
            elif perm not in self._permissions:
                raise RegistryError(f"unknown permission {perm!r}")
            clean.add(perm)
        return sorted(clean)

    def replace_custom(self, roles: Mapping[str, Iterable[str]]) -> None:
        """Swap in the admin-defined roles loaded from the database."""
        self._custom = {
            name: set(perms) for name, perms in roles.items() if name not in self._roles
        }

    def is_known(self, permission: str) -> bool:
        return permission in self._permissions

    def describe(self) -> dict[str, str]:
        return dict(sorted(self._permissions.items()))

    def role_grants(self, roles: Iterable[str], permission: str) -> bool:
        return matches((p for r in roles for p in self.role_patterns(r)), permission)
