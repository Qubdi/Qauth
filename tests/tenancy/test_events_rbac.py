# SPDX-License-Identifier: Apache-2.0
import logging

import pytest

from qauth.events import ROLE_CHANGED, SESSION_REVOKED, EventBus
from qauth.tenancy.rbac import PermissionRegistry, RegistryError, matches

# ---- events ----


async def test_handlers_receive_payload_in_order() -> None:
    bus, seen = EventBus(), []
    bus.on(SESSION_REVOKED, lambda **kw: seen.append(("a", kw["reason"])))

    async def second(**kw: object) -> None:
        seen.append(("b", kw["reason"]))

    bus.on(SESSION_REVOKED, second)
    await bus.emit(SESSION_REVOKED, reason="logout", user_id=1)
    assert seen == [("a", "logout"), ("b", "logout")]


async def test_decorator_form_and_off() -> None:
    bus, seen = EventBus(), []

    @bus.on(ROLE_CHANGED)
    def handler(**kw: object) -> None:
        seen.append(kw["role"])

    await bus.emit(ROLE_CHANGED, role="admin")
    bus.off(ROLE_CHANGED, handler)
    await bus.emit(ROLE_CHANGED, role="viewer")
    assert seen == ["admin"]


async def test_a_failing_handler_never_breaks_the_emitter(caplog: pytest.LogCaptureFixture) -> None:
    bus, seen = EventBus(), []

    def bad(**kw: object) -> None:
        raise RuntimeError("boom")

    async def bad_async(**kw: object) -> None:
        raise RuntimeError("boom async")

    bus.on("x", bad)
    bus.on("x", bad_async)
    bus.on("x", lambda **kw: seen.append("still ran"))
    with caplog.at_level(logging.ERROR, logger="qauth.events"):
        await bus.emit("x")
    assert seen == ["still ran"]
    assert caplog.text.count("handler for x failed") == 2


async def test_emit_without_handlers_is_fine() -> None:
    await EventBus().emit("nobody.listens", a=1)


# ---- matching ----


@pytest.mark.parametrize(
    ("patterns", "permission", "expected"),
    [
        (["*"], "qplan.issue.create", True),
        (["qplan.*"], "qplan.issue.create", True),
        (["qplan.issue.*"], "qplan.issue.create", True),
        (["qplan.issue.create"], "qplan.issue.create", True),
        (["qplan.issue.*"], "qplan.project.delete", False),
        (["qplan.*"], "qdoc.page.edit", False),
        (["qplan.*"], "qplanner.thing.do", False),  # prefix must end at a dot
        (["qplan.issue.create"], "qplan.issue.create_all", False),
        ([], "qplan.issue.create", False),
    ],
)
def test_matching(patterns: list[str], permission: str, expected: bool) -> None:
    assert matches(patterns, permission) is expected


# ---- registry ----


def test_builtin_roles_and_qauth_permissions() -> None:
    reg = PermissionRegistry()
    assert reg.roles() == ["admin", "member", "owner", "viewer"]
    assert reg.role_grants(["owner"], "anything.at.all")
    assert reg.role_grants(["admin"], "qauth.invitation.manage")
    assert not reg.role_grants(["admin"], "qplan.issue.create")  # until a product adds it
    assert not reg.role_grants(["member"], "qauth.invitation.manage")


def test_products_extend_shared_roles() -> None:
    reg = PermissionRegistry()
    reg.register("qplan", {"qplan.issue.create": "Create issues", "qplan.issue.delete": "Delete"})
    reg.register("qdoc", {"qdoc.page.edit": "Edit pages"})
    reg.set_role("member", ["qplan.issue.create"])
    reg.set_role("member", ["qdoc.page.edit"])  # a second product adds to the same role
    reg.set_role("admin", ["qplan.*"])
    assert reg.role_grants(["member"], "qplan.issue.create")
    assert reg.role_grants(["member"], "qdoc.page.edit")
    assert not reg.role_grants(["member"], "qplan.issue.delete")
    assert reg.role_grants(["admin"], "qplan.issue.delete")
    assert reg.role_grants(["viewer", "member"], "qdoc.page.edit")  # several roles combine
    assert reg.is_known("qplan.issue.create") and not reg.is_known("qplan.issue.fly")
    assert reg.describe()["qdoc.page.edit"] == "Edit pages"


@pytest.mark.parametrize(
    "bad", ["Qplan.issue.create", "qplan", "qplan.Issue.x", "qplan..x", "qplan.issue-x.y"]
)
def test_invalid_permission_names_are_rejected(bad: str) -> None:
    with pytest.raises(RegistryError):
        PermissionRegistry().register("qplan", {bad: "x"})


def test_permission_must_belong_to_its_product() -> None:
    with pytest.raises(RegistryError, match="must start with"):
        PermissionRegistry().register("qplan", {"qdoc.page.edit": "x"})


def test_conflicting_redefinition_is_rejected_but_repeat_is_fine() -> None:
    reg = PermissionRegistry()
    reg.register("qplan", {"qplan.issue.create": "Create"})
    reg.register("qplan", {"qplan.issue.create": "Create"})
    with pytest.raises(RegistryError, match="already registered"):
        reg.register("qplan", {"qplan.issue.create": "Something else"})


def test_role_typos_are_caught() -> None:
    reg = PermissionRegistry()
    with pytest.raises(RegistryError, match="unknown permission"):
        reg.set_role("member", ["qplan.issue.create"])  # never registered
    with pytest.raises(RegistryError, match="invalid permission pattern"):
        reg.set_role("member", ["qplan.*.create.*"])
    with pytest.raises(RegistryError, match="invalid role"):
        reg.set_role("Bad Role", [])
    assert reg.role_patterns("member") == frozenset()


def test_unknown_role_grants_nothing() -> None:
    reg = PermissionRegistry()
    assert not reg.has_role("ghost")
    assert not reg.role_grants(["ghost"], "qauth.user.manage")
