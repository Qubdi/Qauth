# SPDX-License-Identifier: Apache-2.0
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "check_versions", ROOT / "scripts" / "check_versions.py"
)
check_versions = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(check_versions)  # type: ignore[union-attr]


def test_version_numbers_agree_everywhere() -> None:
    assert check_versions.check() == []


def test_a_tag_must_name_the_version_in_the_code() -> None:
    found = check_versions.versions()
    assert check_versions.check(f"server-v{found['server']}") == []
    assert check_versions.check(f"client-v{found['client']}") == []
    for bad in (
        "lib-v0.1.0",
        "server-v0.0.1",
        "client-v9.9.9",
        "v0.1.0",
        "release-1",
    ):  # the Python code is not released, so no lib tag either
        assert check_versions.check(bad), bad


def test_the_package_names_do_not_collide_with_the_public_index_name() -> None:
    import tomllib

    names = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["name"]
    assert (
        names == "qubdi-auth"
    )  # an unrelated package called "qauth" exists on PyPI; the image installs our own wheel by path


@pytest.mark.parametrize("path", sorted((ROOT / ".github" / "workflows").glob("*.yml")))
def test_workflows_do_not_leak_secrets_or_use_unpinned_shell_downloads(path: Path) -> None:
    text = path.read_text()
    assert "curl | sh" not in text and "| bash" not in text
    assert (
        "secrets." not in text or path.name == "release.yml"
    )  # only the release workflow handles secrets
    assert text.startswith("# SPDX-License-Identifier: Apache-2.0")


@pytest.mark.parametrize("path", sorted((ROOT / ".github" / "workflows").glob("*.yml")))
def test_workflows_pin_actions_by_commit_and_declare_permissions(path: Path) -> None:
    import re

    text = path.read_text()
    for ref in re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, flags=re.MULTILINE):
        if ref.startswith("./"):
            continue
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), (
            f"{path.name}: {ref} is not pinned by commit"
        )
    assert re.search(r"^permissions:", text, flags=re.MULTILINE) or "    permissions:" in text, (
        path.name
    )
