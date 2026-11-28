# SPDX-License-Identifier: Apache-2.0
"""Checks on the deployment and release files (OPS-307, REPO-329, TEST-315, CLI-312, OPS-310)."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_release_gate_names_the_four_required_workflows() -> None:  # OPS-307
    text = (ROOT / ".github/workflows/release.yml").read_text()
    assert 'REQUIRED: "ci ci-e2e ci-client security"' in text
    assert "actions: read" in text
    # the old gate passed on any non-empty green set of check runs
    assert "check-runs" not in text


def test_the_client_package_names_its_repository() -> None:  # REPO-329
    pkg = json.loads((ROOT / "clients/typescript/package.json").read_text())
    assert pkg["repository"] == {
        "type": "git",
        "url": "git+https://github.com/Qubdi/Qauth.git",
        "directory": "clients/typescript",
    }
    assert pkg["homepage"] and pkg["bugs"]["url"]


def test_ci_validates_the_deployment_files() -> None:  # TEST-315
    assert "scripts/check-config.sh" in (ROOT / ".github/workflows/ci.yml").read_text()
    script = (ROOT / "scripts/check-config.sh").read_text()
    for needle in (
        "docker-compose.roles.yml",
        "docker-compose.caddy.yml",
        "docker-compose.split-replicas.yml",
        "docker-compose.read-replica.yml",
        "kubeconform",
        "caddy validate",
    ):
        assert needle in script, needle


def test_caddy_compresses_responses() -> None:  # CLI-312
    assert "encode zstd gzip" in (ROOT / "deploy/Caddyfile").read_text()


def test_backup_script_dumps_without_grants_and_can_prune(
    tmp_path: Path,
) -> None:  # OPS-309, OPS-310
    text = (ROOT / "scripts/backup.sh").read_text()
    assert text.count("--no-acl") >= 3  # both dump commands and the verify restore
    for day in ("20260101", "20260102", "20260103"):
        (tmp_path / f"qauth-{day}T020000Z.dump").write_bytes(b"x")
    env = {
        "BACKUP_DIR": str(tmp_path),
        "BACKUP_KEEP_DAILY": "1",
        "BACKUP_KEEP_WEEKLY": "1",
        "PATH": "/usr/bin:/bin",
    }
    subprocess.run(
        ["bash", str(ROOT / "scripts/backup.sh"), "--prune"],
        check=True,
        env=env,
        capture_output=True,
    )
    assert [p.name for p in tmp_path.iterdir()] == ["qauth-20260103T020000Z.dump"]
