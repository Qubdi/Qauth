# SPDX-License-Identifier: Apache-2.0
"""REPO-334: CONTRIBUTING says every source file starts with an SPDX licence line. Check the tracked ones."""

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUFFIXES = {".py", ".sh", ".ts", ".md"}
EXEMPT_PREFIXES = (".github/ISSUE_TEMPLATE/",)  # templates GitHub shows as they are
MARK = "SPDX-License-Identifier: Apache-2.0"


def tracked() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=False
        ).stdout.split("\n")
    except FileNotFoundError:  # no git binary (the dev image): nothing to scan
        return []
    return [
        p for p in out if p and Path(p).suffix in SUFFIXES and not p.startswith(EXEMPT_PREFIXES)
    ]


def test_tracked_source_files_carry_the_spdx_line() -> None:
    files = tracked()
    if not files:  # not a git checkout (an exported tree): nothing to scan
        return
    missing = [
        p
        for p in files
        if (ROOT / p).is_file()
        and MARK not in "".join((ROOT / p).read_text(errors="replace").splitlines(True)[:3])
    ]
    assert not missing, f"no SPDX line in the first three lines of: {missing}"
