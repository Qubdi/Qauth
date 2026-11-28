# SPDX-License-Identifier: Apache-2.0
"""REPO-331: the generated pages of the documentation site match their sources.

docs/site/openapi.html and its openapi.json copy come from docs/openapi.json, and
docs/site/settings.html comes from docs/CONFIGURATION.md. After a change to a route or a setting, run
`python3 docs/site/build-openapi.py` and `python3 docs/site/build-settings.py`.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

DOCS = Path(__file__).resolve().parents[2] / "docs"
GENERATED = {
    "build-openapi.py": ("openapi.html", "openapi.json"),
    "build-settings.py": ("settings.html",),
}


@pytest.mark.parametrize("script", sorted(GENERATED))
def test_generated_site_files_are_up_to_date(script: str, tmp_path: Path) -> None:
    copy = tmp_path / "docs"
    shutil.copytree(DOCS, copy)
    subprocess.run(
        [sys.executable, "-B", str(copy / "site" / script)], check=True, capture_output=True
    )
    for name in GENERATED[script]:
        assert (copy / "site" / name).read_text() == (DOCS / "site" / name).read_text(), (
            f"docs/site/{name} is out of date: run python3 docs/site/{script}"
        )
