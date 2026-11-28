# SPDX-License-Identifier: Apache-2.0
"""TEST-319: `python -m qauth` runs the command line tool (src/qauth/__main__.py)."""

import subprocess
import sys


def test_python_dash_m_qauth_help_lists_the_commands() -> None:
    r = subprocess.run(
        [sys.executable, "-m", "qauth", "--help"],
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert r.returncode == 0
    assert "create-admin" in r.stdout and "migrate" in r.stdout
