#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Make sure the version numbers agree, and that a release tag matches the code it names.

python scripts/check_versions.py              # the library, server and client versions are consistent
python scripts/check_versions.py lib-v0.1.0   # ... and the tag names the version in the code
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def versions() -> dict[str, str]:
    lib = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    server = tomllib.loads((ROOT / "server" / "pyproject.toml").read_text())["project"]["version"]
    client = json.loads((ROOT / "clients" / "typescript" / "package.json").read_text())["version"]
    init = re.search(
        r'__version__ = "([^"]+)"', (ROOT / "src" / "qauth" / "__init__.py").read_text()
    )
    sinit = re.search(
        r'__version__ = "([^"]+)"',
        (ROOT / "server" / "src" / "qauth_server" / "__init__.py").read_text(),
    )
    return {
        "lib": lib,
        "lib (in code)": init.group(1) if init else "?",
        "server": server,
        "server (in code)": sinit.group(1) if sinit else "?",
        "client": client,
    }


def check(tag: str | None = None) -> list[str]:
    found, problems = versions(), []
    if found["lib"] != found["lib (in code)"]:
        problems.append(
            f"library: pyproject says {found['lib']} but qauth.__version__ says {found['lib (in code)']}"
        )
    if found["server"] != found["server (in code)"]:
        problems.append(
            f"server: pyproject says {found['server']} but __version__ says {found['server (in code)']}"
        )
    if tag:
        match = re.fullmatch(r"(lib|server|client)-v(.+)", tag)
        if not match:
            problems.append(f"tag {tag!r} is not lib-v*, server-v* or client-v*")
        elif found[match.group(1)] != match.group(2):
            problems.append(
                f"tag {tag} but the {match.group(1)} version in the code is {found[match.group(1)]}"
            )
    return problems


if __name__ == "__main__":
    issues = check(sys.argv[1] if len(sys.argv) > 1 else None)
    for line in issues:
        print("error:", line, file=sys.stderr)
    print(json.dumps(versions(), indent=2))
    raise SystemExit(1 if issues else 0)
