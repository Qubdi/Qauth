#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Fail if server/requirements.in drifts from the dependency floors in pyproject.toml and server/pyproject.toml."""

import sys
import tomllib
from pathlib import Path

root = Path(__file__).resolve().parent.parent
lib = tomllib.loads((root / "pyproject.toml").read_text())["project"]
srv = tomllib.loads((root / "server/pyproject.toml").read_text())["project"]
extras = lib["optional-dependencies"]
expected = (
    set(lib["dependencies"])
    | set(extras["fastapi"])
    | set(extras["postgres"])
    | set(extras["redis"])
)
expected |= {d for d in srv["dependencies"] if not d.startswith("qubdi-auth")}
actual = {
    line.strip()
    for line in (root / "server/requirements.in").read_text().splitlines()
    if line.strip() and not line.startswith("#")
}
if expected != actual:
    print("server/requirements.in differs from pyproject.toml / server/pyproject.toml")
    print("  only in pyproject:", sorted(expected - actual))
    print("  only in requirements.in:", sorted(actual - expected))
    sys.exit(1)
print("requirements.in matches the pyproject floors")
