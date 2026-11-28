#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run lint and tests inside the dev image. Usage: scripts/test.sh [pytest args]
# Runs ruff, mypy (as CI does) and pytest.
# Skipped tests are listed at the end (race and lock tests need Postgres: see scripts/test-services.sh).
# UPDATE_OPENAPI=1 scripts/test.sh tests/fastapi/test_api_conventions.py rewrites docs/openapi.json (`make openapi`).
# Coverage is opt-in (it slows the run): COVERAGE=1 scripts/test.sh   (CI always measures it, see pyproject.toml)
# The container runs as your user, so files it writes into the checkout are yours, not root's.
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -f scripts/Dockerfile.dev -t qauth-dev . >/dev/null
cov=(); [ "${COVERAGE:-}" = 1 ] && cov=(--cov --cov-report=term-missing:skip-covered)
docker run --rm -e QAUTH_UPDATE_OPENAPI="${UPDATE_OPENAPI:+1}" --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD":/app -w /app qauth-dev sh -c 'ruff check src tests server scripts && ruff format --check src tests server scripts && mypy && pytest -rs "$@"' sh "${cov[@]}" "$@"
