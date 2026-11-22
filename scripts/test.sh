#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run lint and tests inside the dev image. Usage: scripts/test.sh [pytest args]
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -f Dockerfile.dev -t qauth-dev . >/dev/null
docker run --rm -v "$PWD":/app -w /app qauth-dev sh -c 'ruff check src tests server scripts && pytest "$@"' sh "$@"
