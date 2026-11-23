#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the suite against real Postgres 19 and Redis 8 containers. Usage: scripts/test-services.sh [pytest args]
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -f Dockerfile.dev -t qauth-dev . >/dev/null
docker network create qauth-net >/dev/null 2>&1 || true
cleanup() { docker rm -f qauth-pg qauth-redis >/dev/null 2>&1 || true; docker network rm qauth-net >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup; docker network create qauth-net >/dev/null
docker run -d --rm --name qauth-pg --network qauth-net -e POSTGRES_PASSWORD=qauth -e POSTGRES_DB=qauth postgres:19 >/dev/null
docker run -d --rm --name qauth-redis --network qauth-net redis:8 >/dev/null
for _ in $(seq 1 30); do docker exec qauth-pg pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
docker run --rm --network qauth-net -v "$PWD":/app -w /app \
  -e QAUTH_TEST_POSTGRES_URL=postgresql+asyncpg://postgres:qauth@qauth-pg:5432/qauth \
  -e QAUTH_TEST_REDIS_URL=redis://qauth-redis:6379/0 \
  qauth-dev sh -c 'ruff check src tests server scripts && pytest "$@"' sh "$@"
