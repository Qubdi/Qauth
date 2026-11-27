#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run the suite against real Postgres 19 and Redis 8 containers. Usage: scripts/test-services.sh [pytest args]
set -euo pipefail
cd "$(dirname "$0")/.."
docker build -q -f scripts/Dockerfile.dev -t qauth-dev . >/dev/null
docker network create qauth-net >/dev/null 2>&1 || true
cleanup() { docker rm -f qauth-pg qauth-redis >/dev/null 2>&1 || true; docker network rm qauth-net >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup; docker network create qauth-net >/dev/null
docker run -d --rm --name qauth-pg --network qauth-net -e POSTGRES_PASSWORD=qauth -e POSTGRES_DB=qauth_test postgres:19@sha256:766ddae4967301b9802b341bb596905f11dd5c558149690a7a4d80c2f61bbcf9 >/dev/null
docker run -d --rm --name qauth-redis --network qauth-net redis:8@sha256:1f88291b4c57bdf249f02eb085a8669889b2d2954e91d4de5118a5da6b78dd53 >/dev/null
for _ in $(seq 1 30); do docker exec qauth-pg pg_isready -U postgres >/dev/null 2>&1 && break; sleep 1; done
sleep 2
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp --network qauth-net -v "$PWD":/app -w /app \
  -e QAUTH_TEST_POSTGRES_URL=postgresql+asyncpg://postgres:qauth@qauth-pg:5432/qauth_test \
  -e QAUTH_TEST_REDIS_URL=redis://qauth-redis:6379/0 \
  qauth-dev sh -c 'ruff check src tests server scripts && pytest "$@"' sh "$@"
