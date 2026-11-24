#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Real-browser tests of the web UI: the real server image, a real Postgres 19, Chromium via Playwright.
set -euo pipefail
cd "$(dirname "$0")/.."
NET=qauth-e2e-net; DB=qauth-e2e-db; APP=qauth-e2e-app
cleanup() { docker rm -f "$APP" "$DB" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "${WORK:-/nonexistent}" 2>/dev/null || true; }
trap cleanup EXIT; cleanup
docker build -q -f server/Dockerfile -t qauth-server:e2e . >/dev/null
docker network create "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" -e POSTGRES_USER=qauth -e POSTGRES_PASSWORD=e2e -e POSTGRES_DB=qauth postgres:19@sha256:766ddae4967301b9802b341bb596905f11dd5c558149690a7a4d80c2f61bbcf9 >/dev/null
for _ in $(seq 1 40); do docker exec "$DB" pg_isready -U qauth -d qauth >/dev/null 2>&1 && break; sleep 1; done; sleep 2
docker run -d --name "$APP" --network "$NET" \
  -e QAUTH_DATABASE_URL=postgresql+asyncpg://qauth:e2e@$DB:5432/qauth -e QAUTH_SECRET_KEY=e2e-secret-key-0123456789abcdef0123 \
  -e QAUTH_SETUP_TOKEN=e2e-setup-token-123456 -e QAUTH_AUTO_MIGRATE=true -e QAUTH_COOKIE_SECURE=false -e QAUTH_PUBLIC_URL=http://localhost:8080 \
  -e QAUTH_BACKGROUND=false -e QAUTH_OIDC_PROVIDER_ENABLED=true -e QAUTH_IMPERSONATION_ENABLED=true \
  -e QAUTH_ALLOW_PRIVATE_IDP=true -e QAUTH_ALLOW_PRIVATE_WEBHOOKS=true qauth-server:e2e >/dev/null
for _ in $(seq 1 40); do docker exec "$APP" python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/auth/health',timeout=2)" >/dev/null 2>&1 && break; sleep 1; done
WORK=$(mktemp -d); cp -r e2e/. "$WORK"/
# share the server's network namespace, so the browser reaches it as http://localhost:8080 (a secure context for WebAuthn)
docker run --rm --init --ipc=host --network "container:$APP" -v "$WORK":/work -w /work -e HOME=/tmp \
  mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579 sh -c 'npm ci --no-audit --no-fund --silent && npx playwright test "$@"' sh "$@"
