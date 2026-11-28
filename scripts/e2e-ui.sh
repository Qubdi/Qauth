#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Real-browser tests of the web UI: the real server image, a real Postgres 19, Chromium via Playwright.
#   scripts/e2e-ui.sh                 one copy of the server
#   REPLICAS=2 scripts/e2e-ui.sh      several copies behind a load balancer, with Redis (docs/SCALING.md); the copies
#                                     all migrate at start, so the migration lock is exercised too
set -euo pipefail
cd "$(dirname "$0")/.."
NET=qauth-e2e-net; DB=qauth-e2e-db; APP=qauth-e2e-app; REDIS=qauth-e2e-redis; LB=qauth-e2e-lb
REPLICAS="${REPLICAS:-1}"
cleanup() {
  for i in $(seq 1 12); do docker rm -f "$APP-$i" >/dev/null 2>&1 || true; done
  docker rm -f "$APP" "$DB" "$REDIS" "$LB" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; rm -rf "${WORK:-/nonexistent}" 2>/dev/null || true; }
trap cleanup EXIT; cleanup
scripts/docker-build.sh -f server/Dockerfile -t qauth-server:e2e .
docker network create "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" -e POSTGRES_USER=qauth -e POSTGRES_PASSWORD=e2e -e POSTGRES_DB=qauth postgres:19@sha256:766ddae4967301b9802b341bb596905f11dd5c558149690a7a4d80c2f61bbcf9 >/dev/null
for _ in $(seq 1 40); do docker exec "$DB" pg_isready -U qauth -d qauth >/dev/null 2>&1 && break; sleep 1; done; sleep 2
APP_ENV=(-e QAUTH_DATABASE_URL=postgresql+asyncpg://qauth:e2e@$DB:5432/qauth -e QAUTH_SECRET_KEY=e2e-secret-key-0123456789abcdef0123
  -e QAUTH_SETUP_TOKEN=e2e-setup-token-0123456789abcdef0123 -e QAUTH_AUTO_MIGRATE=true -e QAUTH_COOKIE_SECURE=false -e QAUTH_PUBLIC_URL=http://localhost:8080
  -e QAUTH_BACKGROUND=false -e QAUTH_PUBLIC_CONFIG_CACHE_SECONDS=0 -e QAUTH_OIDC_PROVIDER_ENABLED=true -e QAUTH_IMPERSONATION_ENABLED=true
  -e QAUTH_PRIVACY_URL=https://example.com/privacy -e QAUTH_TERMS_URL=https://example.com/terms -e QAUTH_ALLOW_PRIVATE_IDP=true -e QAUTH_ALLOW_PRIVATE_WEBHOOKS=true)
wait_ready() { for _ in $(seq 1 60); do docker exec "$1" python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/auth/ready',timeout=2)" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
if [ "$REPLICAS" -le 1 ]; then
  docker run -d --name "$APP" --network "$NET" "${APP_ENV[@]}" qauth-server:e2e >/dev/null
  wait_ready "$APP" || true
  FRONT="$APP"
else
  docker run -d --name "$REDIS" --network "$NET" redis:8@sha256:1f88291b4c57bdf249f02eb085a8669889b2d2954e91d4de5118a5da6b78dd53 >/dev/null
  SUBNET=$(docker network inspect "$NET" -f '{{(index .IPAM.Config 0).Subnet}}')
  for i in $(seq 1 "$REPLICAS"); do   # started together: they all try to migrate at once
    docker run -d --name "$APP-$i" --network "$NET" --network-alias qauth "${APP_ENV[@]}" \
      -e QAUTH_REPLICATED=true -e QAUTH_REDIS_URL=redis://$REDIS:6379/0 -e QAUTH_TRUSTED_PROXIES="$SUBNET" qauth-server:e2e >/dev/null
  done
  for i in $(seq 1 "$REPLICAS"); do wait_ready "$APP-$i" || { docker logs "$APP-$i" | tail -20; exit 1; }; done
  docker run -d --name "$LB" --network "$NET" -v "$PWD/deploy/haproxy.cfg":/usr/local/etc/haproxy/haproxy.cfg:ro \
    haproxy:3.2-alpine@sha256:7816a9801a6846b912bc37e48529808e2fa87c3c47992441940f68e393ebcfeb >/dev/null
  for _ in $(seq 1 30); do docker logs "$LB" 2>&1 | grep -c "is UP" | grep -q "^$REPLICAS$" && break; sleep 1; done
  FRONT="$LB"
fi
WORK=$(mktemp -d); cp -r e2e/. "$WORK"/
# share the server's network namespace, so the browser reaches it as http://localhost:8080 (a secure context for WebAuthn)
rc=0
docker run --rm --init --ipc=host --user "$(id -u):$(id -g)" --network "container:$FRONT" -v "$WORK":/work -w /work -e HOME=/tmp \
  mcr.microsoft.com/playwright:v1.65.1-noble@sha256:1507cbfc550a63a6b7396791ca4f00df17beb56342d2447b3f106c306f525579 sh -c 'npm ci --no-audit --no-fund --silent && npx playwright test "$@"' sh "$@" || rc=$?
# TEST-007: keep the HTML report and traces of a failed run
rm -rf e2e/playwright-report e2e/test-results
[ -d "$WORK/playwright-report" ] && cp -r "$WORK/playwright-report" e2e/
[ -d "$WORK/test-results" ] && cp -r "$WORK/test-results" e2e/
exit "$rc"
