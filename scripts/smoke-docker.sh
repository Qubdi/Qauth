#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build the real server image and run it against a real Postgres 19, then use it over HTTP.
set -euo pipefail
cd "$(dirname "$0")/.."
NET=qauth-smoke-net; DB=qauth-smoke-db; APP=qauth-smoke-app; PORT=${PORT:-18080}
cleanup() { docker rm -f "$APP" "$DB" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT; cleanup
scripts/docker-build.sh -f server/Dockerfile -t qauth-server:smoke .
docker network create "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" -e POSTGRES_USER=qauth -e POSTGRES_PASSWORD=smoke -e POSTGRES_DB=qauth postgres:19@sha256:766ddae4967301b9802b341bb596905f11dd5c558149690a7a4d80c2f61bbcf9 >/dev/null
for _ in $(seq 1 40); do docker exec "$DB" pg_isready -U qauth -d qauth >/dev/null 2>&1 && break; sleep 1; done; sleep 2
docker run -d --name "$APP" --network "$NET" -p 127.0.0.1:$PORT:8080 --read-only --cap-drop ALL \
  -e QAUTH_DATABASE_URL=postgresql+asyncpg://qauth:smoke@$DB:5432/qauth \
  -e QAUTH_SECRET_KEY=smoke-test-secret-key-0123456789abcdef -e QAUTH_SETUP_TOKEN=smoke-setup-token-0123456789abcdef0123 \
  -e QAUTH_AUTO_MIGRATE=true -e QAUTH_COOKIE_SECURE=false -e QAUTH_PUBLIC_URL=http://localhost:$PORT qauth-server:smoke >/dev/null
for _ in $(seq 1 40); do curl -fsS "http://127.0.0.1:$PORT/auth/health" >/dev/null 2>&1 && break; sleep 1; done
echo "health:      $(curl -fsS http://127.0.0.1:$PORT/auth/health)"
echo "config:      $(curl -fsS http://127.0.0.1:$PORT/auth/config | head -c 120)"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$PORT/auth/bootstrap -H 'content-type: application/json' -d '{"email":"root@example.com","password":"Correct-horse-9-battery"}')
echo "bootstrap without the setup token: HTTP $code (expect 403)"; [ "$code" = 403 ]
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$PORT/auth/bootstrap -H 'content-type: application/json' -d '{"email":"root@example.com","password":"Correct-horse-9-battery","setup_token":"smoke-setup-token-0123456789abcdef0123"}')
echo "bootstrap with it:                 HTTP $code (expect 201)"; [ "$code" = 201 ]
login=$(curl -s -X POST http://127.0.0.1:$PORT/auth/login -H 'content-type: application/json' -d '{"email":"root@example.com","password":"Correct-horse-9-battery"}')
token=$(echo "$login" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
echo "login:       token of ${#token} characters"
echo "me:          $(curl -fsS http://127.0.0.1:$PORT/auth/me -H "Authorization: Bearer $token" | head -c 100)"
echo "jwks:        $(curl -fsS http://127.0.0.1:$PORT/auth/jwks | head -c 90)"
echo "headers:     $(curl -sI http://127.0.0.1:$PORT/auth/health | grep -i -E 'content-security-policy|x-frame-options' | tr -d '\r' | cut -c1-70 | tr '\n' '|')"
echo "container:   user=$(docker exec "$APP" id -u)  health=$(docker inspect --format '{{.State.Health.Status}}' "$APP")"
docker logs "$APP" 2>&1 | grep -i -E "error|traceback" && { echo "errors in the log"; exit 1; } || echo "log:        no errors"
echo "SMOKE OK"
