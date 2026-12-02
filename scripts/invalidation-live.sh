#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Live check that a change made through one copy reaches the other at once (docs/SCALING.md): two real copies with Redis.
# The allowed websites and the signing keys are each cached in a copy's memory for 10 to 60 seconds; the other copy
# must see a change within a second, not when its cache expires. Each copy is asked directly, not through the balancer.
#   scripts/invalidation-live.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${PORT:-18098}"
secret() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
export QAUTH_POSTGRES_PASSWORD="$(secret 12)" QAUTH_SECRET_KEY="$(secret 32)" QAUTH_SETUP_TOKEN="$(secret 20)" QAUTH_HOST_PORT="$PORT"
PW="Live-$(secret 8)-Pass9"
OVERRIDE="$(mktemp --suffix=.yml)"
cat >"$OVERRIDE" <<YML
services:
  qauth:
    environment: { QAUTH_OIDC_PROVIDER_ENABLED: "true", QAUTH_MFA_ADMINS_REQUIRED: "false", QAUTH_LOG_LEVEL: warning }
YML
dc() { docker compose -f deploy/docker-compose.replicas.yml -f "$OVERRIDE" "$@"; }
trap 'dc down -v >/dev/null 2>&1 || true; rm -f "$OVERRIDE"' EXIT
dc down -v >/dev/null 2>&1 || true
fail() { echo "FAILED: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
lb() { curl -fsS "http://127.0.0.1:$PORT$2" -X "$1" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' ${3:+-d "$3"}; }

dc up --build -d --scale qauth=2 >/dev/null
for _ in $(seq 1 90); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/auth/ready" || true)" = 200 ] && break; sleep 1; done
sleep 6
curl -fsS -X POST "http://127.0.0.1:$PORT/auth/bootstrap" -H 'content-type: application/json' \
  -d "{\"email\":\"root@example.com\",\"password\":\"$PW\",\"setup_token\":\"$QAUTH_SETUP_TOKEN\"}" >/dev/null
TOKEN=$(curl -fsS -X POST "http://127.0.0.1:$PORT/auth/login" -H 'content-type: application/json' -d "{\"email\":\"root@example.com\",\"password\":\"$PW\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')
lb POST /auth/step-up "{\"password\":\"$PW\"}" >/dev/null
CID=$(lb POST /auth/admin/oidc-clients '{"name":"Shop","redirect_uris":["https://shop.example.com/cb"]}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["client_id"])')
COPIES=($(dc ps -q qauth)); [ "${#COPIES[@]}" = 2 ] || fail "expected two copies"

# asks one copy directly (inside its container) what it answers a browser page on https://shop.example.com
cors() { docker exec "$1" python -c "
import urllib.request
r = urllib.request.Request('http://127.0.0.1:8080/auth/config', headers={'Origin': 'https://shop.example.com'})
print(urllib.request.urlopen(r, timeout=5).headers.get('access-control-allow-origin') or 'none')"; }
kids() { docker exec "$1" python -c "
import json, urllib.request
print(' '.join(sorted(k['kid'] for k in json.load(urllib.request.urlopen('http://127.0.0.1:8080/auth/jwks', timeout=5))['keys'])))"; }

# 1. both copies look, and remember "no website allowed" for ten seconds
for c in "${COPIES[@]}"; do [ "$(cors "$c")" = none ] || fail "a website was allowed before anyone allowed it"; done
ok "both copies have cached an empty list of allowed websites"
# 2. a change through the balancer (one of the two copies handles it); then both copies are asked at once
lb PUT "/auth/admin/projects/$CID/origins" '{"origins":["https://shop.example.com"]}' >/dev/null
start=$(date +%s.%N)
for c in "${COPIES[@]}"; do [ "$(cors "$c")" = "https://shop.example.com" ] || fail "a copy still did not allow the website $(echo "$(date +%s.%N) - $start" | bc) s after the change"; done
ok "after allowing the website, BOTH copies answered at once ($(echo "$(date +%s.%N) - $start" | bc) s later, well inside the 10 s cache)"
lb PUT "/auth/admin/projects/$CID/origins" '{"origins":[]}' >/dev/null
for c in "${COPIES[@]}"; do [ "$(cors "$c")" = none ] || fail "a copy kept allowing a website that was taken away"; done
ok "after taking it away, both copies stopped allowing it at once"

# 3. a signing key rotated through one copy is known to the other
before="$(kids "${COPIES[0]}")"; [ "$before" = "$(kids "${COPIES[1]}")" ] || fail "the copies disagree before the rotation"
lb POST /auth/admin/keys/rotate >/dev/null
after0="$(kids "${COPIES[0]}")"; after1="$(kids "${COPIES[1]}")"
[ "$after0" != "$before" ] || fail "the key set did not change"
[ "$after0" = "$after1" ] || fail "the copies disagree after a rotation: [$after0] [$after1] (the other one holds the key table for up to 60 s)"
ok "after a signing key rotation both copies publish the same keys at once: $after0"
echo "invalidation-live: all checks passed"
