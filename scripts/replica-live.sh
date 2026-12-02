#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Live check of the read replica (docs/SCALING.md): a real Postgres streaming replica next to the primary, two QAuth
# copies behind a balancer. Checks that the heavy read-only queries really run on the replica while it is fresh, and that
# they go back to the primary when the replica is stopped, when its replay is paused (lag), and come back afterwards.
#   scripts/replica-live.sh
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${PORT:-18097}"
secret() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
export QAUTH_POSTGRES_PASSWORD="$(secret 12)" QAUTH_SECRET_KEY="$(secret 32)" QAUTH_SETUP_TOKEN="$(secret 20)" QAUTH_HOST_PORT="$PORT"
PW="Live-$(secret 8)-Pass9"
OVERRIDE="$(mktemp --suffix=.yml)"
cat >"$OVERRIDE" <<YML
services:
  qauth:
    environment: { QAUTH_RATE_LIMIT_PER_MINUTE: "100000000", QAUTH_MFA_ADMINS_REQUIRED: "false", QAUTH_LOG_LEVEL: warning }
YML
dc() { docker compose -f deploy/docker-compose.replicas.yml -f deploy/docker-compose.read-replica.yml -f "$OVERRIDE" "$@"; }
trap 'dc down -v >/dev/null 2>&1 || true; rm -f "$OVERRIDE"' EXIT
dc down -v >/dev/null 2>&1 || true
fail() { echo "FAILED: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
api() { curl -fsS "http://127.0.0.1:$PORT$1" -H "authorization: Bearer $TOKEN"; }
state() { api /auth/admin/health | python3 -c 'import json,sys; r=json.load(sys.stdin)["replica"]; print(r["state"], r["lag_seconds"])'; }
# how many times queries have scanned the activity log on the replica (the heartbeat never touches that table, reports do)
returned() { sleep 2; dc exec -T db-replica psql -U qauth -tAc "select coalesce(sum(seq_scan + idx_scan), 0) from pg_stat_user_tables where relname = 'qauth_audit_log'"; }
waitfor() { local want="$1"; for _ in $(seq 1 40); do [ "$(state | cut -d' ' -f1)" = "$want" ] && return 0; sleep 1; done; return 1; }

dc up --build -d --scale qauth=2 >/dev/null
for _ in $(seq 1 90); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/auth/ready" || true)" = 200 ] && break; sleep 1; done
sleep 6
curl -fsS -X POST "http://127.0.0.1:$PORT/auth/bootstrap" -H 'content-type: application/json' \
  -d "{\"email\":\"root@example.com\",\"password\":\"$PW\",\"setup_token\":\"$QAUTH_SETUP_TOKEN\"}" >/dev/null
TOKEN=$(curl -fsS -X POST "http://127.0.0.1:$PORT/auth/login" -H 'content-type: application/json' -d "{\"email\":\"root@example.com\",\"password\":\"$PW\"}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')

waitfor ok || fail "the replica never became usable: $(state)"
ok "the replica is fresh: $(state)"
[ "$(dc exec -T db-replica psql -U qauth -tAc 'select pg_is_in_recovery()')" = t ] || fail "db-replica is not a standby"
ok "db-replica is a real standby (in recovery)"

before=$(returned); for _ in $(seq 1 30); do api "/auth/admin/reports?days=30" >/dev/null; done; after=$(returned)
[ $((after - before)) -ge 20 ] || fail "30 reports did not read from the replica (activity log scans $before -> $after)"
ok "30 reports were answered by the replica (it scanned the activity log $((after - before)) times)"

dc exec -T db-replica psql -U qauth -tAc "select pg_wal_replay_pause()" >/dev/null
waitfor lagging || fail "pausing the replica's replay did not make it lagging: $(state)"
ok "replay paused: $(state)"
before=$(returned); for _ in $(seq 1 30); do api "/auth/admin/reports?days=30" >/dev/null; done; after=$(returned)
[ $((after - before)) -lt 5 ] || fail "reports still went to the lagging replica ($before -> $after)"
ok "while it lags, the 30 reports went to the primary (the replica scanned the activity log $((after - before)) times)"
dc exec -T db-replica psql -U qauth -tAc "select pg_wal_replay_resume()" >/dev/null
waitfor ok || fail "the replica did not come back after replay resumed: $(state)"
ok "replay resumed: $(state)"

dc stop db-replica >/dev/null
waitfor down || fail "stopping the replica did not make it down: $(state)"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/auth/admin/reports?days=30" -H "authorization: Bearer $TOKEN")
[ "$code" = 200 ] || fail "reports failed ($code) with the replica stopped"
ok "replica stopped: $(state | cut -d' ' -f1), reports still answered (200) by the primary"
dc start db-replica >/dev/null
waitfor ok || fail "the replica did not come back after a restart: $(state)"
ok "replica started again: $(state)"
echo "replica-live: all checks passed"
