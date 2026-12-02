#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Live check of several copies behind a load balancer (docs/SCALING.md): starts deploy/docker-compose.replicas.yml
# with COPIES copies (default 3), signs people in continuously, then stops one copy gracefully (SIGTERM) and kills
# another (SIGKILL) while it runs. A graceful stop must lose no sign-in; a kill may lose the requests that copy held.
#   scripts/replicas-live.sh            COPIES=3 SECONDS_EACH=12 to change
set -euo pipefail
cd "$(dirname "$0")/.."
COPIES="${COPIES:-3}"; SECONDS_EACH="${SECONDS_EACH:-12}"; PORT="${PORT:-18095}"
secret() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
export QAUTH_POSTGRES_PASSWORD="$(secret 12)" QAUTH_SECRET_KEY="$(secret 32)" QAUTH_SETUP_TOKEN="$(secret 20)" QAUTH_HOST_PORT="$PORT"
PW="Live-$(secret 8)-Pass9"
# every sign-in comes from this one address, so the per-address limits are raised for the check
OVERRIDE="$(mktemp --suffix=.yml)"
cat >"$OVERRIDE" <<YML
services:
  qauth:
    environment: { QAUTH_RATE_LIMIT_PER_MINUTE: "100000000", QAUTH_LOGIN_ATTEMPTS: "100000000", QAUTH_ACCOUNT_CEILING_MULTIPLIER: "1000", QAUTH_MFA_ADMINS_REQUIRED: "false", QAUTH_LOG_LEVEL: warning }
YML
dc() { docker compose -f deploy/docker-compose.replicas.yml -f "$OVERRIDE" "$@"; }
trap 'dc down -v >/dev/null 2>&1 || true; rm -f "$OVERRIDE"' EXIT
dc down -v >/dev/null 2>&1 || true
dc up --build -d --scale "qauth=$COPIES" >/dev/null
for _ in $(seq 1 90); do
  [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/auth/ready" || true)" = 200 ] && break; sleep 1
done
curl -fsS -X POST "http://127.0.0.1:$PORT/auth/bootstrap" -H 'content-type: application/json' \
  -d "{\"email\":\"root@example.com\",\"password\":\"$PW\",\"setup_token\":\"$QAUTH_SETUP_TOKEN\"}" >/dev/null
# every copy answers? (the balancer needs a moment to see all of them)
for _ in $(seq 1 30); do
  n=$(dc ps -q qauth | wc -l); [ "$n" -ge "$COPIES" ] && break; sleep 1
done
sleep 6
python3 -I - "$PORT" "$PW" "$SECONDS_EACH" <<'PY' &
import json, sys, threading, time, urllib.request, urllib.error
port, pw, secs = sys.argv[1], sys.argv[2], int(sys.argv[3])
t0 = time.time(); stop = t0 + secs * 3 + 4; lock = threading.Lock()
phases = {"all copies": [0, 0, {}], "one copy stopped (SIGTERM)": [0, 0, {}], "one copy killed (SIGKILL)": [0, 0, {}]}
def phase(now):
    return list(phases)[min(2, int((now - t0) // secs))]
def signin():
    while time.time() < stop:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/auth/login", data=json.dumps({"email": "root@example.com", "password": pw}).encode(), headers={"content-type": "application/json"})
        why = ""
        try:
            urllib.request.urlopen(req, timeout=20).read()
        except urllib.error.HTTPError as e:
            why = f"http {e.code}"
        except Exception as e:  # noqa: BLE001
            why = type(e).__name__
        with lock:
            row = phases[phase(time.time())]
            if why: row[1] += 1; row[2][why] = row[2].get(why, 0) + 1
            else: row[0] += 1
threads = [threading.Thread(target=signin) for _ in range(6)]
[t.start() for t in threads]; [t.join() for t in threads]
for name, (ok, bad, errs) in phases.items():
    print(f"{name}: {ok} sign-ins ok, {bad} failed {errs if errs else ''}")
PY
LOAD=$!
sleep "$SECONDS_EACH"
ids=($(dc ps -q qauth))
echo "stopping one copy gracefully (SIGTERM)..."; docker stop -t 40 "${ids[0]}" >/dev/null
sleep "$SECONDS_EACH"
echo "killing another copy (SIGKILL)..."; docker kill "${ids[1]}" >/dev/null
wait "$LOAD"
echo "copies still up: $(dc ps -q qauth | xargs docker inspect -f '{{.State.Running}}' | grep -c true) of $COPIES"
