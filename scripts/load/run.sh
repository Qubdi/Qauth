#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Load test of qauth-server in Docker (throwaway Postgres, optional Redis; k6 in a container).
#
#   run.sh one                       one run, from the environment (below)
#   run.sh matrix                    every combination of the *_LIST variables, with a CSV
#   run.sh down                      remove the stack
#
#   USERS=5000 CPUS=1 MEM=500m REDIS=1 DURATION=60s bash run.sh one
#
# USERS   signed-in people, one request each THINK seconds (default 30): rate = USERS/THINK
# CPUS    CPU limit of each app copy (0.5, 1, 2)      MEM  memory limit of each copy (250m, 500m, 1g, 2g, 3g, 4g)
# REDIS   1 = with the Redis layer, 0 = Postgres only
# REPLICAS  copies of the server behind the balancer (default 1); more than one needs REDIS=1 (set for you)
# Matrix: USERS_LIST, CPUS_LIST, MEM_LIST, REDIS_LIST, REPLICAS_LIST (space separated). Defaults are the full plan:
#   500 1000 2000 5000 10000 15000 20000 x 0.5 1 2 x 250m 500m 1g 2g 3g 4g x 0 1 = 252 runs.
# EARLY_STOP=1 (default in matrix) skips higher loads of a combination once one fails.
# Results: results/<name>.txt and results/summary.csv. The Redis and database containers are not capped.
set -euo pipefail
cd "$(dirname "$0")"
dc() { docker compose -f docker-compose.yml "$@"; }
secret() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
mkdir -p results
what="${1:-one}"
if [ "$what" = down ]; then dc --profile redis --profile tools down -v; exit 0; fi

export LOAD_DB_PASSWORD="${LOAD_DB_PASSWORD:-$(secret 16)}"
export LOAD_SECRET_KEY="${LOAD_SECRET_KEY:-$(secret 32)}"
export LOAD_SETUP_TOKEN="${LOAD_SETUP_TOKEN:-$(secret 16)}"
export LOAD_PASSWORD="${LOAD_PASSWORD:-Ld-$(secret 12)-1}"
export LOAD_PORT="${LOAD_PORT:-18090}"
export ACCOUNTS="${ACCOUNTS:-1000}"
as_me=(--user "$(id -u):$(id -g)")

# one run: users cpus mem redis -> prints a CSV row, returns 0 when every threshold held
run_one() {
    local users=$1 cpus=$2 mem=$3 redis=$4 copies=${5:-1} name rc=0 profile=()
    [ "$copies" -gt 1 ] && redis=1   # copies share their fast state and take turns at jobs through Redis
    name="u${users}-c${cpus}-m${mem}-r${redis}-n${copies}"
    export USERS=$users LOAD_APP_CPUS=$cpus LOAD_APP_MEM=$mem
    if [ "$copies" -gt 1 ]; then export LOAD_REPLICATED=true; else export LOAD_REPLICATED=false; fi
    if [ "$redis" = 1 ]; then export LOAD_REDIS_URL=redis://redis:6379/0; profile=(--profile redis); else export LOAD_REDIS_URL=; fi
    dc --profile redis --profile tools down -v >/dev/null 2>&1 || true
    if ! dc "${profile[@]}" up -d --wait --scale "app=$copies" app lb >/dev/null 2>&1; then
        echo "$users,$cpus,$mem,$redis,$copies,start-failed,,,,,," | tee -a results/summary.csv; return 1
    fi
    for _ in $(seq 1 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$LOAD_PORT/auth/ready" || true)" = 200 ] && break; sleep 1; done
    sleep 6   # the balancer sees every copy ready
    # first administrator through the real API, then ACCOUNTS accounts that share its password hash
    curl -fsS -X POST "http://127.0.0.1:$LOAD_PORT/auth/bootstrap" -H 'content-type: application/json' \
        -d "{\"email\":\"root@example.com\",\"password\":\"$LOAD_PASSWORD\",\"setup_token\":\"$LOAD_SETUP_TOKEN\"}" >/dev/null
    dc exec -T db psql -U qauth -qc "insert into qauth_users
        (id, email, display_name, password_hash, status, is_admin, must_change_password, email_verified,
         session_version, mfa_enabled, mfa_last_step, created_at, self_registered)
        select gen_random_uuid(), 'load'||g||'@example.com', '', (select password_hash from qauth_users limit 1),
               'active', false, false, true, 0, false, 0, now(), false
        from generate_series(0, $((ACCOUNTS - 1))) g"
    dc "${profile[@]}" run --rm "${as_me[@]}" k6 run --quiet --summary-export "/load/results/$name.json" /load/scenario.js \
        >"results/$name.txt" 2>&1 || rc=$?
    local oom
    oom=$(dc ps -aq app | xargs docker inspect -f '{{.State.OOMKilled}}' 2>/dev/null | sort -u | tr '\n' ' ' || echo "?")
    python3 -I - "$users" "$cpus" "$mem" "$redis" "$copies" "$rc" "$oom" "results/$name.json" <<'PY' | tee -a results/summary.csv
import json, sys
u, c, m, r, n, rc, oom, path = sys.argv[1:]
try:
    d = json.load(open(path))["metrics"]
except Exception:
    print(f"{u},{c},{m},{r},{n},no-result,,,,,,oom={oom}"); sys.exit()
g = lambda k, s: round(d.get(k, {}).get(s, 0), 1)
print(",".join(map(str, [u, c, m, r, n, "pass" if rc == "0" else "FAIL", g("http_reqs", "rate"), g("me_ms", "p(95)"),
      g("login_ms", "p(95)"), round(d.get("failed", {}).get("value", 0) * 100, 2),
      int(d.get("dropped_iterations", {}).get("count", 0)), f"oom={oom}"])))
PY
    dc --profile redis --profile tools down -v >/dev/null 2>&1 || true
    return "$rc"
}

header="users,cpus,mem,redis,copies,result,req_per_s,me_p95_ms,login_p95_ms,error_pct,dropped,oom"
if [ "$what" = one ]; then
    [ -s results/summary.csv ] || echo "$header" >results/summary.csv
    run_one "${USERS:-500}" "${CPUS:-1}" "${MEM:-1g}" "${REDIS:-0}" "${REPLICAS:-1}"
    exit $?
fi
[ "$what" = matrix ] || { echo "unknown: $what (one | matrix | down)" >&2; exit 2; }
echo "$header" >results/summary.csv
for n in ${REPLICAS_LIST:-1}; do for r in ${REDIS_LIST:-0 1}; do for c in ${CPUS_LIST:-0.5 1 2}; do for m in ${MEM_LIST:-250m 500m 1g 2g 3g 4g}; do
    [ "$n" -gt 1 ] && [ "$r" = 0 ] && continue   # several copies always run with Redis: the same run would be done twice
    for u in ${USERS_LIST:-500 1000 2000 5000 10000 15000 20000}; do
        run_one "$u" "$c" "$m" "$r" "$n" || { [ "${EARLY_STOP:-1}" = 1 ] && break; }
    done
done; done; done; done
echo "Done: $(realpath results/summary.csv)"
