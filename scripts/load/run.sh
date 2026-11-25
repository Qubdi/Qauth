#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Load test of qauth-server in Docker (throwaway Postgres, optional Redis; k6 in a container).
#
#   run.sh one                       one run, from the environment (below)
#   run.sh matrix                    every combination of the *_LIST variables, with a CSV
#   run.sh ops                       how many requests of each kind it takes (login, logout, sessions, token checks ...)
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

# starts the stack: the copies behind the balancer, the first administrator and ACCOUNTS accounts that share its
# password hash. Sets PROFILE (the compose profile to use afterwards); returns 1 when it does not start.
bring_up() {
    local cpus=$1 mem=$2 redis=$3 copies=$4
    PROFILE=()
    export LOAD_APP_CPUS=$cpus LOAD_APP_MEM=$mem
    if [ "$copies" -gt 1 ]; then export LOAD_REPLICATED=true; else export LOAD_REPLICATED=false; fi
    if [ "$redis" = 1 ]; then export LOAD_REDIS_URL=redis://redis:6379/0; PROFILE=(--profile redis); else export LOAD_REDIS_URL=; fi
    dc --profile redis --profile tools down -v >/dev/null 2>&1 || true
    local services=(app lb)
    [ "$redis" = 1 ] && services+=(redis)   # a profile's service is only started when it is named
    dc "${PROFILE[@]}" up -d --wait --scale "app=$copies" "${services[@]}" >/dev/null 2>&1 || return 1
    for _ in $(seq 1 60); do [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$LOAD_PORT/auth/ready" || true)" = 200 ] && break; sleep 1; done
    sleep 6   # the balancer sees every copy ready
    curl -fsS -X POST "http://127.0.0.1:$LOAD_PORT/auth/bootstrap" -H 'content-type: application/json' \
        -d "{\"email\":\"root@example.com\",\"password\":\"$LOAD_PASSWORD\",\"setup_token\":\"$LOAD_SETUP_TOKEN\"}" >/dev/null
    dc exec -T db psql -U qauth -qc "insert into qauth_users
        (id, email, display_name, password_hash, status, is_admin, must_change_password, email_verified,
         session_version, mfa_enabled, mfa_last_step, created_at, self_registered)
        select gen_random_uuid(), 'load'||g||'@example.com', '', (select password_hash from qauth_users limit 1),
               'active', false, false, true, 0, false, 0, now(), false
        from generate_series(0, $((ACCOUNTS - 1))) g"
}

# one run: users cpus mem redis -> prints a CSV row, returns 0 when every threshold held
run_one() {
    local users=$1 cpus=$2 mem=$3 redis=$4 copies=${5:-1} name rc=0
    [ "$copies" -gt 1 ] && redis=1   # copies share their fast state and take turns at jobs through Redis
    name="u${users}-c${cpus}-m${mem}-r${redis}-n${copies}"
    export USERS=$users
    if ! bring_up "$cpus" "$mem" "$redis" "$copies"; then
        echo "$users,$cpus,$mem,$redis,$copies,start-failed,,,,,," | tee -a results/summary.csv; return 1
    fi
    dc "${PROFILE[@]}" run --rm "${as_me[@]}" k6 run --quiet --summary-export "/load/results/$name.json" /load/scenario.js \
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


# capacity of each operation: seeds sessions, then hammers one kind of request at a time with OPS_VUS clients.
# copies cpus mem redis -> one row per operation in results/ops.csv
OPS="${OPS:-health config jwks me introspect sessions refresh admin_users logout login}"
ops_header="op,copies,cpus,mem,redis,vus,rps,p50_ms,p95_ms,p99_ms,error_pct,seconds,oom"
ops_run() {
    local cpus=$1 mem=$2 redis=$3 copies=$4 op n vus
    [ "$copies" -gt 1 ] && redis=1
    export LOAD_INTROSPECTION_SECRET="${LOAD_INTROSPECTION_SECRET:-load-introspection-secret-0123456789abcdef}"
    if ! bring_up "$cpus" "$mem" "$redis" "$copies"; then
        echo "$cpus,$mem,$redis,$copies: the stack did not start" >&2; return 1
    fi
    for op in $OPS; do
        vus="${OPS_VUS:-48}"
        [ "$op" = login ] && vus="${LOGIN_VUS:-16}"   # each sign-in being hashed holds about 64 MiB: many at once would only test the memory limit
        case "$op" in
            logout) n="${LOGOUT_SEEDS:-4000}" ;;
            me|introspect|sessions|refresh|admin_users) n="${SEEDS:-1000}" ;;
            *) n=0 ;;
        esac
        if [ "$n" -gt 0 ]; then
            dc exec -T -e N="$n" -e ACCOUNTS="$ACCOUNTS" app python - <seed.py >results/seeds.json 2>results/seed.err \
                || { echo "$op: could not make sessions ($(tail -1 results/seed.err))" >&2; continue; }
        fi
        rm -f "results/ops-$op.json"
        dc "${PROFILE[@]}" run --rm "${as_me[@]}" -e OP="$op" -e VUS="$vus" -e DURATION="${DURATION:-20s}" -e WARMUP="${WARMUP:-3}" \
            -e ACCOUNTS="$ACCOUNTS" -e INTROSPECTION_SECRET="$LOAD_INTROSPECTION_SECRET" k6 run --quiet /load/ops.js >"results/ops-$op.txt" 2>&1 || true
        local oom
        oom=$(dc ps -aq app | xargs docker inspect -f '{{.State.OOMKilled}}' 2>/dev/null | grep -c true || true)
        python3 -I - "$op" "$copies" "$cpus" "$mem" "$redis" "results/ops-$op.json" "$oom" <<'PY' | tee -a results/ops.csv
import json, sys
op, copies, cpus, mem, redis, path, oom = sys.argv[1:]
try:
    d = json.load(open(path))
except Exception:
    print(f"{op},{copies},{cpus},{mem},{redis},,,,,,,,{oom}"); sys.exit()
print(",".join(map(str, [op, copies, cpus, mem, redis, d["vus"], d["rps"], d["p50"], d["p95"], d["p99"], d["error_pct"], d["seconds"], oom])))
PY
    done
    rm -f results/seeds.json
    dc --profile redis --profile tools down -v >/dev/null 2>&1 || true
}

header="users,cpus,mem,redis,copies,result,req_per_s,me_p95_ms,login_p95_ms,error_pct,dropped,oom"
if [ "$what" = one ]; then
    [ -s results/summary.csv ] || echo "$header" >results/summary.csv
    run_one "${USERS:-500}" "${CPUS:-1}" "${MEM:-1g}" "${REDIS:-0}" "${REPLICAS:-1}"
    exit $?
fi
if [ "$what" = ops ]; then
    echo "$ops_header" >results/ops.csv
    for n in ${REPLICAS_LIST:-1}; do for r in ${REDIS_LIST:-0}; do for c in ${CPUS_LIST:-1}; do for m in ${MEM_LIST:-2g}; do
        [ "$n" -gt 1 ] && [ "$r" = 0 ] && continue
        ops_run "$c" "$m" "$r" "$n" || true
    done; done; done; done
    echo "Done: $(realpath results/ops.csv)"
    exit 0
fi
[ "$what" = matrix ] || { echo "unknown: $what (one | matrix | ops | down)" >&2; exit 2; }
echo "$header" >results/summary.csv
for n in ${REPLICAS_LIST:-1}; do for r in ${REDIS_LIST:-0 1}; do for c in ${CPUS_LIST:-0.5 1 2}; do for m in ${MEM_LIST:-250m 500m 1g 2g 3g 4g}; do
    [ "$n" -gt 1 ] && [ "$r" = 0 ] && continue   # several copies always run with Redis: the same run would be done twice
    for u in ${USERS_LIST:-500 1000 2000 5000 10000 15000 20000}; do
        run_one "$u" "$c" "$m" "$r" "$n" || { [ "${EARLY_STOP:-1}" = 1 ] && break; }
    done
done; done; done; done
echo "Done: $(realpath results/summary.csv)"
