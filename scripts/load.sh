#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Load-test QAuth by hand, from this checkout, and get an HTML report. The host needs Docker, curl and python3
# (standard library only). test-menu.sh next to it runs the tests.
#
#   bash scripts/load.sh                   a menu
#   bash scripts/load.sh perf              how many requests of each kind it takes: sign-in, sign-out, sessions, session check,
#                                  token validation, ... on one copy, with and without Redis (about 15 minutes)
#   bash scripts/load.sh perf quick        three of them, short (about 4 minutes)
#   bash scripts/load.sh compare           1, 2 and 4 copies of the server behind a load balancer (about 30 to 40 minutes)
#   bash scripts/load.sh quick             1 and 2 copies, two load levels (about 8 minutes): to see that it all works
#   bash scripts/load.sh one               one run; set USERS CPUS MEM REDIS REPLICAS DURATION
#                                  e.g. USERS=2400 CPUS=0.5 MEM=512m REPLICAS=2 DURATION=30s bash scripts/load.sh one
#   bash scripts/load.sh matrix            every combination of the *_LIST variables (the full plan is 252 runs, hours)
#   bash scripts/load.sh report            make the HTML again from the last results, run nothing
#   bash scripts/load.sh down              remove the test stack if a run was interrupted
#
# The page is scripts/load/results/report.html: what held, charts of the 95th percentile, every run.
# perf: each kind of request is sent one after the other by 48 clients as fast as the server answers; the figure is
# requests per second without errors, with the 95th percentile of the time. Choose them with OPS="me login ...":
#   health config jwks me introspect sessions refresh admin_users logout login      (REPLICAS_LIST="1 2 4" adds copies)
# The plan is changed with environment variables (space separated lists):
#   REPLICAS_LIST="1 2 4"   copies of the server          USERS_LIST="600 1200 2400 4800"   signed-in people
#   CPUS_LIST=0.5           CPU limit of each copy         MEM_LIST=512m                     memory limit of each copy
#   REDIS_LIST="0 1"        Redis for a single copy (several copies always use it)
#   DURATION=30s  THINK=30  LOGIN_PCT=2  ACCOUNTS=1000   seconds per level, seconds between a person's requests,
#                                                          percent of requests that are sign-ins, accounts to sign in as
# People x 1/THINK is the load offered in requests per second: 2400 people at THINK=30 is 80 requests per second.
# A level that fails stops the climb for that setup (EARLY_STOP=0 runs them all). Details of one run: scripts/load/run.sh.
set -uo pipefail
cd "$(dirname "$0")/.."
LOAD=scripts/load

need() {
  local tool
  for tool in docker curl python3; do
    command -v "$tool" >/dev/null || { echo "load.sh: $tool is needed on this machine" >&2; return 1; }
  done
}

report() {
  python3 -I "$LOAD/report.py" "$LOAD/results" "$LOAD/results/report.html" >/dev/null || return 0
  echo
  echo "Report: $(realpath "$LOAD/results/report.html")"
}

# what the report says about how the run was set up
write_meta() {
  mkdir -p "$LOAD/results"
  python3 -I - "${DURATION:-60s}" "${THINK:-30}" "${LOGIN_PCT:-2}" "${ACCOUNTS:-1000}" "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" "$LOAD/results/meta.json" <<'PY'
import datetime, json, sys
duration, think, login_pct, accounts, commit, path = sys.argv[1:]
json.dump({"date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "duration": duration, "think": float(think),
           "login_pct": float(login_pct), "accounts": accounts, "commit": commit}, open(path, "w"))
PY
}

# runs `run.sh <mode>` with the plan in the environment, then writes the report whatever happened
measure() {
  need || return 1
  # a page shows one kind of result: the other kind from an earlier run would only confuse it (`one` adds to what is there)
  case "$1" in ops) rm -f "$LOAD/results/summary.csv" ;; matrix) rm -f "$LOAD/results/ops.csv" ;; esac
  write_meta
  bash "$LOAD/run.sh" "$1"
  local rc=$?
  bash "$LOAD/run.sh" down >/dev/null 2>&1 || true
  report
  return $rc
}

run() {
  local c="${1:-}"; [[ $# -gt 0 ]] && shift
  case "$c" in
    compare)
      export REPLICAS_LIST="${REPLICAS_LIST:-1 2 4}" USERS_LIST="${USERS_LIST:-600 1200 2400 4800}" REDIS_LIST="${REDIS_LIST:-0 1}" DURATION="${DURATION:-30s}"
      export CPUS_LIST="${CPUS_LIST:-0.5}" MEM_LIST="${MEM_LIST:-512m}" EARLY_STOP="${EARLY_STOP:-1}"
      measure matrix ;;
    quick)
      export REPLICAS_LIST="${REPLICAS_LIST:-1 2}" USERS_LIST="${USERS_LIST:-600 1200}" REDIS_LIST="${REDIS_LIST:-1}" DURATION="${DURATION:-15s}"
      export CPUS_LIST="${CPUS_LIST:-0.5}" MEM_LIST="${MEM_LIST:-512m}" EARLY_STOP="${EARLY_STOP:-1}"
      measure matrix ;;
    perf)
      if [[ "${1:-}" == quick ]]; then
        export OPS="${OPS:-health me login}" DURATION="${DURATION:-8s}" REDIS_LIST="${REDIS_LIST:-0}"
      else
        export REDIS_LIST="${REDIS_LIST:-0 1}" DURATION="${DURATION:-20s}"
      fi
      export REPLICAS_LIST="${REPLICAS_LIST:-1}" CPUS_LIST="${CPUS_LIST:-1}" MEM_LIST="${MEM_LIST:-2g}"
      measure ops ;;
    one)    measure one ;;
    matrix) measure matrix ;;
    report) report ;;
    down)   bash "$LOAD/run.sh" down ;;
    -h|--help|help) sed -n '3,30p' "$0" | sed 's/^# \{0,1\}//' ;;
    *) sed -n '3,30p' "$0" | sed 's/^# \{0,1\}//'; return 1 ;;
  esac
}

if [[ $# -gt 0 ]]; then run "$@"; exit $?; fi
while true; do
  printf '\n  1 perf (requests per second of each kind)   2 perf quick   3 compare (1, 2, 4 copies)   4 quick   5 one run   6 matrix   7 report   8 down   0 quit\n'
  read -r -p "Choose: " ch || exit 0
  case "$ch" in
    1) run perf ;; 2) run perf quick ;; 3) run compare ;; 4) run quick ;;
    5) read -r -p "USERS [500]: " USERS; read -r -p "CPUS [1]: " CPUS; read -r -p "MEM [1g]: " MEM
       read -r -p "REDIS 0/1 [0]: " REDIS; read -r -p "REPLICAS (copies) [1]: " REPLICAS; read -r -p "DURATION [60s]: " DURATION
       USERS="${USERS:-500}" CPUS="${CPUS:-1}" MEM="${MEM:-1g}" REDIS="${REDIS:-0}" REPLICAS="${REPLICAS:-1}" DURATION="${DURATION:-60s}" run one ;;
    6) run matrix ;; 7) run report ;; 8) run down ;; 0|q) exit 0 ;; *) echo "Choose from the list." ;;
  esac
done
