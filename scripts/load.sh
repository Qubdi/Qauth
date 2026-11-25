#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Load test of qauth-server, with an HTML report. The host needs Docker, curl and python3 (standard library only).
#
#   scripts/load.sh            compare 1, 2 and 4 copies of the server behind a load balancer (about 30 to 40 minutes)
#   scripts/load.sh quick      1 and 2 copies, two load levels (about 8 minutes): a check that it all works
#   scripts/load.sh report     make the HTML again from the last results, run nothing
#   scripts/load.sh down       remove the test stack if a run was interrupted
#
# The page is scripts/load/results/report.html: what held, charts of the 95th percentile, every run.
# Change the plan with environment variables (space separated lists):
#   REPLICAS_LIST="1 2 4"   copies of the server          USERS_LIST="600 1200 2400 4800"   signed-in people
#   CPUS_LIST=0.5           CPU limit of each copy         MEM_LIST=512m                     memory limit of each copy
#   REDIS_LIST="0 1"        Redis for a single copy (several copies always use it)
#   DURATION=30s  THINK=30  LOGIN_PCT=2  ACCOUNTS=1000   seconds per level, seconds between a person's requests,
#                                                          percent of requests that are sign-ins, accounts to sign in as
# People x 1/THINK is the load offered in requests per second: 2400 people at THINK=30 is 80 requests per second.
# A level that fails stops the climb for that setup (EARLY_STOP=0 runs them all). Details of one run: scripts/load/run.sh.
set -euo pipefail
cd "$(dirname "$0")/load"
what="${1:-compare}"
for tool in docker curl python3; do command -v "$tool" >/dev/null || { echo "load.sh: $tool is needed on this machine" >&2; exit 2; }; done
mkdir -p results

report() {
  python3 -I report.py results results/report.html >/dev/null || return 0
  echo
  echo "Report: $(realpath results/report.html)"
}

case "$what" in
  down) exec bash run.sh down ;;
  report) report; exit 0 ;;
  quick)
    export REPLICAS_LIST="${REPLICAS_LIST:-1 2}" USERS_LIST="${USERS_LIST:-600 1200}" REDIS_LIST="${REDIS_LIST:-1}" DURATION="${DURATION:-15s}" ;;
  compare)
    export REPLICAS_LIST="${REPLICAS_LIST:-1 2 4}" USERS_LIST="${USERS_LIST:-600 1200 2400 4800}" REDIS_LIST="${REDIS_LIST:-0 1}" DURATION="${DURATION:-30s}" ;;
  *) echo "usage: scripts/load.sh [compare|quick|report|down]" >&2; exit 2 ;;
esac
export CPUS_LIST="${CPUS_LIST:-0.5}" MEM_LIST="${MEM_LIST:-512m}" THINK="${THINK:-30}" LOGIN_PCT="${LOGIN_PCT:-2}" ACCOUNTS="${ACCOUNTS:-1000}" EARLY_STOP="${EARLY_STOP:-1}"

# what the report says about how the run was set up
python3 -I - "$DURATION" "$THINK" "$LOGIN_PCT" "$ACCOUNTS" "$(git rev-parse --short HEAD 2>/dev/null || echo unknown)" <<'PY'
import datetime, json, sys
duration, think, login_pct, accounts, commit = sys.argv[1:]
json.dump({"date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "duration": duration, "think": float(think),
           "login_pct": float(login_pct), "accounts": accounts, "commit": commit}, open("results/meta.json", "w"))
PY

trap 'bash run.sh down >/dev/null 2>&1 || true; report' EXIT
bash run.sh matrix
