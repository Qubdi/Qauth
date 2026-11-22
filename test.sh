#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run Qauth's tests by hand, from this checkout (only Docker is needed).
#
#   bash test.sh                  a menu
#   bash test.sh unit [args]      lint + pytest in the dev image (scripts/test.sh)
#   bash test.sh smoke            the real server image against a real Postgres
#   bash test.sh e2e              browser tests of the web UI (Chromium)
#   bash test.sh load [one]       one load run; set USERS CPUS MEM REDIS DURATION
#                                 e.g. USERS=5000 CPUS=1 MEM=500m REDIS=1 bash test.sh load
#   bash test.sh load-matrix      every users x CPU x memory x Redis combination (252 runs, hours);
#                                 narrow it with USERS_LIST, CPUS_LIST, MEM_LIST, REDIS_LIST
#   bash test.sh load-down        remove the load-test stack
# Load results: scripts/load/results/summary.csv
set -uo pipefail
cd "$(dirname "$0")"
run() {
    local c="${1:-}"; [[ $# -gt 0 ]] && shift
    case "$c" in
        unit)        bash scripts/test.sh "$@" ;;
        smoke)       bash scripts/smoke-docker.sh ;;
        e2e)         bash scripts/e2e-ui.sh ;;
        load)        bash scripts/load/run.sh one ;;
        load-matrix) bash scripts/load/run.sh matrix ;;
        load-down)   bash scripts/load/run.sh down ;;
        -h|--help|help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' ;;
        *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; return 1 ;;
    esac
}
if [[ $# -gt 0 ]]; then run "$@"; exit $?; fi
while true; do
    printf '\n  1 unit   2 smoke   3 e2e   4 load (one run)   5 load-matrix   0 quit\n'
    read -r -p "Choose: " ch || exit 0
    case "$ch" in
        1) run unit ;; 2) run smoke ;; 3) run e2e ;;
        4) read -r -p "USERS [500]: " USERS; read -r -p "CPUS [1]: " CPUS; read -r -p "MEM [1g]: " MEM; read -r -p "REDIS 0/1 [0]: " REDIS
           USERS="${USERS:-500}" CPUS="${CPUS:-1}" MEM="${MEM:-1g}" REDIS="${REDIS:-0}" run load ;;
        5) run load-matrix ;; 0|q) exit 0 ;; *) echo "Choose from the list." ;;
    esac
done
