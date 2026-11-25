#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run Qauth's tests by hand, from this checkout (only Docker is needed).
#
#   bash scripts/test-menu.sh                  a menu
#   bash scripts/test-menu.sh unit [args]      lint + pytest in the dev image (scripts/test.sh)
#   bash scripts/test-menu.sh smoke            the real server image against a real Postgres
#   bash scripts/test-menu.sh e2e              browser tests of the web UI (Chromium); REPLICAS=2 runs them on two copies
# Load testing, with an HTML report, is in scripts/load.sh next to this file: bash scripts/load.sh
set -uo pipefail
cd "$(dirname "$0")/.."
run() {
    local c="${1:-}"; [[ $# -gt 0 ]] && shift
    case "$c" in
        unit)        bash scripts/test.sh "$@" ;;
        smoke)       bash scripts/smoke-docker.sh ;;
        e2e)         bash scripts/e2e-ui.sh ;;
        load|load-matrix|load-down) echo "Load testing moved to scripts/load.sh: bash scripts/load.sh (a menu), or bash scripts/load.sh compare | quick | one | matrix | report | down"; return 1 ;;
        -h|--help|help) sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//' ;;
        *) sed -n '3,9p' "$0" | sed 's/^# \{0,1\}//'; return 1 ;;
    esac
}
if [[ $# -gt 0 ]]; then run "$@"; exit $?; fi
while true; do
    printf '\n  1 unit   2 smoke   3 e2e   0 quit   (load testing: bash scripts/load.sh)\n'
    read -r -p "Choose: " ch || exit 0
    case "$ch" in
        1) run unit ;; 2) run smoke ;; 3) run e2e ;;
        0|q) exit 0 ;; *) echo "Choose from the list." ;;
    esac
done
