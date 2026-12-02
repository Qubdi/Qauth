#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Build, run and push the QAuth image (qubdi/qauth) from this checkout.
#
#   bash run.sh                  a menu: pick a command, it asks for the version
#
# or name the command directly:
#
#   bash run.sh start   [version] [--redis]
#                                   first time: make .env with random secrets, build QAuth from this
#                                   checkout and start it (needs only Docker). --redis adds Redis
#   bash run.sh setup               only make .env (copies .env.example, replaces its three dummy
#                                   secrets with random ones; never changes a value you set)
#   bash run.sh build   [version]   build qubdi/qauth:<version> from this checkout
#   bash run.sh rebuild [version] [--redis]
#                                   build from scratch (no cache, fresh base images), then start it
#   bash run.sh up      [version] [--redis]
#                                   start QAuth: the local image of that version if there is one,
#                                   otherwise it is pulled from Docker Hub
#   bash run.sh down                stop; the data stays in the qauth-db volume
#   bash run.sh down -v             stop AND delete all data (asks first)
#   bash run.sh push    <version>   push qubdi/qauth:<version> to Docker Hub (asks first), and
#                                   move latest to it, replacing the previous latest; a
#                                   prerelease such as 0.2.0-rc1 never moves latest
#                                   --all-platforms: build for amd64 and arm64 and push that
#                                   --no-latest: push the version only, latest stays as it is
#   bash run.sh test   [args]       lint and tests (scripts/test.sh); test-services for Postgres and Redis
#   bash run.sh load   [args]       load test with an HTML report (scripts/load.sh: compare, quick, one, matrix, report, down)
#   bash run.sh admin               create an administrator from a terminal (asks for a password)
#   bash run.sh ps | logs           status, or follow the server's log
#
# version: a tag such as 0.2.0 or 0.2.0-rc1. Without one, QAUTH_VERSION from the environment or
# .env is used, else "local". Another registry or name: QAUTH_IMAGE=you/qauth.
# Set NO_COLOR=1 for plain output.
set -euo pipefail

cd "$(dirname "$0")"

IMAGE="${QAUTH_IMAGE:-qubdi/qauth}"
export QAUTH_IMAGE="$IMAGE"
BASE=(docker compose -f docker-compose.yaml -f docker-compose-build.yaml)  # build file too: run.sh builds from this checkout
# a narrower `ps`: service, image, state and ports
PS_FORMAT='table {{.Service}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
WITH_REDIS=false

# --- Colours (only on a terminal, and not with NO_COLOR) ---------------------
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    BOLD=$'\e[1m' DIM=$'\e[2m' RESET=$'\e[0m'
    RED=$'\e[31m' GREEN=$'\e[32m' YELLOW=$'\e[33m' BLUE=$'\e[34m' MAGENTA=$'\e[35m' CYAN=$'\e[36m'
else
    BOLD='' DIM='' RESET='' RED='' GREEN='' YELLOW='' BLUE='' MAGENTA='' CYAN=''
fi

step() { echo; echo "${BOLD}${BLUE}==>${RESET} ${BOLD}$*${RESET}"; }
ok()   { echo "${GREEN}✔${RESET} $*"; }
warn() { echo "${YELLOW}!${RESET} ${YELLOW}$*${RESET}"; }
err()  { echo "${RED}✖ $*${RESET}" >&2; }
tag()  { echo "${CYAN}${BOLD}$IMAGE:$1${RESET}"; }

# Runs a command, then reports whether it worked
report() {
    if "$@"; then ok "Done."; else err "Failed (exit $?)."; return 1; fi
}

usage() {
    # the comment block at the top of this file
    awk '/^set -euo/ { exit } NR > 2 { sub(/^# ?/, ""); print }' "$0"
}

# Asks yes/no; fails (so the command stops) unless the answer is yes
confirm() {
    local answer
    read -r -p "${YELLOW}${BOLD}?${RESET} $1 ${DIM}[y/N]${RESET} " answer
    [[ "$answer" =~ ^[Yy]$ ]] || { warn "Cancelled."; return 1; }
}

# The version from the environment or .env, else "local"
default_version() {
    local version="${QAUTH_VERSION:-}"
    if [[ -z "$version" && -f .env ]]; then
        version=$(sed -n 's/^QAUTH_VERSION=//p' .env | tail -n 1 | tr -d '\r"'"'")
    fi
    echo "${version:-local}"
}

set_version() {
    export QAUTH_VERSION="${1:-$(default_version)}"
    echo "  Image: $(tag "$QAUTH_VERSION")"
}

# Takes the options out of the arguments: --redis turns Redis on. What is left is the version.
REST=()
parse_flags() {
    REST=()
    local arg
    for arg in "$@"; do
        case "$arg" in
            --redis) WITH_REDIS=true ;;
            *) REST+=("$arg") ;;
        esac
    done
    if $WITH_REDIS || [[ "$(env_value QAUTH_REDIS_URL 2>/dev/null || true)" == redis://redis:* ]]; then
        WITH_REDIS=true
        export QAUTH_REDIS_URL="redis://redis:6379/0"
        BASE=(docker compose -f docker-compose.yaml -f docker-compose-build.yaml --profile redis)
    fi
}

# A random hex string of $1 bytes (twice as many characters)
random_secret() {
    if command -v openssl >/dev/null 2>&1; then
        openssl rand -hex "$1"
    else
        head -c "$1" /dev/urandom | od -An -vtx1 | tr -d ' \n'
    fi
}

# The value of KEY in .env (empty when unset or when there is no .env)
env_value() {
    [[ -f .env ]] || return 0
    sed -n "s/^$1=//p" .env | tail -n 1 | tr -d '\r"'"'"
}

# Sets KEY=value in .env: replaces the line, or adds one
set_env() {
    local tmp
    tmp=$(mktemp)
    if grep -q "^$1=" .env; then
        awk -v key="$1" -v value="$2" 'BEGIN { FS = OFS = "=" } $1 == key { print key "=" value; next } { print }' .env > "$tmp"
    else
        cp .env "$tmp"
        [ -n "$(tail -c1 "$tmp")" ] && printf '\n' >> "$tmp"  # a last line without newline would swallow the new key
        printf '%s=%s\n' "$1" "$2" >> "$tmp"
    fi
    cat "$tmp" > .env   # keeps the file's permissions
    rm -f "$tmp"
}

# The dummy secrets .env.example ships, so that nobody starts on a value anyone can read.
DUMMY_POSTGRES_PASSWORD=CHANGE_ME_dummy-postgres-password
DUMMY_SECRET_KEY=CHANGE_ME_dummy-secret-key-at-least-48-random-characters
DUMMY_SETUP_TOKEN=CHANGE_ME_dummy-setup-token

# Before 1.0.2 the database and port settings had no QAUTH_ prefix (POSTGRES_PASSWORD, HOST_PORT, ...), which clashed
# with another product's .env. An .env that still has the old names gets the new ones, with the same values.
rename_old_env_names() {
    local old new
    for old in POSTGRES_PASSWORD POSTGRES_USER POSTGRES_DB POSTGRES_HOST POSTGRES_PORT HOST_BIND_ADDRESS HOST_PORT DB_MEM_LIMIT DB_CPUS REDIS_MEM_LIMIT REDIS_CPUS; do
        new="QAUTH_$old"
        if grep -q "^$old=" .env && ! grep -q "^$new=" .env; then
            sed -i "s/^$old=/$new=/" .env
            ok "Renamed $old to $new in .env (the same value)"
        fi
    done
}

# Makes .env from .env.example when there is none, and gives the three secrets Compose needs
# random values when they are empty or, in the .env just made, still the dummies .env.example
# ships. A value you have set stays as it is. In an .env that already exists a dummy is only
# warned about: the database keeps the password it was created with, so changing it under an
# existing database would lock QAuth out, and a new secret key could not read what the old one wrote.
setup_env() {
    local fresh=false
    if [[ ! -f .env ]]; then
        [[ -f .env.example ]] || { err ".env.example is missing: run this from the QAuth folder."; return 1; }
        cp .env.example .env
        chmod 600 .env
        ok "Made .env from .env.example"
        fresh=true
    else
        echo "  .env exists: only empty required values are filled in; a dummy value is only warned about."
        rename_old_env_names
    fi
    local made=false value
    value=$(env_value QAUTH_POSTGRES_PASSWORD)
    if [[ -z "$value" ]] || { $fresh && [[ "$value" == "$DUMMY_POSTGRES_PASSWORD" ]]; }; then
        set_env QAUTH_POSTGRES_PASSWORD "$(random_secret 12)"
        ok "Made QAUTH_POSTGRES_PASSWORD"
        made=true
    fi
    value=$(env_value QAUTH_SECRET_KEY)
    if [[ -z "$value" ]] || { $fresh && [[ "$value" == "$DUMMY_SECRET_KEY" ]]; }; then
        set_env QAUTH_SECRET_KEY "$(random_secret 32)"
        ok "Made QAUTH_SECRET_KEY"
        made=true
    fi
    value=$(env_value QAUTH_SETUP_TOKEN)
    if [[ -z "$value" ]] || { $fresh && [[ "$value" == "$DUMMY_SETUP_TOKEN" ]]; }; then
        set_env QAUTH_SETUP_TOKEN "$(random_secret 16)"
        ok "Made QAUTH_SETUP_TOKEN (the first administrator asks for it)"
        made=true
    fi
    if $made; then
        warn ".env now holds passwords and keys: keep it private and never commit it."
        warn "Back up QAUTH_SECRET_KEY with your database backups: without it, stored keys and secrets cannot be read."
    fi
    if [[ "$(env_value QAUTH_POSTGRES_PASSWORD)" == "$DUMMY_POSTGRES_PASSWORD" ]]; then
        warn "QAUTH_POSTGRES_PASSWORD in .env is still the dummy value from .env.example, which anyone can read. Set your own before the first start: an existing database keeps the password it was created with."
    fi
    if [[ "$(env_value QAUTH_SECRET_KEY)" == "$DUMMY_SECRET_KEY" ]]; then
        warn "QAUTH_SECRET_KEY in .env is still the dummy value from .env.example, which anyone can read. Set your own before anyone signs in."
    fi
}

# Points latest at the version just pushed: the registry copies that image to the
# new tag, nothing is rebuilt. The image latest named before ($2, a digest, or
# nothing) stays on Docker Hub under its own version tag.
promote_latest() {
    step "Move latest"
    report docker buildx imagetools create --tag "$IMAGE:latest" "$IMAGE:$1" || return 1
    if [[ -n "$2" ]]; then
        echo "  The previous latest was $2. To put it back:"
        echo "  docker buildx imagetools create --tag $IMAGE:latest $IMAGE@$2"
    fi
}

push() {
    local all_platforms=false latest=true version="" arg
    for arg in "$@"; do
        case "$arg" in
            --all-platforms) all_platforms=true ;;
            --no-latest) latest=false ;;
            -*) err "Unknown option: $arg"; return 1 ;;
            *) version="$arg" ;;
        esac
    done
    if [[ -z "$version" || "$version" == "latest" || "$version" == "local" ]]; then
        err "Give the version to push, e.g. 0.2.0 (a stable version also moves latest; latest and local are not versions of their own)."
        return 1
    fi
    # an image pushed from a dirty or unpushed tree cannot be rebuilt from any commit: releases come from the tag workflow
    if [[ -n "$(git status --porcelain 2>/dev/null)" ]]; then
        err "The working tree has uncommitted changes. Commit or stash them: a pushed image must match a commit."
        return 1
    fi
    warn "Releases are normally made by pushing a server-v<version> tag (the release workflow); this pushes from your machine."
    # a prerelease never moves latest
    if $latest && [[ "$version" == *-* ]]; then
        warn "$version is a prerelease: latest is not moved."
        latest=false
    fi
    # what latest names now, kept to print so it can be put back
    local previous="" what
    what=$(tag "$version")
    if $latest; then
        previous=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{.Manifest.Digest}}' 2>/dev/null || true)
        what="$what and $(tag latest) (replacing the current latest${previous:+, $previous})"
    fi
    if $all_platforms; then
        step "Build for amd64 + arm64 and push"
        set_version "$version"
        confirm "Build $what for amd64 and arm64 and push to Docker Hub?" || return 1
        report docker buildx build --platform linux/amd64,linux/arm64 \
            -f server/Dockerfile -t "$IMAGE:$version" --push . || return 1
    else
        step "Push to Docker Hub"
        set_version "$version"
        if ! docker image inspect "$IMAGE:$version" >/dev/null 2>&1; then
            err "There is no local $IMAGE:$version. Build it first: bash run.sh build $version"
            return 1
        fi
        warn "This pushes the image built for this machine only ($(docker version -f '{{.Server.Arch}}'))."
        warn "Choose \"push all\" for amd64 and arm64."
        if $latest; then
            warn "latest would then be for this platform only too: other platforms could no longer pull it."
        fi
        confirm "Push $what to Docker Hub?" || return 1
        report "${BASE[@]}" push api || return 1
    fi
    if $latest; then
        promote_latest "$version" "$previous"
    fi
}

run() {
    local command="${1:-}"
    [[ $# -gt 0 ]] && shift
    case "$command" in
        setup)
            step "Make .env"
            setup_env
            ;;
        start)
            parse_flags "$@"; set -- ${REST[@]+"${REST[@]}"}
            step "Set up and start QAuth from this checkout"
            setup_env || return 1
            set_version "${1:-}"
            "${BASE[@]}" up -d --build --wait --wait-timeout 300 || { err "Failed. See: bash run.sh logs"; return 1; }
            report "${BASE[@]}" ps --format "$PS_FORMAT"
            local port token
            port=$(env_value QAUTH_HOST_PORT)
            token=$(env_value QAUTH_SETUP_TOKEN)
            echo "  Open ${BOLD}http://localhost:${port:-8080}${RESET}: the sign-in page asks you to set up the first administrator."
            if [[ -n "$token" ]]; then
                echo "  The setup token for that form is the QAUTH_SETUP_TOKEN line in ${BOLD}.env${RESET}"
            else
                echo "  The setup token is the QAUTH_SETUP_TOKEN in .env"
            fi
            if $WITH_REDIS; then echo "  Redis is on (it takes the fast jobs off Postgres)."; fi
            ;;
        build)
            step "Build the image from this checkout"
            set_version "${1:-}"
            report "${BASE[@]}" build api
            ;;
        rebuild)
            parse_flags "$@"; set -- ${REST[@]+"${REST[@]}"}
            step "Rebuild from scratch and start"
            set_version "${1:-}"
            # chained with &&: the menu runs commands without set -e
            "${BASE[@]}" build --no-cache --pull api &&
                "${BASE[@]}" up -d --wait --wait-timeout 300 &&
                report "${BASE[@]}" ps --format "$PS_FORMAT" ||
                { err "Failed."; return 1; }
            ;;
        up)
            parse_flags "$@"; set -- ${REST[@]+"${REST[@]}"}
            step "Start QAuth"
            set_version "${1:-}"
            # --no-build: use the local image of that version, or pull it; never build by surprise
            "${BASE[@]}" up -d --no-build --wait --wait-timeout 300 &&
                report "${BASE[@]}" ps --format "$PS_FORMAT" ||
                { err "Failed. No image $IMAGE:${QAUTH_VERSION}? Build it (bash run.sh build ${QAUTH_VERSION}) or give a version that exists on Docker Hub."; return 1; }
            echo "  Open ${BOLD}http://localhost:$(env_value QAUTH_HOST_PORT | grep . || echo 8080)${RESET}"
            ;;
        down)
            BASE=(docker compose -f docker-compose.yaml -f docker-compose-build.yaml --profile redis)  # takes Redis down too, if it ran
            if [[ "${1:-}" == "-v" ]]; then
                step "Stop and delete all data"
                warn "This deletes the qauth-db volume: every account, session and security log entry."
                confirm "Delete ALL QAuth data?" || return 1
                report "${BASE[@]}" down -v
            else
                step "Stop (data is kept)"
                report "${BASE[@]}" down
            fi
            ;;
        push) push "$@" ;;
        test)
            step "Lint and tests"
            bash scripts/test.sh "$@"
            ;;
        test-services)
            step "Lint and tests on Postgres and Redis"
            bash scripts/test-services.sh "$@"
            ;;
        load)
            step "Load test"
            bash scripts/load.sh "$@"
            ;;
        admin)
            step "Create an administrator"
            echo "  QAuth must be running. It asks for the password."
            read -r -p "${MAGENTA}${BOLD}?${RESET} Email: " email
            [[ -n "$email" ]] || { err "An email is needed."; return 1; }
            read -r -p "${MAGENTA}${BOLD}?${RESET} Name ${DIM}[optional]${RESET}: " name
            "${BASE[@]}" exec api qauth create-admin --email "$email" ${name:+--name "$name"}
            ;;
        ps)
            step "Status"
            BASE=(docker compose -f docker-compose.yaml -f docker-compose-build.yaml --profile redis)
            "${BASE[@]}" ps --format "$PS_FORMAT"
            ;;
        logs)
            step "Server log ${DIM}(Ctrl+C to stop)${RESET}"
            "${BASE[@]}" logs -f api
            ;;
        -h|--help|help) usage ;;
        *) usage; return 1 ;;
    esac
}

# Asks for the version, offering the current one
ask_version() {
    local default version
    default=$(default_version)
    read -r -p "${MAGENTA}${BOLD}?${RESET} Version ${DIM}[$default]${RESET}: " version
    echo "${version:-$default}"
}

# Whether QAuth is running, and which image, for the menu header
state() {
    local image
    image=$("${BASE[@]}" ps --status running --format '{{.Image}}' api 2>/dev/null || true)
    if [[ -n "$image" ]]; then
        echo "${GREEN}● running${RESET} ${CYAN}$image${RESET}"
    else
        echo "${DIM}○ stopped${RESET}"
    fi
}

item() {  # number, name, description, colour of the number
    printf "  ${4:-$CYAN}${BOLD}%s${RESET}  %-10s ${DIM}%s${RESET}\n" "$1" "$2" "$3"
}

menu() {
    local choice version
    while true; do
        echo
        echo "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
        echo "  ${BOLD}QAuth${RESET}   $(state)"
        echo "${BOLD}${BLUE}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RESET}"
        echo "  ${DIM}First time${RESET}"
        item s start    "make .env, build from this checkout and start" "$GREEN"
        item r "start +redis" "the same, with the optional Redis" "$GREEN"
        echo "  ${DIM}Image${RESET}"
        item 1 build    "build from this checkout"
        item 2 rebuild  "build from scratch, then start"
        echo "  ${DIM}Run${RESET}"
        item 3 up       "start QAuth"
        item 4 down     "stop (data is kept)"
        item 5 "down -v" "stop and DELETE all data" "$RED"
        item a admin    "create an administrator (needs it running)"
        echo "  ${DIM}Docker Hub${RESET}"
        item 6 push     "push the image you built, and move latest"
        item 7 "push all" "build amd64 + arm64, push, and move latest"
        echo "  ${DIM}Check${RESET}"
        item t test     "lint and tests"
        item l load     "load test with an HTML report (quick)"
        echo "  ${DIM}Look${RESET}"
        item 8 ps       "status"
        item 9 logs     "follow the server's log"
        item 0 quit     ""
        echo
        read -r -p "${BOLD}Choose:${RESET} " choice || exit 0
        # a failed command shows its error and returns to the menu
        case "$choice" in
            s|start) run start || true ;;
            r) run start --redis || true ;;
            1) version=$(ask_version); run build "$version" || true ;;
            2) version=$(ask_version); run rebuild "$version" || true ;;
            3) version=$(ask_version); run up "$version" || true ;;
            4) run down || true ;;
            5) run down -v || true ;;
            a|admin) run admin || true ;;
            6) version=$(ask_version); push "$version" || true ;;
            7) version=$(ask_version); push "$version" --all-platforms || true ;;
            t|test) run test || true ;;
            l|load) run load quick || true ;;
            8) run ps || true ;;
            9) trap 'true' INT; run logs || true; trap - INT ;;
            0|q|quit|exit) echo "${DIM}Bye.${RESET}"; exit 0 ;;
            *) err "Choose a number from the list." ;;
        esac
    done
}

if [[ $# -eq 0 ]]; then
    menu
else
    run "$@"
fi
