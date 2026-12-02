#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Validate the deployment files without starting anything (TEST-315): every documented docker compose combination
# (`docker compose config -q`), the Kubernetes manifests (kubeconform) and the Caddyfile (`caddy validate`). Needs only Docker.
#   scripts/check-config.sh        (make check-config)
# The compose files read secrets from .env; the dummy values below stand in, so the check runs on a bare checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
KUBECONFORM_IMAGE="${KUBECONFORM_IMAGE:-ghcr.io/yannh/kubeconform:v0.8.0}"
CADDY_IMAGE="${CADDY_IMAGE:-caddy:2-alpine}"
env_file=$(mktemp); trap 'rm -f "$env_file"' EXIT
cat > "$env_file" <<'ENV'
QAUTH_POSTGRES_PASSWORD=dummy-postgres-password
QAUTH_APP_DB_PASSWORD=dummy-app-role-password
QAUTH_MAINT_DB_PASSWORD=dummy-maintenance-role-password
QAUTH_SECRET_KEY=dummy-secret-key-at-least-48-random-characters-0000
ENV
fail=0
check() {  # check <compose args...>: the files and options of one documented combination
  if docker compose --env-file "$env_file" "$@" config -q; then echo "ok   docker compose $*"
  else echo "FAIL docker compose $*" >&2; fail=1; fi
}
B=(-f docker-compose.yaml)
check "${B[@]}"
check "${B[@]}" --profile redis
check "${B[@]}" -f docker-compose-build.yaml
check "${B[@]}" -f deploy/docker-compose.caddy.yml
check "${B[@]}" -f docker-compose-build.yaml -f deploy/docker-compose.roles.yml
check "${B[@]}" -f deploy/docker-compose.caddy.yml -f deploy/docker-compose.split-replicas.yml --profile redis
check -f deploy/docker-compose.replicas.yml
check -f deploy/docker-compose.replicas.yml -f deploy/docker-compose.read-replica.yml
if docker run --rm -v "$PWD/deploy/kubernetes:/k:ro" "$KUBECONFORM_IMAGE" -strict -summary /k; then echo "ok   kubeconform deploy/kubernetes"
else echo "FAIL kubeconform deploy/kubernetes" >&2; fail=1; fi
if docker run --rm -e QAUTH_SITE=:8080 -v "$PWD/deploy/Caddyfile:/etc/caddy/Caddyfile:ro" "$CADDY_IMAGE" caddy validate --config /etc/caddy/Caddyfile >/dev/null 2>&1; then echo "ok   caddy validate deploy/Caddyfile"
else echo "FAIL caddy validate deploy/Caddyfile" >&2; fail=1; fi
exit "$fail"
