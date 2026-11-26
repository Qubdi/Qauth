#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Back up the QAuth database from the bundled compose setup, and optionally prove the dump restores.
#   scripts/backup.sh                     write backups/qauth-<UTC time>.dump (a pg_dump custom-format file)
#   scripts/backup.sh --verify            ... and restore it into a throwaway Postgres and count the people
#   scripts/backup.sh --verify FILE       only verify an existing dump
# Back up QAUTH_SECRET_KEY next to the dump (docs/BACKUP.md): without it, signing keys and authenticator
# secrets in the dump cannot be read. Restore steps are in docs/BACKUP.md.
set -euo pipefail
cd "$(dirname "$0")/.."
POSTGRES_IMAGE="postgres:19@sha256:766ddae4967301b9802b341bb596905f11dd5c558149690a7a4d80c2f61bbcf9"
dump="" verify=0
for arg in "$@"; do
  case "$arg" in
    --verify) verify=1 ;;
    *) dump="$arg" ;;
  esac
done
if [ -z "$dump" ] || [ ! -f "$dump" ]; then
  if [ -n "$dump" ]; then echo "error: $dump does not exist" >&2; exit 2; fi
  mkdir -p backups
  dump="backups/qauth-$(date -u +%Y%m%dT%H%M%SZ).dump"
  docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --no-owner' > "$dump"
  chmod 600 "$dump"
  echo "wrote $dump ($(wc -c < "$dump") bytes)"
fi
if [ "$verify" = 1 ]; then
  name="qauth-restore-check-$$"
  trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
  docker run -d --name "$name" -e POSTGRES_PASSWORD=check -e POSTGRES_DB=qauth "$POSTGRES_IMAGE" >/dev/null
  for _ in $(seq 1 30); do docker exec "$name" pg_isready -U postgres -d qauth >/dev/null 2>&1 && break; sleep 1; done
  docker exec -i "$name" pg_restore -U postgres -d qauth --no-owner --exit-on-error < "$dump"
  people=$(docker exec "$name" psql -U postgres -d qauth -tAc "SELECT count(*) FROM qauth_users")
  version=$(docker exec "$name" psql -U postgres -d qauth -tAc "SELECT version_num FROM qauth_alembic_version")
  echo "restore check passed: $people people, schema revision $version ($(date -u +%F))"
fi
