#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Back up the QAuth database from the bundled compose setup, and optionally prove the dump restores.
#   scripts/backup.sh                     write backups/qauth-<UTC time>.dump (a pg_dump custom-format file)
#   scripts/backup.sh --verify            ... and restore it into a throwaway Postgres and count the people
#   scripts/backup.sh --verify FILE       only verify an existing dump
#   scripts/backup.sh --prune             delete old dumps in backups/ (keeps BACKUP_KEEP_DAILY days and BACKUP_KEEP_WEEKLY weeks; also after a backup)
# BACKUP_DATABASE_URL=postgresql://user:pass@host/db  dumps that database instead of the compose `db` service (an external Postgres).
# BACKUP_DIR (default backups), BACKUP_KEEP_DAILY (default 7), BACKUP_KEEP_WEEKLY (default 4); BACKUP_KEEP_DAILY=0 and BACKUP_KEEP_WEEKLY=0 would keep nothing, so --prune refuses that.
# The dump has no grants (--no-acl) and no owners, so it restores anywhere, also into a database without the roles of
# deploy/docker-compose.roles.yml; after a restore into that setup, `up` (or deploy/roles/apply-roles.sh) gives the roles their grants again.
# Back up QAUTH_SECRET_KEY next to the dump (docs/BACKUP.md): without it, signing keys and authenticator
# secrets in the dump cannot be read. Restore steps are in docs/BACKUP.md.
set -euo pipefail
cd "$(dirname "$0")/.."
POSTGRES_IMAGE="postgres:19@sha256:766ddae4967301b9802b341bb596905f11dd5c558149690a7a4d80c2f61bbcf9"
dump="" verify=0 prune=0
dir="${BACKUP_DIR:-backups}" keep_daily="${BACKUP_KEEP_DAILY:-7}" keep_weekly="${BACKUP_KEEP_WEEKLY:-4}"
for arg in "$@"; do
  case "$arg" in
    --verify) verify=1 ;;
    --prune) prune=1 ;;
    *) dump="$arg" ;;
  esac
done
# Keep the newest dump of each of the last N days and of each of the last N ISO weeks that have one; delete the rest.
prune_old() {
  case "$keep_daily$keep_weekly" in *[!0-9]*|"") echo "error: BACKUP_KEEP_DAILY and BACKUP_KEEP_WEEKLY must be numbers" >&2; exit 2 ;; esac
  if [ "$keep_daily" -eq 0 ] && [ "$keep_weekly" -eq 0 ]; then echo "error: refusing to keep nothing" >&2; exit 2; fi
  local f base day week days=0 weeks=0 last_day="" last_week="" removed=0
  for f in $(ls -1r "$dir"/qauth-*.dump 2>/dev/null); do  # newest first (the name carries the UTC time)
    base=$(basename "$f"); day=${base#qauth-}; day=${day%%T*}
    week=$(date -u -d "${day:0:4}-${day:4:2}-${day:6:2}" +%G-%V)
    keep=0
    if [ "$day" != "$last_day" ]; then
      last_day=$day
      if [ "$days" -lt "$keep_daily" ]; then days=$((days + 1)); keep=1; fi
    fi
    if [ "$week" != "$last_week" ]; then
      last_week=$week
      if [ "$weeks" -lt "$keep_weekly" ]; then weeks=$((weeks + 1)); keep=1; fi
    fi
    if [ "$keep" = 0 ]; then rm -f -- "$f"; removed=$((removed + 1)); fi
  done
  echo "prune: removed $removed old dump(s) from $dir (kept $keep_daily daily, $keep_weekly weekly)"
}
if [ "$prune" = 1 ] && [ -z "$dump" ] && [ "$verify" = 0 ]; then prune_old; exit 0; fi
if [ -z "$dump" ] || [ ! -f "$dump" ]; then
  if [ -n "$dump" ]; then echo "error: $dump does not exist" >&2; exit 2; fi
  mkdir -p "$dir"
  dump="$dir/qauth-$(date -u +%Y%m%dT%H%M%SZ).dump"
  if [ -n "${BACKUP_DATABASE_URL:-}" ]; then
    # an external Postgres: the URL is passed by name, so the password is not on a command line
    export BACKUP_DATABASE_URL
    docker run --rm -i --network host -e BACKUP_DATABASE_URL "$POSTGRES_IMAGE" sh -c 'pg_dump "$BACKUP_DATABASE_URL" --format=custom --no-owner --no-acl' > "$dump.part"
  else
    docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --format=custom --no-owner --no-acl' > "$dump.part"
  fi
  mv "$dump.part" "$dump"
  chmod 600 "$dump"
  echo "wrote $dump ($(wc -c < "$dump") bytes)"
fi
if [ "$verify" = 1 ]; then
  name="qauth-restore-check-$$"
  trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
  docker run -d --name "$name" -e POSTGRES_PASSWORD=check -e POSTGRES_DB=qauth "$POSTGRES_IMAGE" >/dev/null
  for _ in $(seq 1 30); do docker exec "$name" pg_isready -U postgres -d qauth >/dev/null 2>&1 && break; sleep 1; done
  docker exec -i "$name" pg_restore -U postgres -d qauth --no-owner --no-acl --exit-on-error < "$dump"
  people=$(docker exec "$name" psql -U postgres -d qauth -tAc "SELECT count(*) FROM qauth_users")
  version=$(docker exec "$name" psql -U postgres -d qauth -tAc "SELECT version_num FROM qauth_alembic_version")
  echo "restore check passed: $people people, schema revision $version ($(date -u +%F))"
fi
[ "$prune" = 1 ] && prune_old
exit 0
