#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Starts a Postgres streaming replica of the "db" service: copies it once (pg_basebackup), then follows it.
set -eu
export PGDATA="${PGDATA:-/var/lib/postgresql/replica}"
if [ ! -s "$PGDATA/PG_VERSION" ]; then
  mkdir -p "$PGDATA"; chown postgres:postgres "$PGDATA"; chmod 700 "$PGDATA"
  # a failed attempt leaves a partial copy, and pg_basebackup refuses a non-empty directory
  until find "$PGDATA" -mindepth 1 -delete && PGPASSWORD="$POSTGRES_PASSWORD" gosu postgres pg_basebackup -h db -U "$POSTGRES_USER" -D "$PGDATA" -R -X stream; do
    echo "waiting for the primary..."; sleep 2
  done
fi
exec gosu postgres postgres -D "$PGDATA" -c hot_standby=on -c max_connections=100
