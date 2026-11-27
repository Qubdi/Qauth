#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# SEC-196: three database roles instead of one that owns everything.
#   owner  (you connect as it)  creates and changes the tables: only `qauth migrate` runs as it
#   qauth_app                   what the server runs as: read and write rows, but only INSERT and SELECT on the audit log
#   qauth_maint                 what erasure, the audit purge and `qauth maintenance` run as: the same, and also UPDATE and DELETE on the audit log
# Run it as the owner (PGHOST, PGUSER, PGPASSWORD, PGDATABASE) after every `qauth migrate`: a release can add tables.
# It is safe to run again. The two passwords come from QAUTH_APP_PASSWORD and QAUTH_MAINT_PASSWORD.
set -eu
: "${QAUTH_APP_PASSWORD:?set QAUTH_APP_PASSWORD}" "${QAUTH_MAINT_PASSWORD:?set QAUTH_MAINT_PASSWORD}"
psql -v ON_ERROR_STOP=1 -v app_pw="$QAUTH_APP_PASSWORD" -v maint_pw="$QAUTH_MAINT_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', r) FROM unnest(ARRAY['qauth_app', 'qauth_maint']) AS r
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = r) \gexec
ALTER ROLE qauth_app PASSWORD :'app_pw';
ALTER ROLE qauth_maint PASSWORD :'maint_pw';
SELECT format('GRANT CONNECT ON DATABASE %I TO qauth_app, qauth_maint', current_database()) \gexec
GRANT USAGE ON SCHEMA public TO qauth_app, qauth_maint;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO qauth_app, qauth_maint;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO qauth_app, qauth_maint;
-- the audit log is append-only for the server
REVOKE UPDATE, DELETE, TRUNCATE ON qauth_audit_log FROM qauth_app;
-- and on each monthly partition of it (the table is partitioned by month since migration 0024)
DO $$
DECLARE part regclass;
BEGIN
  FOR part IN SELECT inhrelid::regclass FROM pg_inherits WHERE inhparent = 'qauth_audit_log'::regclass LOOP
    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON %s FROM qauth_app', part);
  END LOOP;
END $$;
SQL
