<!-- SPDX-License-Identifier: Apache-2.0 -->
# Runbook

Four situations and what the code does in each. The commands assume the Docker Compose setup from [SERVER.md](SERVER.md); with Kubernetes use `kubectl` with the same `qauth` commands. Where this page says the project has not tested something, that is stated, so you know to rehearse it yourself.

## 1. The service is down

Find out which layer is failing first.

1. `bash run.sh ps` (or `docker compose ps`) shows whether the `qauth`, `db` (and `redis`) containers run. `bash run.sh logs` follows the server log.
2. Ask the server itself:
   - `GET /auth/health` answers 503 only when the database cannot be reached. A refused connection means the process is not running.
   - `GET /auth/ready` also answers 503 while a copy is draining after a stop signal (normal during a restart, for at most `QAUTH_SHUTDOWN_DELAY` seconds).
3. If the server refuses to start, it prints one line to stderr and exits with status 2. The causes it reports are: a missing `QAUTH_SECRET_KEY` or `QAUTH_DATABASE_URL`, a misspelled `QAUTH_*` variable, a bad value for a known one, an unreadable `*_FILE`. Fix the environment and start again. With `QAUTH_REPLICATED=true` it also refuses to start without Redis and Postgres.
4. If the database is down, QAuth is down: restore Postgres first (case 4 if its data is lost). Redis trouble alone is not fatal: status becomes `degraded` and Postgres carries on, except on a replicated instance where Redis is mandatory.
5. If sign-in works but email or log delivery stalls, look at the `qauth_outbox_oldest_pending_seconds` and `qauth_app_events_oldest_pending_seconds` metrics. The same jobs can be run by hand: `qauth send-outbox`, `qauth deliver-app-events`, `qauth deliver-audit` (`deliver-app-events` and `deliver-audit` exit with status 1 when a delivery failed).
6. Locked out of the admin account: `qauth reset-password --email ...` (prints a temporary password and ends all sessions), `qauth mfa-reset --email ...` (lost device), `qauth enable-password-login` (single sign-on broke and passwords were switched off).

## 2. A migration failed

`qauth migrate` (and `QAUTH_AUTO_MIGRATE=true` at start) runs the whole upgrade in one database transaction and, on Postgres, first takes an advisory lock so copies that migrate together take turns. Postgres can roll back schema changes, so a failure is expected to leave the schema at its previous revision; the version is kept in the table `qauth_alembic_version`. The project has not rehearsed every failure path, so confirm it before acting.

1. Read the error from `qauth migrate` (or the first server log lines). Do not start the new image against the half-known state.
2. Check the revision: `SELECT * FROM qauth_alembic_version;`. If it is the old revision, nothing was applied.
3. Fix the cause (permissions of the database role, a full disk, a lock held by another session) and run `qauth migrate` again. It is safe to repeat; when nothing is left it prints `schema is up to date`.
4. If the revision is neither the old one nor the new head, or data was changed, do not edit the version table. Restore from the backup taken before the upgrade (case 4) and report the failure. [UPGRADING.md](UPGRADING.md) advises running `qauth migrate` against a copy of production data first, and says downgrades exist for development only.
5. With several copies, run `qauth migrate` once (a Kubernetes Job, `deploy/kubernetes/qauth-migrate-job.yaml`) and leave `QAUTH_AUTO_MIGRATE=false`.

## 3. Roll back to the previous image

1. Pick the previous image tag (images are named by `QAUTH_IMAGE` and `QAUTH_VERSION`; the Compose file and the Kubernetes manifests pin one).
2. If the new release ran a migration, check [CHANGELOG.md](../CHANGELOG.md) for it. Releases are meant to follow "expand, then contract" ([UPGRADING.md](UPGRADING.md)), so the previous release should keep working on the newer schema. If the changelog says the schema change is not backward compatible, restore the database from before the upgrade instead (case 4): a plain image rollback is not enough.
3. Start the old image: set `QAUTH_VERSION` to the old tag and run `bash run.sh up` (uses the local image of that version, or pulls it), or change the image in your manifest and apply it. Rolling Kubernetes updates drop a copy from the load balancer first because `/auth/ready` turns 503 while it drains.
4. Do not run `qauth migrate` downgrades in production.
5. Keep `QAUTH_SECRET_KEY` unchanged across the rollback. If you rotated it during the release (`qauth rotate-secret`), keep both keys set as that procedure describes ([CONFIGURATION.md](CONFIGURATION.md)).

## 4. Restore the database

Everything that matters is in Postgres; Redis holds nothing that must survive ([SERVER.md](SERVER.md)). The project ships no backup job and has not tested a restore, so make a backup and try this procedure on a copy before you need it.

1. Back up regularly with Postgres's own tools (for example `pg_dump` in custom format, or your platform's snapshots). Also keep `QAUTH_SECRET_KEY` (and `QAUTH_SECRET_KEY_PREVIOUS` if set) with the backup: stored signing keys and other secrets are encrypted under it and cannot be read without it.
2. To restore: stop every `qauth` copy so nothing writes during the restore, restore the dump into an empty database (`pg_restore` for a custom-format dump), then check `SELECT * FROM qauth_alembic_version;`.
3. Start the image that matches that revision (case 3). If you start a newer image, run `qauth migrate` first.
4. Sign-in sessions made after the backup are gone, and people may need to sign in again. Audit rows, accounts and changes made after the backup are lost.
5. After the restore, sign in as an administrator and check the activity log and the health page (`GET /auth/admin/health`). If no administrator can sign in, use the recovery commands in case 1.
