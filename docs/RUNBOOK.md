<!-- SPDX-License-Identifier: Apache-2.0 -->
# Runbook

Five situations and what the code does in each. The commands assume the Docker Compose setup from [SERVER.md](SERVER.md); with Kubernetes use `kubectl` with the same `qauth` commands. Where this page says the project has not tested something, that is stated, so you know to rehearse it yourself.

## 1. The service is down

Find out which layer is failing first.

1. `bash run.sh ps` (or `docker compose ps`) shows whether the `api`, `web`, `db` (and `redis`) containers run. `bash run.sh logs` follows the server log.
2. Ask the server itself:
   - `GET /auth/live` answers 200 while the process runs, and `GET /auth/health` answers 503 only when the database cannot be reached. A refused connection means the process is not running.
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
6. Kubernetes: a Job's pod template cannot be changed after it is created, and a finished Job stays for `ttlSecondsAfterFinished` (one hour). So applying the manifest again within that hour (a new image tag, or a retry) fails with a field-is-immutable error. Delete the old Job first: `kubectl delete job qauth-migrate --ignore-not-found`, then `kubectl apply -f qauth-migrate-job.yaml` and `kubectl wait --for=condition=complete job/qauth-migrate --timeout=300s`.

## 3. Roll back to the previous image

1. Pick the previous image tag (images are named by `QAUTH_IMAGE` and `QAUTH_VERSION`; the Compose file and the Kubernetes manifests pin one).
2. If the new release ran a migration, check [CHANGELOG.md](../CHANGELOG.md) for it. Releases are meant to follow "expand, then contract" ([UPGRADING.md](UPGRADING.md)), so the previous release should keep working on the newer schema: a copy that finds the database at a revision it does not know treats it as current (`/auth/ready` stays 200) and, with `QAUTH_AUTO_MIGRATE=true`, skips the migration instead of failing. A database that is behind the image still answers 503 until it is migrated. If the changelog says the schema change is not backward compatible, restore the database from before the upgrade instead (case 4): a plain image rollback is not enough.
3. Start the old image: set `QAUTH_VERSION` to the old tag and run `bash run.sh up` (uses the local image of that version, or pulls it), or change the image in your manifest and apply it. Rolling Kubernetes updates drop a copy from the load balancer first because `/auth/ready` turns 503 while it drains.
4. Do not run `qauth migrate` downgrades in production.
5. Keep `QAUTH_SECRET_KEY` unchanged across the rollback. If you rotated it during the release (`qauth rotate-secret`), keep both keys set as that procedure describes ([CONFIGURATION.md](CONFIGURATION.md)).

## 4. Restore the database

Everything that matters is in Postgres; Redis holds nothing that must survive ([SERVER.md](SERVER.md)). [BACKUP.md](BACKUP.md) has the backup script (`scripts/backup.sh`), a retention rule, the restore steps and a log of restore tests; `scripts/backup.sh --verify` restores a dump into a throwaway Postgres and counts the people. Run it before you need it, and put the result in that log.

1. Back up regularly (`bash scripts/backup.sh`, or `pg_dump` in custom format, or your platform's snapshots; see [BACKUP.md](BACKUP.md)). Also keep `QAUTH_SECRET_KEY` (and `QAUTH_SECRET_KEY_PREVIOUS` if set) with the backup: stored signing keys and other secrets are encrypted under it and cannot be read without it.
2. To restore: stop every `qauth` copy so nothing writes during the restore, restore the dump into an empty database (`pg_restore --no-owner --no-acl` for a custom-format dump; with the roles overlay run `deploy/roles/apply-roles.sh` afterwards), then check `SELECT * FROM qauth_alembic_version;`.
3. Start the image that matches that revision (case 3). If you start a newer image, run `qauth migrate` first.
4. Sign-in sessions made after the backup are gone, and people may need to sign in again. Audit rows, accounts and changes made after the backup are lost.
5. **Erase again whoever was erased after the backup.** A restore brings back accounts that were erased since the dump, and QAuth keeps no list of erased people in the database (the erasure is only an anonymised audit row, and the audit rows after the dump are gone too). Take the ids from your own erasure log, or from the `privacy.erasure` events in a file or syslog audit sink, and erase each one that is back (`DELETE /auth/admin/users/{user_id}`) before people sign in. Backups themselves should expire by your retention rule ([BACKUP.md](BACKUP.md), "Erasure and backups").
6. After the restore, sign in as an administrator and check the activity log and the health page (`GET /auth/admin/health`). If no administrator can sign in, use the recovery commands in case 1.

## 5. A suspected leak of personal data

This is a list of what QAuth stores and where, to help you judge what a leak exposed. It is not legal advice; who must be told, and by when, depends on your jurisdiction and your contracts. The table-by-table detail is in [DATABASE.md](DATABASE.md).

1. **Contain it.** Rotate whatever may have been seen (see the table below), restrict network access to the database and to backups, and keep the audit log and server logs as they are for the investigation. Do not delete rows to "clean up".
2. **Work out what was exposed.** Per store:

| Store | Personal data in it | What an attacker gets from a copy |
|---|---|---|
| `qauth_users` | email, display name, sign-in and password-change times, verification and admin flags | readable. The password is only a hash (`password_hash`); the authenticator secret is encrypted (`mfa_secret_enc`) |
| `qauth_audit_log` | the actor's email at the time, IP address, user agent, request id, event details; a keyed hash of the identifier of failed sign-ins | readable (it is the record of who did what), for as long as your audit retention keeps it |
| `qauth_sessions` | sign-in IP address and the first 400 characters of the user agent | readable. Session and refresh tokens are stored as hashes only |
| `qauth_outbox` | recipient address, subject and the body of mail not yet sent or kept for `expired_retention_days` | readable, including the mail body (`body`), which can hold a one-time link until the row is deleted |
| `qauth_signing_keys`, `qauth_sso_providers`, project mail passwords | the instance's own secrets | encrypted with `QAUTH_SECRET_KEY`: useless without it |
| Backups, log files, the audit sinks (webhook, syslog) | copies of the rows above | the same as the live tables; check them separately |
| `QAUTH_SECRET_KEY` | | with it, everything stored as `*_enc` can be read. If it was exposed together with a database copy, treat the encrypted secrets as exposed |

3. **Rotate.** If the secret key may be exposed, follow "Rotating the secret key" in [CONFIGURATION.md](CONFIGURATION.md) and rotate signing keys (**System -> Signing keys**). Rotating the signing keys ends access tokens signed by the old key once it is retired. Tell people whose password hash may have been copied to change their password, and reset authenticators if the secret key was exposed.
4. **Find who is affected.** Each pool is a separate set of people (`realm_id`): an app with its own people, or a group of apps. Use the people list and the audit log of each pool, and `GET /auth/admin/reports` for counts. Account export (`GET /auth/me/export`) shows what is held about one person.
5. **Who to tell.** QAuth does not send breach notices. The operator of the instance decides, and also has to decide about the apps and groups that run on it: each app or group's administrators manage their own people (see [APPS.md](APPS.md)), and QAuth's administrators cannot read an app's people when it is private, so they may need to tell those administrators and let them tell their own people. Record the time, what was exposed and who was told.

## 6. A secret leaked

Work out which secret it was, then use the matching row. The steps (and the order) for each are in [CONFIGURATION.md](CONFIGURATION.md): "Rotating the secret key" and "Rotating the other secrets". Change the value first, then look in the activity log for what it was used for since it leaked.

| Secret | What it opens | What to do |
|---|---|---|
| `QAUTH_SECRET_KEY` | every encrypted value, if a database copy was also exposed | `qauth rotate-secret`, then reset authenticators if the database leaked too |
| `QAUTH_POSTGRES_PASSWORD` (owner) | the whole database | `ALTER ROLE` in Postgres, then `.env` and restart; limit network access to the database |
| `QAUTH_APP_DB_PASSWORD`, `QAUTH_MAINT_DB_PASSWORD` | rows; the maintenance role also rewrites the audit log | rerun the roles script with new values, restart; maintenance role first |
| `QAUTH_METRICS_TOKEN` | the metrics page (counts, no personal data) | new value, restart, update the scraper |
| `QAUTH_SETUP_TOKEN` | creating the first administrator, only before one exists | new value (or remove it once the instance is set up), restart |
| `QAUTH_INTROSPECTION_SECRET` | who a token belongs to and its roles, for any app | new value, restart, update every caller; or move apps to their own client secrets |
| an API token | what its owner's role allows | revoke it, issue a new one |
| a SCIM token | create, change and delete people in its pool | delete it, create a new one in the directory |
