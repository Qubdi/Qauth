<!-- SPDX-License-Identifier: Apache-2.0 -->
# Backup and restore

QAuth keeps everything in its database. Two things make a backup complete: **a dump of the database** and **the value of `QAUTH_SECRET_KEY`** (plus `QAUTH_SECRET_KEY_PREVIOUS` while a rotation is under way). Signing keys, authenticator secrets, identity-provider secrets and mail passwords are stored encrypted under the secret key: a dump without it restores people and history but not those secrets, and nobody can use their authenticator app until they are reset.

## Make a backup

With the bundled compose setup:

```
bash scripts/backup.sh            # writes backups/qauth-<UTC time>.dump
```

It runs `pg_dump --format=custom --no-owner --no-acl` inside the database container. The dump carries no owners and no grants, so it restores into any Postgres, with or without the limited roles of `deploy/docker-compose.roles.yml` (the next `up`, or `deploy/roles/apply-roles.sh`, gives `qauth_app` and `qauth_maint` their grants again). Copy the file off the machine, and keep the secret key in your secret store, not in the same place as the dump.

**An external Postgres, or Kubernetes.** The script reaches the compose `db` service by default. For a database you run yourself (a managed service, or Postgres next to the Kubernetes manifests), set `BACKUP_DATABASE_URL` to a libpq URL of a role that can read every table and the script dumps that database instead, from a throwaway `postgres` container on the host network:

```
BACKUP_DATABASE_URL='postgresql://backup_user:...@db.example.com:5432/qauth' bash scripts/backup.sh --verify
```

Or run the same command yourself wherever you can reach it: `pg_dump "$URL" --format=custom --no-owner --no-acl -f qauth.dump`. On Kubernetes, run it from a CronJob (image `postgres:19`, the URL from a Secret) that writes to a volume or object storage; the platform's own snapshots of the database also work, but then test the restore the same way.

## Retention: how long to keep backups

A backup that is never deleted is a second copy of everyone's personal data, including people who have since been erased (see "Erasure and backups" below). Pick a rule, write it down and make a job apply it. The default this project suggests: **keep 7 daily and 4 weekly backups** (the newest dump of each of the last 7 days, and of each of the last 4 weeks), so nothing is older than about five weeks. The owner of the instance may choose differently (longer if you must keep history, shorter if you hold sensitive data); whatever the number, it is also the longest time an erased person can still be found in your backups.

```
bash scripts/backup.sh --prune                      # delete dumps outside the rule (BACKUP_DIR, default backups/)
BACKUP_KEEP_DAILY=14 BACKUP_KEEP_WEEKLY=8 bash scripts/backup.sh --prune
```

Add `--prune` to a backup run to prune after it is written; `--prune` alone only deletes; it refuses to run with both numbers at 0. It looks at the time in the file name, so do not rename dumps. Copies you made elsewhere (object storage, another host) need the same rule: use the storage's lifecycle rule.

Run it from cron or a systemd timer, for example once a night:

```
# /etc/cron.d/qauth-backup  (as the user that runs docker; adjust the path)
15 2 * * *  qauth  cd /srv/qauth && bash scripts/backup.sh --prune >> backups/backup.log 2>&1
```

```
# /etc/systemd/system/qauth-backup.service and qauth-backup.timer
[Service]
Type=oneshot
WorkingDirectory=/srv/qauth
ExecStart=/usr/bin/bash scripts/backup.sh --prune
[Timer]
OnCalendar=*-*-* 02:15:00
Persistent=true
[Install]
WantedBy=timers.target
```

(The `[Timer]` and `[Install]` parts go in the `.timer` file; the unit name must match.) Then copy `backups/` off the machine. A job that fails silently is the usual way backups stop: look at the log, or alert when the newest file is older than two days.

## Prove a backup restores

A backup nobody has restored is a guess. This restores the dump into a throwaway Postgres and counts the people:

```
bash scripts/backup.sh --verify                       # make a dump and test it
bash scripts/backup.sh --verify backups/some.dump     # test an existing dump
```

The check restores with `--no-owner --no-acl`, so a dump made with the limited roles in place (an older dump carries `GRANT ... TO qauth_app`) restores in the throwaway database, which does not have those roles. Run it after every change of Postgres version and at least once a quarter, and write the date in the log below.

## Restore

1. Stop every QAuth copy.
2. Create an empty database (and the role the server uses), then restore:
   `pg_restore --no-owner --no-acl --exit-on-error -d <database> qauth-….dump`
   With the roles overlay (`deploy/docker-compose.roles.yml`) or an external Postgres that has them, run `deploy/roles/apply-roles.sh` as the owner afterwards (the overlay's `roles` service does it at `up`), because a dump without grants leaves `qauth_app` and `qauth_maint` without access.
3. Start the **same QAuth version** that made the dump with the **same `QAUTH_SECRET_KEY`**. A newer version migrates the schema at start (`QAUTH_AUTO_MIGRATE=true`, or `qauth migrate`).
4. Check `GET /auth/ready` answers 200, sign in, and look at **System → Signing keys**.
5. Sessions made after the dump are gone: people sign in again.
6. **Erase again whoever was erased after the dump** (next section) before you let anyone in.

## Erasure and backups

Erasing an account removes it from the live database, not from backups. A dump made before the erasure still holds that person, and restoring it brings them back (account, email, sign-in history). Two rules follow:

- **Backups expire.** Delete dumps by the retention rule above; the retention period is the longest an erased person stays in your copies. Say so in your privacy notice.
- **After a restore, erase again.** QAuth keeps **no list of erased people** inside the database: the audit log keeps the erasure as an anonymised row (`target_id` is a one-way pseudonym), and the raw id is sent to the audit sinks as a `privacy.erasure` event and kept nowhere else (a sink that was down gets it again from a retry queue, `qauth_sink_erasure_notices`, until it takes it or the notice is a week old; the row is then deleted). A restore also throws away every audit row written after the dump, so the database cannot tell you whom to erase again. The practical procedure:
  1. Keep an **erasure log outside the database**: for each erasure, the person's id (or email) and the date. The administrator's ticket or request record can be the log. If you send audit events to a file or syslog sink, its `privacy.erasure` events already hold the ids (`target_id`): search the sink for them since the date of the dump.
  2. After the restore, before reopening, erase each id on that list that is back: the people list in the admin pages, or `DELETE /auth/admin/users/{user_id}` (needs a fresh step-up); a person who asks themselves can use `DELETE /auth/me`. A person already gone answers 404; that is fine.
  3. Check with `GET /auth/admin/users` that they are gone and write the date next to the entry in your log.

This is a procedure, not a feature: QAuth does not replay erasures for you.

## Restore test log

Each line says what was run. Add a line after every restore test, with the date, the dump and who did it.

| Date (UTC) | Dump | People | Schema | Done by |
|------------|------|-------:|--------|---------|
| 2026-11-28 | `scripts/backup.sh --verify`, made from a throwaway compose project (`audit-f-bk`, a copy of the repo with the roles overlay, database filled by `qauth migrate` and the roles script, then removed). The dump is 116 KB. The same run also restored an older dump made with grants (it failed before the `--no-acl` change: `role "qauth_app" does not exist`, and passed after). **Not a production restore:** the database held no people and the production key and data were not involved. | 0 | 0026 | audit run, not a production restore |
|  |  |  |  |  |
