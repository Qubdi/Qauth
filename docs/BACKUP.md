<!-- SPDX-License-Identifier: Apache-2.0 -->
# Backup and restore

QAuth keeps everything in its database. Two things make a backup complete: **a dump of the database** and **the value of `QAUTH_SECRET_KEY`** (plus `QAUTH_SECRET_KEY_PREVIOUS` while a rotation is under way). Signing keys, authenticator secrets, identity-provider secrets and mail passwords are stored encrypted under the secret key: a dump without it restores people and history but not those secrets, and nobody can use their authenticator app until they are reset.

## Make a backup

With the bundled compose setup:

```
bash scripts/backup.sh            # writes backups/qauth-<UTC time>.dump
```

It runs `pg_dump --format=custom` inside the database container. Run it from cron or a scheduler (daily is a sensible start), copy the file off the machine, and keep the secret key in your secret store, not in the same place as the dump. Another Postgres: `pg_dump --format=custom --no-owner -d <database>`.

## Prove a backup restores

A backup nobody has restored is a guess. This restores the dump into a throwaway Postgres and counts the people:

```
bash scripts/backup.sh --verify                       # make a dump and test it
bash scripts/backup.sh --verify backups/some.dump     # test an existing dump
```

Run it after every change of Postgres version and at least once a quarter, and write the date in the log below.

## Restore

1. Stop every QAuth copy.
2. Create an empty database (and the role the server uses), then restore:
   `pg_restore --no-owner --exit-on-error -d <database> qauth-….dump`
3. Start the **same QAuth version** that made the dump with the **same `QAUTH_SECRET_KEY`**. A newer version migrates the schema at start (`QAUTH_AUTO_MIGRATE=true`, or `qauth migrate`).
4. Check `GET /auth/ready` answers 200, sign in, and look at **Settings → Signing keys**.
5. Sessions made after the dump are gone: people sign in again.

## Restore test log

| Date | Dump | People | Schema | Done by |
|------|------|-------:|--------|---------|
|  |  |  |  |  |
