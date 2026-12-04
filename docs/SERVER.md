<!-- SPDX-License-Identifier: Apache-2.0 -->
# qauth-server: run it as a service

QAuth as a container, with a web UI and the background jobs. Apps in any language connect to it with OpenID Connect or the REST API, and check the signed tokens it issues. By default each app runs **its own** server with **its own** database, so nothing is shared. Several apps share one only if you point them at it ([FEDERATION.md](FEDERATION.md)).

The built-in web UI is in English only. For another language, build your own screens on the REST API (see [the own-screens example](../examples/own-screens)).

## Quick start

```bash
bash run.sh start               # makes .env with random secrets, builds the image, starts it (--redis adds Redis)
# or by hand:
cp .env.example .env            # fill in QAUTH_POSTGRES_PASSWORD, QAUTH_SECRET_KEY, QAUTH_SETUP_TOKEN
docker compose up -d            # runs the published image (qubdi/qauth, docker-compose.yaml, no build)
# or build it from this checkout instead (docker-compose-build.yaml adds the build step):
docker compose -f docker-compose.yaml -f docker-compose-build.yaml up --build -d
# add --profile redis, and QAUTH_REDIS_URL=redis://redis:6379/0 in .env, for the optional Redis
```

Open <http://localhost:8080>. The sign-in page shows a **Set up** form while nobody has an account: enter the setup token (`QAUTH_SETUP_TOKEN`), your email and a password that meets the rules, and you are the first administrator. The same step from a terminal:

```bash
curl -X POST localhost:8080/auth/bootstrap -H 'content-type: application/json' \
  -d '{"email":"you@example.com","password":"A-long-passphrase-1!","setup_token":"<your token>"}'
```

then sign in. Over HTTPS (production), set `QAUTH_COOKIE_SECURE=true` (the image defaults to `true`; the bundled `docker-compose.yaml` and `.env.example` default to `false` so that `http://localhost` works).

## Settings (environment)

Every library setting from [CONFIGURATION.md](CONFIGURATION.md) is `QAUTH_<NAME>` in upper case (`QAUTH_PUBLIC_URL`, `QAUTH_REDIS_URL`, `QAUTH_TRUSTED_PROXIES=10.0.0.0/8,192.168.0.0/16`, `QAUTH_MFA_REQUIRED_ROLES=owner,admin`). Any of them can instead be `QAUTH_<NAME>_FILE=/run/secrets/...`, which reads the value from a file (Docker and Kubernetes secrets). A misspelled `QAUTH_` variable stops the server with a message rather than being ignored.

Server-only settings:

| Variable | Default | Meaning |
|---|---|---|
| `QAUTH_DATABASE_URL` | required | `postgresql+asyncpg://user:pass@host/db` |
| `QAUTH_SECRET_KEY` | required | See the configuration reference. Keep it safe and stable |
| `QAUTH_SECRET_KEY_PREVIOUS` | unset | Only while rotating the secret key: the key being replaced. See "Rotating the secret key" in [CONFIGURATION.md](CONFIGURATION.md) |
| `QAUTH_OPERATOR` | the operating-system user | Only for the `qauth` command: the name recorded in the audit log as the person who ran it (for example `qauth create-admin`). Set it to a real name when several people share a login or when the user is `root` in a container |
| `QAUTH_HOST`, `QAUTH_PORT` | `0.0.0.0`, `8080` | Listen address |
| `QAUTH_AUTO_MIGRATE` | `false` | Create or upgrade the tables when the server starts. Off by default so that replicas do not race; run `qauth migrate` at deploy, or set `true` for a single instance (the first start of a new install needs one or the other) |
| `QAUTH_MAINTENANCE_DATABASE_URL` (or `_FILE`) | unset | A second database role that may UPDATE and DELETE rows in `qauth_audit_log`. When set, account erasure and the retention purge run on it, so `QAUTH_DATABASE_URL` can be a role with INSERT and SELECT only on that table (see below) |
| `QAUTH_DB_PROVISION` | `false` | `true`: at start, make the database login and the database that `QAUTH_DATABASE_URL` names, if they are missing. Needs `QAUTH_DB_ADMIN_URL`. See "Database provisioning" below |
| `QAUTH_DB_ADMIN_URL` (or `_FILE`) | unset | `postgresql+asyncpg://admin:pass@host/postgres`: a privileged login that `QAUTH_DB_PROVISION` uses once at start and then closes. Not used while `QAUTH_DB_PROVISION` is off |
| `QAUTH_DB_POOL_SIZE`, `QAUTH_DB_MAX_OVERFLOW` | `5`, `10` | Postgres connections kept, and extra ones allowed under load. Total per replica = both added; keep replicas x total under the database's `max_connections` |
| `QAUTH_DB_STATEMENT_TIMEOUT`, `QAUTH_DB_IDLE_IN_TRANSACTION_TIMEOUT` | `60`, `60` | Seconds. Postgres cancels a statement that runs longer, and ends a session left idle inside a transaction for longer; `0` turns a limit off. Migrations are exempt |
| `QAUTH_DB_POOL_RECYCLE`, `QAUTH_DB_POOL_TIMEOUT` | `1800`, `30` | Seconds before a connection is replaced; seconds to wait for a free one before failing |
| `QAUTH_DB_CONNECT_TIMEOUT` | `10` | Seconds to open a new database connection |
| `QAUTH_DB_STATEMENT_CACHE_SIZE` | `100` | asyncpg prepared-statement cache per connection. Set `0` behind PgBouncer in transaction pooling mode, which cannot keep prepared statements |
| `QAUTH_BACKGROUND` | `true` | Send queued email, deliver audit events and tidy up inside the server. Safe with several replicas |
| `QAUTH_REPLICATED` | `false` | This instance runs as several copies ([SCALING.md](SCALING.md)). Makes `QAUTH_REDIS_URL` and Postgres mandatory (the server refuses to start without them), and the copies take turns at background jobs |
| `QAUTH_MAX_CONCURRENCY` | 4 × (`QAUTH_DB_POOL_SIZE` + `QAUTH_DB_MAX_OVERFLOW`) | Most requests one process handles at once; more get an immediate 503 instead of queueing behind the database pool (raise it if your requests mostly wait on something other than the database) |
| `QAUTH_SHUTDOWN_DELAY` | `5` when replicated, else `0` | Seconds a stopping copy answers `GET /auth/ready` with 503 before it stops accepting requests, so the load balancer drops it first |
| `QAUTH_SHUTDOWN_TIMEOUT` | `25` | Seconds requests in flight get to finish after that |
| `QAUTH_INIT_ADMIN_EMAIL`, `QAUTH_INIT_ADMIN_PASSWORD` | unset | Make QAuth's own administrator at start if that address has no account yet (like `qauth create-admin`, and the way to skip the setup token). Both or neither. See "First-start provisioning" below |
| `QAUTH_INIT_APP_NAME`, `QAUTH_INIT_APP_REDIRECT_URIS` | unset | Register one app (a public client) at start if it is not there yet. Both are needed to make one; the addresses are comma separated. Needs `QAUTH_OIDC_PROVIDER_ENABLED=true` |
| `QAUTH_INIT_APP_CLIENT_ID` | generated | The app's id, when the deployment has to know it before QAuth runs (3 to 64 letters, digits, `.`, `_`, `-`; not like a generated `c_` id). Without it the app is found again by its name |
| `QAUTH_INIT_APP_LOGOUT_URIS`, `QAUTH_INIT_APP_SCOPES` | none; `openid profile email offline_access` | Where that app may send people after sign-out, and the scopes it may ask for |
| `QAUTH_INIT_APP_ADMIN_EMAIL`, `QAUTH_INIT_APP_ADMIN_PASSWORD` | unset | The app's first administrator, made in the app's own pool through the same invitation steps a person takes (so the password must meet the pool's rules). Both or neither |
| `QAUTH_REFRESH_IN_BODY` | `false` | Return and accept the refresh token in the JSON body instead of an `HttpOnly` cookie, for pages on another origin ([OWN-SCREENS.md](OWN-SCREENS.md)) |
| `QAUTH_REPLICA_DATABASE_URL` | unset | A read replica of the database (the same kind) for the reports, the activity log and `/metrics`; used only while it is fresh ([SCALING.md](SCALING.md)) |
| `QAUTH_REPLICA_MAX_LAG` | `5` | Seconds the replica may be behind before reads go back to the primary |
| `QAUTH_COOKIE_SECURE` | `true` | Set `false` only for plain-http development |
| `QAUTH_UI` | `true` | Serve the web UI |
| `QAUTH_UI_NAME` | `QAuth` | Name in the page title and header |
| `QAUTH_UI_THEME` | none | Path to a CSS file that overrides the theme variables (`--accent`, `--bg`, ...) |
| `QAUTH_METRICS_TOKEN` | none | At least 32 characters. When set, `GET /metrics` answers (Prometheus text) to this bearer token only; unset, there is no such page. Also accepts `QAUTH_METRICS_TOKEN_FILE` |
| `QAUTH_PREFIX` | `/auth` | Where the API is mounted |
| `QAUTH_ROLE` | `all` | `all`: one process serves the API and the pages. `api`: the API only (JSON API, OIDC, SCIM, background jobs, the QR route). `web`: the pages only; no database and no secret key, every other request is forwarded to `QAUTH_API_URL` |
| `QAUTH_API_URL` | none | `web` role only (required): where the `api` copy listens, for example `http://api:8080` |
| `QAUTH_LOG_LEVEL` | `info` | |
| `QAUTH_LOG_FORMAT` | `text` | `json` writes one JSON object per line (time, level, logger, message, exception), uvicorn's own lines included |

## First-start provisioning

An installation that has to work without anybody opening the web UI (a Compose file that starts an app next to QAuth) can say what must exist with the `QAUTH_INIT_*` settings above. At each start, after the tables are there, the server makes what is missing and leaves what exists alone:

1. the instance administrator (`QAUTH_INIT_ADMIN_*`), unless that address already has an account;
2. the app (`QAUTH_INIT_APP_NAME`, found again by `QAUTH_INIT_APP_CLIENT_ID` or, without one, its name);
3. that app's first administrator (`QAUTH_INIT_APP_ADMIN_*`), unless that address already has an account in the app's pool.

It is safe on every start and with several copies (one that loses the race finds the rows there). A changed password or redirect address in the settings later does nothing: edit the account or the app in QAuth. A value QAuth refuses (a weak password, a bad address) stops the start with the reason. `QAUTH_INIT_ADMIN_PASSWORD_FILE` and the other `_FILE` forms read a secret from a file. The settings are read only by the API (`QAUTH_ROLE` `all` or `api`), never by the `web` copy. If the schema is not current (`QAUTH_AUTO_MIGRATE` off and `qauth migrate` not run) nothing is made and the log says so. Everything it makes is in the audit log, done by `QAUTH_INIT`.

## Database provisioning

QAuth needs a database and a login to run as, and creates its tables itself (`QAUTH_AUTO_MIGRATE`), but by default not the database or the login: the bundled Postgres container makes them from `QAUTH_POSTGRES_USER`, `QAUTH_POSTGRES_PASSWORD` and `QAUTH_POSTGRES_DB`, or you make them yourself. When QAuth shares a PostgreSQL with another product, which already made its own database, a second database and login have to be made there. Without this setting that takes a one-shot container or a script in the deployment; with it, QAuth does it.

Set `QAUTH_DB_PROVISION=true` and give `QAUTH_DB_ADMIN_URL`. At each start, before anything else connects to the database, the server:

1. connects once with `QAUTH_DB_ADMIN_URL` (to the database that URL names, `postgres` if it names none);
2. makes the login `QAUTH_DATABASE_URL` names, with its password, if it does not exist; a login that exists is given that password, so `.env` stays the one place it is kept;
3. makes the database `QAUTH_DATABASE_URL` names, owned by that login, if it does not exist;
4. closes the connection.

The login, password and database are the ones in `QAUTH_DATABASE_URL`, so there is one place to say them (with Compose they are built from `QAUTH_POSTGRES_USER`, `QAUTH_POSTGRES_PASSWORD` and `QAUTH_POSTGRES_DB`). The login and database names may only have letters, digits and underscores (up to 63, not starting with a digit); the password may be anything, written URL-encoded in the URL. To make your own database and login instead, leave `QAUTH_DB_PROVISION` off and set `QAUTH_DATABASE_URL` to them.

- **Safe to repeat and with several copies.** It is safe on every start. Copies that start together take turns (one lock), so it is made once. Nothing is ever dropped, and a database that exists is never changed: one that exists but belongs to another login is left as it is, with a warning in the log.
- **Logins it leaves alone.** A login that is a superuser keeps its password (QAuth should not run as one; the log says so), and so does the admin login when it is also the login QAuth runs as.
- **The admin login** is a superuser, or a login with `CREATEDB` and `CREATEROLE` that made the login itself. For the second kind, QAuth lends it the right to become the new login for the one `CREATE DATABASE` statement and takes it back. A login that already existed and that the admin login has no `ADMIN OPTION` on cannot be used this way: the start stops and says so.
- **It stays in the environment.** `QAUTH_DB_ADMIN_URL` is only used at start, but it stays in the container's environment for as long as the container runs, where anyone who can read that environment can read it. Prefer a login with only `CREATEDB` and `CREATEROLE` to a superuser, pass it as `QAUTH_DB_ADMIN_URL_FILE` (a Docker or Kubernetes secret), and once the database exists, turn `QAUTH_DB_PROVISION` off and remove the setting: if it is left set while the switch is off, the server warns that it is not used.
- **A failure stops the start with the reason**: the admin login cannot connect (wrong host or password), or may not make a login or database. The message says which and never carries a password or a statement. The CREATE ROLE statement does carry the password to the server; if the server logs statements (`log_statement`), it reaches that log.
- Read only by the API (`QAUTH_ROLE` `all` or `api`); the `web` copy has no database and ignores both settings.

## The container

Based on `python:3.15-slim`, runs as a non-root user, works with a read-only filesystem and no capabilities (the compose file does both), and has a health check on `/auth/live`. The compose file limits the `api` container to `QAUTH_CPUS` CPUs (2) and `QAUTH_MEM_LIMIT` (512m by default); for sign-ins set 2g in `.env` (see [PERFORMANCE.md](PERFORMANCE.md)). It has no extra ports: put your TLS-terminating proxy in front of port 8080 and set `QAUTH_TRUSTED_PROXIES` to that proxy.

## One image, two services

`docker-compose.yaml` starts the same image twice: `api` as `QAUTH_ROLE=api` and `web` as `QAUTH_ROLE=web`. By default only `web` is published, so the browser sees one address and cookies, CSRF and the content security policy work as before. `web` answers the pages and `/_ui/*` files itself and forwards the rest (`/auth/*`, OIDC, SCIM, `/metrics`, the QR route) to `api`, replacing `X-Forwarded-For` with the caller's address (a forged header is dropped); the API believes it because compose lists its own network (`QAUTH_SUBNET`, fixed at `172.30.77.0/24` by default) as the trusted proxies. A reverse proxy in front of `web` goes in `QAUTH_TRUSTED_PROXIES` in `.env`, which `web` reads (the `api` service keeps its own value). That forwarding is for one machine and one `api` copy; for HTTPS or more copies use Caddy in front ([SCALING.md](SCALING.md), "Several `api` copies, with Caddy in front"), which sends the API paths straight to `api` and no longer routes through `web`.

`web` needs no database, secret key or setup token, and compose gives it only the settings it needs, not your whole `.env`. Probes: `/_ui/live` (the process) and `/_ui/ready` (also asks the API's `/auth/ready`); the image's own healthcheck picks the right one from `QAUTH_ROLE`. Run `qauth` commands (`create-admin`, `migrate`) in the `api` service. One process doing both stays the default outside compose (`QAUTH_ROLE=all`).

## The web UI

Sign-in (with an authenticator app or a security key), registration from an invitation link, forgotten password, an account area (password, two-step verification, security keys, devices, API tokens, activity, export and deletion) an app switcher (QAuth itself, or inside one app with its own people, invitations, sign-in settings, authenticator, activity and reports) and an admin area: users (a person's page with roles, administrator rights, support sign-in with a visible banner, and deleting an account), invitations, custom roles, the security log, reports (people, sign-ins per day, how strongly people are signed in, apps, roles, CSV downloads), registration (invitation only, open to anyone with optional role, email domains and verified-email rule, or closed), and settings (email, single sign-on providers, shared login for other apps, log delivery to a webhook, the password sign-in switch, health and metrics). Settings that depend on a feature flag (`QAUTH_OIDC_PROVIDER_ENABLED`, `QAUTH_IMPERSONATION_ENABLED`) only appear when it is on. It is plain JavaScript with no build step and no inline script or style, so the content security policy is strict (`script-src 'self'`). Browser tests (`scripts/e2e-ui.sh`) run it in Chromium against the real image, including axe accessibility checks on every screen.

Theme it by overriding CSS variables in your own file (`QAUTH_UI_THEME`); the defaults follow the visitor's light or dark preference.

## Operations

- **Backups:** the Postgres database. Redis, if used, holds nothing that must survive.
- **Upgrades:** run `qauth migrate` (for example `docker compose run --rm api qauth migrate`), then start the new image. `QAUTH_AUTO_MIGRATE` defaults to `false`; with `true` each instance migrates itself at start (fine for one instance, and replicas starting together take a database lock and wait for each other, but a migration should still run once, before the rollout).
- **CLI:** the image contains the `qauth` command too (`docker compose exec api qauth create-admin --email ...`).
- **Health and metrics:** `GET /auth/live` (public; liveness, what the image's health check calls; `/auth/health` also answers and additionally reports whether the database is reachable) and `GET /auth/ready` (public; 503 while the copy is stopping, for a load balancer). For Prometheus set `QAUTH_METRICS_TOKEN` and scrape `GET /metrics` with `authorization: { credentials_file: ... }` (a bearer token); the same text is at `GET /auth/admin/metrics` for an administrator (`qauth.audit.read`). Gauges are read from the database at scrape time: accounts by status, active sessions, queued email, the audit log's size, failed sign-ins and lockouts in the last hour, the age of signing keys, log-delivery lag, the queue of changes waiting to be sent to apps (`qauth_app_events`, `qauth_app_events_oldest_pending_seconds`) and, for each app or group of people (`pool="<slug>"`, QAuth's own is `qauth`), accounts, sign-ins in the last hour and the age of its signing key. Only counts: no name, address or id of a person is ever a label or a value. With more than 500 pools the per-app or group series are left out.
- **How long the audit log is kept:** `QAUTH_AUDIT_RETENTION_DAYS` (default 365) for QAuth's own log and for every app and group that has not chosen. A group or an app with its own people can choose its own number, 30 days to 10 years, on its Activity page; the housekeeping job deletes each app or group's rows by its own number (and `qauth purge-audit --days N` leaves such a set of people's choice alone).

### Sample alerts

Prometheus rules to start from (adjust the numbers to your traffic). The first comes from Prometheus itself, the second needs error counts from your proxy, the rest use the metrics above:

```yaml
groups:
  - name: qauth
    rules:
      - alert: QauthDown
        expr: up{job="qauth"} == 0
        for: 2m
      - alert: QauthHighErrorRate        # needs a proxy or ingress that exports status codes
        expr: sum(rate(http_requests_total{job="qauth",code=~"5.."}[5m])) / sum(rate(http_requests_total{job="qauth"}[5m])) > 0.05
        for: 10m
      - alert: QauthMailBacklog
        expr: qauth_outbox_oldest_pending_seconds > 900
        for: 10m
      - alert: QauthAppEventsBacklog
        expr: qauth_app_events_oldest_pending_seconds > 900
        for: 10m
```

Also watch Postgres itself (disk, connections, replication lag): QAuth stops working without it.

## Cookies

| Cookie (the `__Host-` prefix is added over HTTPS) | Purpose | Lifetime |
|---|---|---|
| `qauth_refresh` | The sign-in itself: the refresh token. `HttpOnly`, `SameSite=Lax`. | `QAUTH_REFRESH_TTL` |
| `qauth_csrf` | A random value the page copies into `X-CSRF-Token`, so another site cannot call logout or refresh. Readable by script by design. | `QAUTH_REFRESH_TTL` |
| `qauth_sso` | State of a single sign-on round trip. `HttpOnly`. | 10 minutes |
| `qauth_device` | A random device id, so a person's own browser is recognised for new-device checks. `HttpOnly`. Only set when a pool judges devices. | `known_address_days` (default 30 days) |

There are no analytics or advertising cookies.

## Personal data kept by sign-ins

The whole map (stores, recipients such as mail and audit sinks, and retention per data class) is in [DATA-FLOW.md](DATA-FLOW.md).

Each session row keeps the sign-in address and the first 400 characters of the browser's user agent, so a person can recognise their devices. They are deleted with the session: a dead session is removed by `qauth maintenance` after `expired_retention_days` (30 by default), and erasing an account removes all of them. Sent mail and app change events are kept for the same `expired_retention_days`.

## Browsers

The web UI needs a browser from about 2023 on: it uses `light-dark()`, `<dialog>`, top-level `await` and ES modules (Chrome and Edge 123, Safari 17.5, Firefox 121 or newer). Older browsers show a blank page.

## Database roles

By default one database role owns the tables and the server runs as it. Better: the server runs as a role that cannot change the schema or rewrite the audit log, and only `qauth migrate` runs as the owner.

| Role | Used by | May |
|---|---|---|
| the owner (`QAUTH_POSTGRES_USER`) | `qauth migrate` only | create and change tables |
| `qauth_app` | the server (`QAUTH_DATABASE_URL`) | read and write rows; INSERT and SELECT only on `qauth_audit_log` |
| `qauth_maint` | erasure and the audit purge (`QAUTH_MAINTENANCE_DATABASE_URL`), `qauth maintenance` | the same, and UPDATE and DELETE on `qauth_audit_log` |

`deploy/roles/apply-roles.sh` creates the two roles and their grants. Run it as the owner after every `qauth migrate`, because a release can add tables; it is safe to run again.

- **Docker Compose:** `docker compose -f docker-compose.yaml -f docker-compose-build.yaml -f deploy/docker-compose.roles.yml up --build -d` runs `migrate`, then the script, then the server with the two limited roles. Put `QAUTH_APP_DB_PASSWORD` and `QAUTH_MAINT_DB_PASSWORD` in `.env`.
- **Kubernetes:** run the script once (and after releases that add tables) as the owner, put the `qauth_app` and `qauth_maint` URLs in the `qauth` Secret, and the owner's URL in the `qauth-owner` Secret that only the migrate Job reads (`deploy/kubernetes/qauth-config.yaml`).

## Audit log partitions (Postgres)

Since migration 0024 `qauth_audit_log` is partitioned by month (`qauth_audit_log_pYYYYMM`, plus `qauth_audit_log_default` for anything outside them). `qauth maintenance` (and the server's background job) adds the coming three months, and drops a month once it is older than the longest audit retention in use, which is instant because the row purge has emptied it first. Queries and the application are unchanged. SQLite keeps one plain table.

- **Upgrading:** the migration copies the log into the partitioned table in one statement, so run `qauth migrate` in a quiet period if the log is very large. It re-creates the table, so it drops that table's grants: with separate database roles, run `deploy/roles/apply-roles.sh` again afterwards.
- **Separate roles:** making and dropping partitions needs the role that owns the table. If `qauth maintenance` runs as a limited role it logs `audit partitions: this database role does not own the table` and leaves them alone; nothing is lost, because the default partition takes any row, and the next run as the owner makes the months and moves the rows in. Run `qauth maintenance` as the owner about once a month.

## Append-only audit table

By default one database role does everything, so it can also update and delete audit rows. To make the table append-only for the application:

```sql
-- the application role: write and read audit rows, never change them
REVOKE UPDATE, DELETE, TRUNCATE ON qauth_audit_log FROM qauth_app;
GRANT INSERT, SELECT ON qauth_audit_log TO qauth_app;
GRANT USAGE, SELECT ON SEQUENCE qauth_audit_log_id_seq TO qauth_app;
-- the maintenance role: SELECT, UPDATE, DELETE on that table (it needs SELECT to find rows)
GRANT SELECT, UPDATE, DELETE ON qauth_audit_log TO qauth_maint;
```

Set `QAUTH_DATABASE_URL` to the application role and `QAUTH_MAINTENANCE_DATABASE_URL` to the maintenance role. The server then rewrites audit rows only through the second one: the erasure of an account (after the account itself is gone; if that step fails the account stays erased and the error is logged, `audit anonymising failed`) and the retention purge. Run `qauth migrate` as a role that owns the tables. Scheduled `qauth maintenance` and `qauth purge-audit` take their own database URL, so point them at the maintenance role. The audit sink and report readers only SELECT. Library users set `q.audit.maintenance_factory` to an `async_sessionmaker` on that role.
