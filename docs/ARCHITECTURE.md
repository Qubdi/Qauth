<!-- SPDX-License-Identifier: Apache-2.0 -->
# Architecture overview

What runs, what it is made of, and where state lives, as the code stands today. [DESIGN.md](DESIGN.md) is the original v1 plan (an embedded library) and is kept as history; this page describes the shipped product. Every statement below can be checked in the module named beside it.

## What is deployed

| Piece | What it is | Where |
|---|---|---|
| `qauth-server` image | One Python process: the FastAPI app (`/auth` API, `/metrics`, the web UI), security headers and the background workers, run by uvicorn | `server/` (`app.py`, `__main__.py`, `background.py`, `headers.py`, `ui.py`, `settings.py`) |
| `qauth` command | Operator tools, in the same image (`qauth migrate`, `create-admin`, `rotate-keys`, ...) | `src/qauth/cli.py` |
| Postgres | The source of truth for everything. Required in production | `qauth_*` tables, `src/qauth/models.py` |
| Redis | Optional accelerator for short-lived state, and required when `QAUTH_REPLICATED=true` | `src/qauth/stores/redis_store.py` |
| TypeScript client | `@qubdi/qauth-client`, for apps that talk to the API | `clients/typescript/` |
| Read replica | Optional second database for reports, the activity log and `/metrics` | `server/src/qauth_server/replica.py` |

The server is stateless apart from the database (and Redis, if used), so several copies can run behind a load balancer ([SCALING.md](SCALING.md)).

## The two Python packages

- **`qauth`** (`src/qauth/`): the code of the sign-in service. It is built into the image and not published; its Python API has no stability promise ([EMBEDDING.md](EMBEDDING.md)). Nothing in it imports the server package.
- **`qauth_server`** (`server/src/qauth_server/`): reads settings from `QAUTH_*` environment variables (`settings.py`), builds a `Qauth` object, mounts the `qauth.fastapi` routes, serves the UI and runs the workers.

## Inside `qauth`

`Qauth` (`app.py`) wires configuration, stores and services together. Services are plain async classes that take a SQLAlchemy session; the HTTP layer calls them and commits.

| Package | Responsibility |
|---|---|
| `identity/` | Accounts, passwords (argon2id), sessions and refresh-token rotation, sign-up and invitations, password and email recovery, API tokens, support impersonation |
| `security/` | TOTP and recovery codes, passkeys (WebAuthn), per-project authenticators, step-up, sign-in risk, assurance levels, signing-key and secret-key rotation |
| `federation/` | Single sign-on as a client of other providers, QAuth as an OpenID Connect provider (off by default), email-domain proof, SCIM provisioning, token introspection |
| `tenancy/` | Projects (apps), user pools (realms), roles and permissions (RBAC), events sent to apps |
| `operations/` | Housekeeping, audit retention, reports, privacy export and deletion, audit sinks (webhook, syslog), health and metrics |
| `stores/` | Pluggable short-lived state (throttle counters and similar): Postgres by default, memory for tests, Redis optional |
| `fastapi/` | The `/auth` routes (`kit.py`), admin routes (`admin.py`), SCIM routes (`scim.py`), request schemas, CORS per app, client address handling |
| `migrations/` | Alembic history in its own table `qauth_alembic_version`; only touches tables that start with `qauth_` |
| top level | `keys.py` (Ed25519 signing keys, encrypted in the database), `crypto.py` (encryption at rest and keyed hashes derived from `secret_key`), `tokens.py`, `audit.py`, `authz.py`, `email.py` (mailers and the outbox), `events.py`, `invalidation.py` |

## Data and trust boundaries

- **User pools.** Every person belongs to one pool: QAuth's own, a group of apps that share their people, or one app's own people. Lookups name the pool, so nobody in one pool can be read or used from another (`tenancy/realms.py`).
- **Signing keys.** Each pool has its own Ed25519 keys, stored encrypted under `secret_key` and rotated without downtime. Apps verify access tokens from the published keys or ask `/auth/introspect` ([TOKEN-CONTRACT.md](TOKEN-CONTRACT.md)).
- **Secrets at rest.** Opaque tokens are stored as hashes only. Other stored secrets are encrypted with keys derived from the single `QAUTH_SECRET_KEY`; losing it makes them unreadable.
- **Audit log.** Rows are written in the same transaction as the action they record. Only two jobs change or delete them: account erasure and the retention purge, which can run on a separate database role (`QAUTH_MAINTENANCE_DATABASE_URL`).
- **Browser.** The refresh token is an `HttpOnly` cookie, the access token lives in page memory only, and the UI is plain JavaScript modules with no build step (`script-src 'self'`).

## A sign-in, end to end

1. The page (or an app's own screen) posts credentials to `POST /auth/login`. The password is checked against an argon2id hash; throttling and lockout come from the throttle store.
2. If the account needs a second factor, or risk rules ask for more, the answer is `mfa_required` with a short-lived ticket, completed at `POST /auth/mfa/verify`.
3. A session row is created. The response carries a signed access token and sets the refresh cookie. Refreshing rotates the refresh token, and a revoked session stops working immediately (`identity/sessions.py`).
4. An app that uses OpenID Connect gets an authorization code at `/auth/oidc/authorize` and exchanges it at the token endpoint; the project's own choices (members only, two-step required) are checked first.
5. Every step writes an audit row in the same transaction.

## Background work

When `QAUTH_BACKGROUND=true` (the default) the server process runs these loops (`server/src/qauth_server/background.py`):

| Job | Every | What it does |
|---|---|---|
| outbox | 20 s | Sends queued email |
| audit sinks | 30 s | Delivers new audit events to the configured sinks, at least once and in order |
| app events | 15 s | Tells apps about people created, disabled, enabled or deleted |
| domains | 1 h | Re-checks verified email domains (each is looked at again after `domain_recheck_hours`) |
| maintenance | 6 h | Removes old audit rows, expired marks and refresh tokens, and similar |

The jobs are safe on several copies at once. When `QAUTH_REPLICATED=true` the copies also take turns through Redis, so one copy runs each tick. The same jobs can be run from outside with `qauth send-outbox`, `deliver-app-events`, `deliver-audit`, `recheck-domains` and `maintenance`.

## Health, readiness and metrics

- `GET /auth/live`: liveness of the process alone (no database; what the Kubernetes liveness probe and the image HEALTHCHECK use).
- `GET /auth/health`: 200 unless the database cannot be reached (503). It stays 200 while the copy is draining.
- `GET /auth/ready`: 200 while this copy should get traffic; 503 while draining (after a stop signal, for `QAUTH_SHUTDOWN_DELAY` seconds) or when the database cannot be reached.
- `GET /metrics`: Prometheus text, only when `QAUTH_METRICS_TOKEN` is set, answered to that bearer token alone.

## Packaging

`server/Dockerfile` builds two wheels from this repository (`qubdi-auth` and `qauth-server`) in a build stage, then installs third-party packages from the hash-pinned `server/requirements.txt` and the two wheels by path, and runs as a non-root user on port 8080. `docker-compose.yaml` runs the image with Postgres (and Redis under a profile); `deploy/` holds the replicated Compose and Kubernetes examples.
