<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes. The library (`qubdi-qauth`), the server (`qauth-server`) and the TypeScript client (`@qubdi/qauth-client`) are released separately with tags `lib-v*`, `server-v*` and `client-v*`; this file covers all three. Format: [Keep a Changelog](https://keepachangelog.com/), versions: [Semantic Versioning](https://semver.org/) (before 1.0, a minor version may include breaking changes and says so first).

## [Unreleased]

### Library 0.1.0 (first release)
- Invite-only registration with a protected first administrator, invitations, admin-created accounts.
- Sign-in with lockout, rotating refresh tokens, immediate revocation, idle timeout, session list.
- Two-step verification: authenticator app, recovery codes and security keys (WebAuthn), mandatory for administrators with a grace period; step-up re-authentication.
- Roles and permissions per scope with no-escalation, admin-defined custom roles, API tokens that never exceed their owner.
- Email flows (verification, forgotten password, change of address, security alerts) with an outbox; breached-password check; password history and expiry.
- Single sign-on with OpenID Connect (code flow, PKCE) and back-channel logout; optional provider mode ("one login for several products").
- Audit log with signed webhook and syslog sinks, CSV and JSON export; account export and deletion; health and Prometheus metrics; support impersonation (off by default).
- Per-app choices: two-step verification, single sign-on providers and email each follow the instance or are decided for one app ([docs/PROJECTS.md](docs/PROJECTS.md)).
- Optional Redis on top of Postgres, with fallback; Alembic migrations shipped with the package; operator CLI.

### Server 0.1.0
- Docker image (non-root, health check), compose file with Postgres 19 and optional Redis, background workers.
- Web UI: sign-in, account area, and a full admin area (users and a person's page, roles, invitations, security log, settings for email, single sign-on, shared login, log delivery, health) with browser tests.

### Client 0.1.0
- Token verifier following `docs/TOKEN-CONTRACT.md`, introspection client, Express and Fastify helpers.

### Known gaps
- Not independently security reviewed. Do not protect customer data with it before it is.
- The first database migration may still change until the first tag.
