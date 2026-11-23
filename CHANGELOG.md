<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes. The library (`qubdi-qauth`), the server (`qauth-server`) and the TypeScript client (`@qubdi/qauth-client`) are released separately with tags `lib-v*`, `server-v*` and `client-v*`; this file covers all three. Format: [Keep a Changelog](https://keepachangelog.com/), versions: [Semantic Versioning](https://semver.org/) (before 1.0, a minor version may include breaking changes and says so first).

## [Unreleased]

### Library 0.1.0 (first release)
- Schema migration 0002: foreign keys from project links and invitation redemptions, extra indexes (audit log, sessions, grants), batched housekeeping deletes, password history pruning.
- Invite-only registration with a protected first administrator, invitations, admin-created accounts.
- Sign-in with lockout, rotating refresh tokens, immediate revocation, idle timeout, session list.
- Two-step verification: authenticator app, recovery codes and security keys (WebAuthn), mandatory for administrators with a grace period; step-up re-authentication.
- Roles and permissions per scope with no-escalation, admin-defined custom roles, API tokens that never exceed their owner.
- Email flows (verification, forgotten password, change of address, security alerts) with an outbox; breached-password check; password history and expiry.
- Single sign-on with OpenID Connect (code flow, PKCE) and back-channel logout; optional provider mode ("one login for several products").
- Audit log with signed webhook and syslog sinks, CSV and JSON export; account export and deletion; health and Prometheus metrics; support impersonation (off by default).
- Per-app choices: two-step verification, single sign-on providers and email each follow the instance or are decided for one app ([docs/PROJECTS.md](docs/PROJECTS.md)).
- Registration mode chosen at runtime by an administrator: invitation only, open to anyone (optional default role, email-domain list, verified-email rule) or closed ([docs/REGISTRATION.md](docs/REGISTRATION.md)).
- Assurance levels: sessions are aal1 or aal2, `kit.require_aal(2)`, `acr`/`amr` in ID tokens, step-up with a second factor raises a session; per-app required two-step now needs aal2 ([docs/ASSURANCE.md](docs/ASSURANCE.md)).
- Independent projects: a person opens only the projects they were added to (or invited to), roles are per project and only that project's roles reach its tokens, and each project has its own authenticator and QR code ([docs/PROJECTS.md](docs/PROJECTS.md)).
- Work inside a project: a switcher at the top left; outside a project everything applies to QAuth, inside one the same screens apply to that project. Project administrators manage their own project only, and the authenticator for a project is set up inside it ([docs/PROJECTS.md](docs/PROJECTS.md)).
- Fix: the QR code for authenticator apps was drawn without its SVG namespace, so browsers showed a broken picture.
- Administrator reports: people, sign-ins, assurance, registration, apps, roles and events, with CSV downloads (`GET /auth/admin/reports`).
- Optional Redis on top of Postgres, with fallback; Alembic migrations shipped with the package; operator CLI.
- Hardening from the low-severity audit findings (SEC-020 to SEC-050): webhooks need https, connect to the address they checked, and add `X-Qauth-Timestamp` and `X-Qauth-Signature-Timed` for replay protection; sessions have an absolute lifetime (`session_max_age`, 90 days); addresses are trusted only after two-step verification; SMTP login needs encryption; outbox bodies are blanked once sent and expire after two days; user-info tokens end with their session or project membership; passwords are NFKC-normalised; admin resets notify the person and refuse SSO-only accounts; recovery-code regeneration has its own audit event.
- Hardening from the low-severity audit findings (SEC-051 onward): no public `/openapi.json`, security headers also on server errors, no access log (query strings carry tokens); `422` answers no longer echo input; `Cache-Control: no-store` on refresh and error answers; `/auth/health` shows only `ok` or 503; the self-service export needs a step-up; secrets need 32 characters and `public_url` must be an https origin (http only for localhost); emails are NFKC-normalised; IPv6 clients are rate-limited per /64; changing a password also ends API tokens; a stored SMTP password is cleared when the host, port or login change; an SSO-only account can erase itself after a step-up; project invitations are capped at 50 uses and refused while sign-up is closed; the export now covers memberships and rows about the person.
- Hardening from the low-severity audit findings (SRV lens): `qauth purge-audit` needs `--days` of at least 1 and `--yes`, `qauth rotate-keys --retire-old` needs `--yes`, and `qauth maintenance` runs the shared maintenance code; numeric settings are range-checked, `trusted_proxies` must be addresses or CIDR ranges (a `/0` logs a warning) and a bad `QAUTH_LOG_LEVEL` is a clear settings error; the SSO callback address follows the kit prefix; project SSO provider lists must name existing providers; password hashing and QR drawing run off the event loop; audit fields, request list items and free-form objects are length-capped; identity-provider answers are read up to 256 KB; OIDC `state`/`nonce` are capped at 255 characters, a client update keeps the ten-address cap and back-channel logouts go out in parallel; non-ASCII digits are no longer accepted as authenticator codes; project people lists also show role holders who are not members; event handlers are stopped after 10 seconds.
- Hardening and polish from the low-severity audit findings (client lens): the web UI keeps reset and verification tokens out of the address bar, ignores `next` values with control characters, asks before deleting a project or single sign-on provider, goes to sign-in when a session cannot be renewed, shows readable messages for security-key and second-step failures, marks invalid fields, reads the password minimum from `GET /auth/config` (`password_min_length`), follows the configured API prefix, and has stronger contrast and a text-size-aware base font. The CSV export now renews an expired token and asks for a step-up. TypeScript client: `createIntrospector` refuses `http:` urls except for localhost (`allowInsecureHttp` opts out), redirects are not followed, oversize answers are refused, `cacheSeconds` is capped at 600 and an unknown `kid` during a key-set outage is a 401, not a `KeySetError`.
- Repository hygiene from the low-severity audit findings (repository lens): `SECURITY.md` and Dependabot configuration, workflow timeouts and concurrency groups, the release image gets `latest` only for stable versions, compose database and Redis drop all capabilities and set `no-new-privileges`, a wider `.dockerignore` and `.gitignore`, and documentation fixes (UPGRADING, PROJECTS, ERRORS `holders`, CONFIGURATION, README).

### Server 0.1.0
- Docker image (non-root, health check), compose file with Postgres 19 and optional Redis, background workers.
- Web UI: sign-in, account area, and a full admin area (users and a person's page, roles, invitations, security log, settings for email, single sign-on, shared login, log delivery, health) with browser tests.

### Client 0.1.0
- Token verifier following `docs/TOKEN-CONTRACT.md`, introspection client, Express and Fastify helpers.

### Known gaps
- Not independently security reviewed. Do not protect customer data with it before it is.
- The first database migration may still change until the first tag.
