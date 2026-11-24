<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

All notable changes. The library (`qubdi-qauth`), the server (`qauth-server`) and the TypeScript client (`@qubdi/qauth-client`) are released separately with tags `lib-v*`, `server-v*` and `client-v*`; this file covers all three. Format: [Keep a Changelog](https://keepachangelog.com/), versions: [Semantic Versioning](https://semver.org/) (before 1.0, a minor version may include breaking changes and says so first).

## [Unreleased]

### Single sign-on per group or app
- An app or group connects its own identity provider (Google, Microsoft, Okta or any OpenID Connect provider) under the app's Sign-in settings. A provider belongs to one pool: a person who signs in through it is found by verified email, or created from an invitation, in that pool only, and a provider of another pool (or QAuth's own) cannot reach them. Only the pool's own administrators set a provider up; QAuth's administrators cannot, because a provider decides who may sign in as whom.
- Like the password rules, single sign-on belongs to the pool. In a group, the group's providers apply to every app in it, and an app in a group cannot choose its own (the API refuses it). An app with its own people chooses which of its providers it takes ("all", "only these" or "none"). An app's sign-in page lists its pool's providers, which used to be none.
- The same holds for the other per-app choices: two-step verification, who may open an app, and email (including its own mail server) are now set for the group and followed by every app in it; only an app with its own people has choices of its own. The choice is edited from any app's page and is recorded in the group's log. People's membership of each app, and each person's authenticator for each app, stay per app. A group's apps that had different choices before now follow the group's (the defaults until someone sets them), so check the group's choices after upgrading.
- Password sign-in is a per-pool setting too (`GET/PUT /auth/admin/projects/{client_id}/password-login`): allowed next to single sign-on by default, or "single sign-on only" for a standalone app or a whole group. It is refused until the pool has an enabled provider and the administrator doing it has signed in through one. The pool's administrators (anyone holding a role that may manage settings) always keep a password as a way back in, shown under "Administrator sign-in with a password" on the app's sign-in page; registration with a password is refused in such a pool, and its last provider cannot be removed. The instance-wide switch now affects QAuth's own people only; before, turning it off also blocked every app's people.
- Self sign-up for a group or app (`GET/PUT /auth/admin/projects/{client_id}/signup`, and `client_id` on `POST /auth/register`): off by default, and opened by the pool's own administrators for anyone, or only for email addresses from listed domains ("anyone with a company address can join"). It needs working email: a new account can do nothing until its address is verified, and then the person becomes a member of every app of the pool and gets the sign-up role (never an administrative one) in each. In a group it applies to the whole group. It is refused in a pool that requires single sign-on. The sign-in page of an open app links to its sign-up page.
- Apps are told about their people: an app registers a `lifecycle_uri` and is sent a signed Security Event Token (RFC 8417/8935) when a person of its pool is created, disabled, enabled or deleted. The events go through a queue written in the same transaction as the change, are delivered in order with retries, and the Connection page shows what is waiting or failed. New `qauth deliver-app-events`, and a delivery job in the server. See "Telling an app about its people" in `docs/FEDERATION.md`. New migration `0008_app_lifecycle_events`.
- New endpoints `GET/POST /auth/admin/projects/{client_id}/sso-providers` and `PATCH/DELETE/POST …/{slug}[/test]`. QAuth's own `/auth/admin/sso-providers` lists and changes QAuth's own providers only. Provider events and sign-in failures are recorded in the pool's own log.
- New migration `0007_sso_providers_per_pool` (existing providers stay with QAuth's own pool). Password sign-in can still be switched off for QAuth's own people only.

### A smaller side panel
- The side panel shows eight chapters instead of nineteen pages: Overview, Security (password and email, two-step, devices, API tokens), Activity and data; for administrators People (users, invitations, roles), Sign-in policy (registration, password rules, password sign-in, single sign-on), Apps and groups, Reports and logs (reports, security log, log delivery) and System (email, health). The pages of a chapter are tabs; every address is unchanged.

### Groups page
- Groups have a page of their own in the side panel (Admin → Groups) instead of a card on the Apps page, and the field and button of the "New group" form line up.

### End-to-end tests, TypeScript client and the app screens
- `@qubdi/qauth-client`: `AccessClaims.rlm` (the pool of the person), `jwksUrlFor(baseUrl, realmId?)` and a `realmId` option on `createVerifier` that refuses a token whose `rlm` differs. Use `GET /auth/jwks/{realm_id}` as `jwksUrl` for an app's own pool. README updated.
- Browser tests (`e2e/`) follow the pool model: first administrator from the sign-in page, an app's first administrator by invitation, pool isolation, the lost-password reset, groups, QAuth's own password rules (22 tests).
- A QAuth administrator no longer sees People, Invitations, Activity, Reports or My two-step for an app (`same_pool` in `GET /auth/projects`); they cannot be opened by that person anyway.

### QAuth's own password rules from the settings page
- The `QAUTH_PASSWORD_*` settings are listed in `.env.example`, and an instance administrator can change QAuth's own password rules under Admin → Settings → Password rules (`GET`/`PUT`/`DELETE /auth/admin/password-rules`). What is saved replaces the `.env` values until reset. New apps and groups start from a copy; existing ones keep theirs.

### User pools: groups and standalone apps
- People now live in **pools**. QAuth's own administrators are one pool; apps in a **group** share a pool (one sign-in, the same people); a **standalone** app (the default) has a pool of its own. Email is unique per pool, so the same address in two pools is two accounts; nobody from one pool can sign in to, be added to or be read from another. Breaking: an app's people can no longer be QAuth accounts; `POST /auth/login` and `/auth/forgot-password` take `client_id` to pick the pool; `create_client` takes `realm_id`; new migration `0004_realms`.
- QAuth's administrators can set an app up but cannot read its people (`pool_private`); they can invite its first administrator and reset a lost password (audited). Moving an app between pools needs an empty pool. See `docs/PROJECTS.md`.

- **Signing keys and the audit log are per pool.** Each pool signs its tokens with its own key and publishes its own key set (`GET /auth/jwks/{realm_id}`); tokens carry `rlm` and QAuth refuses one whose key and pool disagree. OpenID Connect: each pool is its own issuer (`.../auth/oidc/realms/{realm_id}`, with its own discovery document), so an app's ID tokens carry that issuer and its apps must be pointed at it. Every audit row names its pool; QAuth's administrators see only QAuth's own rows (audit page, export, reports, log delivery). Breaking for apps already registered: use the pool's issuer and key set (see the Connection tab). New migration `0006_realm_audit_and_keys`; `qauth rotate-keys` and `retire-keys` cover every pool.

### Password rules like QBase, and per project
- Passwords need a capital letter, a number and a symbol (rule ids `uppercase`, `number`, `symbol`), and the default minimum length is 12 (was 10). Breaking: existing integrations that set passwords below these rules now get `weak_password`. Switches: `password_require_capital`, `password_require_number`, `password_require_symbol`, `password_block_common`. Generated temporary passwords meet the rules.
- Each pool of people (an app's own, or a group's) has its own full set of rules (minimum length, the four switches, maximum age, history), copied from QAuth's when the pool is made and editable either way (looser or stricter), in the admin UI or `PATCH /auth/admin/projects/{client_id}` with `password`. QAuth's own rules apply to QAuth's own pool only. `GET /auth/config` (with `?client_id=`) and `GET /auth/me` return `password_rules`. New migration `0005_realm_password_rules`.
- First run: the sign-in page offers to create the first administrator (`setup` and `setup_token_required` in `GET /auth/config`).

### High audit findings (SEC-001, SEC-054)
- SSO no longer links a login to an existing account by email when that account joined through open sign-up and has not verified its address (SEC-001), or when the account is an administrator (SEC-054). Breaking for admins who relied on email linking: new `POST /auth/sso/{slug}/link` (library `sso.begin_link`) attaches a provider to the signed-in account after a fresh step-up and a fresh sign-in at the provider; or sign in with an invitation.
- Adding, changing, deleting or testing an identity provider, and switching password sign-in off, now need an instance admin (not just `qauth.settings.manage`), plus a fresh step-up (SEC-054). New error `instance_admin_required` (403).

### Audit table can be append-only (SEC-064)
- New optional `QAUTH_MAINTENANCE_DATABASE_URL` (library: `q.audit.maintenance_factory`). When set, account erasure's audit anonymising and the retention purge run on that second database role, so the application's role needs only INSERT and SELECT on `qauth_audit_log`. Unset, nothing changes. Grants are in docs/SERVER.md.

### Build and CI
- Base images (python, postgres, redis, k6, Playwright) are pinned as `tag@sha256:digest`, so dependabot still updates them. The server image installs third-party packages from a hash-locked `server/requirements.txt` (`--require-hashes`); regeneration steps are in `server/Dockerfile`.
- Browser tests install from a committed `e2e/package-lock.json` with `npm ci`. The dev image runs as a non-root user and the test scripts run it as your own uid. CI measures coverage and fails under 90% (`COVERAGE=1 bash scripts/test.sh` locally).

### Database, server and delivery (Medium audit findings)
- **Breaking:** `QAUTH_AUTO_MIGRATE` now defaults to `false`; run `qauth migrate` at deploy or set it to `true` on a single instance. The shipped Compose file and test scripts set it (DB-002). `qauth.migrations.upgrade` takes a Postgres advisory lock, so concurrent migrators take turns (DB-001).
- New migration `0003`: at most one signing key can be active (partial unique index; extra active keys in an old database are made inactive, newest kept). Two processes rotating at once no longer leave two active keys (DB-022).
- `qauth maintenance` also deletes dead sessions, used or expired email tokens, expired or revoked API tokens and spent invitations after `expired_retention_days` (default 30) (DB-003, DB-004).
- The sign-in report counts in SQL instead of loading every audit row; the application report lists at most 200 applications; the project member list is paged (`limit` up to 1000, default 500, and `offset`) (DB-005, DB-006).
- Server: Postgres pool settings and a connect timeout (`QAUTH_DB_POOL_SIZE`, `_MAX_OVERFLOW`, `_POOL_RECYCLE`, `_POOL_TIMEOUT`, `_CONNECT_TIMEOUT`); Redis connect and command timeout (`redis_timeout`, default 2 s) (DB-007, DB-008).
- Outbound mail: each message is claimed and committed before SMTP is called, so no row lock is held during a send and a crash can repeat at most the one message in flight (`outbox_send_timeout`); messages with no mailer are retried every five minutes instead of blocking the queue (SRV-013, SRV-014).
- Audit sinks only send events older than `sink_commit_lag_seconds` (default 10), so the id cursor cannot skip an event whose transaction committed late (SRV-015).

### Security (Medium audit findings, SEC-002 to SEC-011)
- Identity provider requests (discovery, token, keys) refuse private addresses; a refusal now fails the sign-in cleanly instead of answering 422 (SEC-002).
- A project's own SMTP server must be on port 25, 465, 587 or 2525 and on a public address (checked again at every connection); setting `allow_private_smtp` lifts the address rule. Its test error no longer shows what the server said. The instance SMTP settings are unchanged (SEC-003).
- `POST /auth/introspect` also accepts a project's client id and secret (HTTP Basic): the answer is limited to members of that project and to the roles given in it. The instance-wide `introspection_secret` keeps working for trusted backends (SEC-004).
- SSO step-up marks the session that began it, and needs an `auth_time` claim in the ID token (SEC-005, SEC-006). An identity provider that never sends `auth_time` can no longer be used for step-up.
- A project user manager cannot remove or reset anyone whose project roles hold more than their own (a project administrator, an instance administrator), nor themselves (SEC-007).
- The people CSV export needs `qauth.user.manage` as well as `qauth.audit.read` (SEC-008).
- User data exports (own and administrator), report CSV exports and audit exports write a `data.exported` audit row (SEC-009).
- Erasing an account also deletes its queued and sent mail, revokes and blanks invitations made out to its address, and deletes its invitation redemptions (SEC-010).
- `POST /auth/mfa/enroll` and `/auth/mfa/confirm` need a fresh step-up (SEC-011).

### Security (Medium audit findings, SEC-012 to SEC-019, SEC-055, SEC-056)
- Creating an API token over HTTP needs a fresh step-up, and every token must expire: the new setting `api_token_max_days` (default 365) caps the life, and `expires_in_days: null` is refused unless it is set to `None` (SEC-012).
- Recovery codes are 80 bits (`xxxxx-xxxxx-xxxxx-xxxxx`) and stored as a keyed HMAC. Codes issued earlier keep working once (SEC-013).
- Turning off two-step verification and changing the email address check the password on the same throttle as a password change (SEC-014).
- A support (impersonation) session ends as soon as the admin behind it is disabled, no longer an admin, or has no live session of their own (SEC-015).
- Sign-in failures for an address with no account are counted like any other, so the lockout and `Retry-After` look the same for every address (SEC-016).
- Open sign-up checks the saved role again at registration: a role that gained administration rights after it was chosen is not given to new people (SEC-017).
- Demoting, disabling or erasing an admin first locks every admin row, so two admins cannot remove each other at the same moment (SEC-018).
- Request bodies are capped: new setting `max_body_bytes` (default 1 MiB) answers `413 body_too_large` (SEC-019).
- `POST /auth/bootstrap` is refused (`setup_token_required`) when no `setup_token` is set, unless the new setting `allow_open_bootstrap` is on. `qauth create-admin` is unchanged. Existing deployments without a setup token must set one or create the admin with the CLI (SEC-055).
- An invitation that was emailed is not returned to its creator (`token` is `null`); the link reaches only the mailbox (SEC-056).

### Security (Medium audit findings, SEC-057 to SEC-067)
- Open sign-up gives its role only after the address is proven: with email set up the role is added when the verification (or password-reset) link is used, not at registration. Without email nobody could verify, so it is still given at once (SEC-057).
- A user manager without admin rights cannot reset the MFA, set a temporary password or create a reset link for anyone whose roles (at any scope) hold more than their own (SEC-058).
- A role grant check made by an API token is held to the token's scopes too, so an admin's narrow token cannot hand out an owner or wildcard role (SEC-059).
- Assigning or removing a role, and creating, editing or deleting a role, need a fresh step-up. API tokens can no longer change roles over HTTP (SEC-060).
- An invitation with `make_admin` needs a fresh step-up, which also rules out API tokens (SEC-061).
- Audit rows for actions taken while impersonating also name the administrator (`details.impersonator_id`) (SEC-062).
- Erasing your own account writes its audit row with the pseudonym and no address or browser details (SEC-063).
- Docs no longer promise an INSERT-and-SELECT-only audit role: erasure updates rows and retention deletes them. Running those two jobs under a separate role is described, not built in (SEC-064).
- With Redis, one-time claims (codes, tickets, TOTP steps) are also written to Postgres, so flushing Redis cannot make a used one claimable again (SEC-065). Lockout checks look at both stores while the Postgres fallback is in use and for an hour after, and a process remembers the locks Redis reported to it (SEC-066).
- Oversize audit details are cut value by value instead of replaced; the identifier hash and impersonator id always stay (SEC-067).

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
- Remaining low-severity findings: IdP fetches and SMTP connect to the address they just checked; adding a project member answers the same for unknown emails; with email set up, open sign-up answers a taken address like a new one and notifies the owner; password-reset quota is per (address, caller) with a higher per-address ceiling; a real common-password list; requests without a client address are refused (`allow_unknown_client_address`, default off); IdP sign-ups need a verified email; forgot-password lookup and mail run after the answer; the verified-email gate stays on when email breaks (instance admins excepted) and email cannot be turned off while it is required (`verified_email_required`); typed responses for admin export and other admin routes; back-channel logout notices are sent in the background; health counts (including live sessions) are cached and estimated on large Postgres tables; step-up SSO URLs must be on the provider's origin; the TypeScript client caps bodies by streaming when the fetch has a body stream; `Introspection.enabled` and `Mfa.remaining_recovery_codes` removed.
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
