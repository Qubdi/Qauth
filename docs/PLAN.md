# qauth: Build Plan (for review and approval)

> **Decision, November 2026: QAuth is shipped as a product, not as a library.** The release is the `qauth-server` image and the TypeScript client. The Python code is not published to PyPI and has no stability promise; apps connect to the server with OpenID Connect or the REST API ([SERVER.md](SERVER.md), [FEDERATION.md](FEDERATION.md), [OWN-SCREENS.md](OWN-SCREENS.md)). The sections below that speak of an embedded library, `pip install` and mounting the routers in a product are the original plan and are kept as history; using the code in-process is described in [EMBEDDING.md](EMBEDDING.md).


**Status:** DRAFT, waiting for approval. No feature code is built yet.
Already on disk (scaffold only, can be changed or thrown away): `pyproject.toml`, `src/qauth/{errors,config,types,models}.py`, and a copy of the design as `docs/DESIGN.md`.

---

## 0. Tooling baseline (always the newest stable releases)

Checked November 2026 and re-checked at each phase. The oldest supported Python is 3.12 and the library is tested on 3.12 and the newest.

| Part | Version in use |
|---|---|
| Python | 3.15 (tests also on 3.12) |
| PostgreSQL | 19 |
| Redis | 8 |
| FastAPI / Pydantic | 0.165 / 2.14 |
| SQLAlchemy / Alembic / asyncpg | 2.1 / 1.20 / 0.32 |
| redis-py | 8.1 |
| PyJWT / cryptography / argon2-cffi | 2.15 / 50 / 25.1 |
| pytest / pytest-asyncio / ruff | 9.2 / 1.5 / 0.17 |

---

## 1. What qauth is

`qauth` is an **embedded Python library** (Apache 2.0) that gives a product a complete identity layer: invite-only registration, login, sessions, MFA, step-up, RBAC, audit and API tokens.

- Installed with `pip install qubdi-auth` and mounted in a FastAPI product (QPlan, the rewritten QDoc, future Python products).
- **Isolated by default.** Each product has its own `qauth_*` tables, keys, sessions and audit log in its own Postgres. Nothing is shared between products.
- **Optional federation.** An admin may connect an external identity provider (Keycloak, Okta, Google) through OIDC client login. `qauth` never acts as an OIDC provider in v1.
- **Postgres only by default.** Redis, SMTP and SSO are all optional. With no Redis, everything runs on Postgres. If an admin or deployer adds Redis, it runs **on top of** Postgres: Postgres stays the source of truth, and Redis only takes over the fast, short-lived work (see 1a).
- **Layers:** a framework-agnostic core (pure Python and SQLAlchemy async), then a thin FastAPI layer (routers and dependencies).
- **QBase** (TypeScript) cannot import the library. It keeps its own auth for now, and uses the server mode (section 1b) once that exists.

### 1b. One repository, three deliverables

This repo holds the library, an optional Docker service with a UI, and a TypeScript client, so they always share one core and one version.

```
Qauth/
├── src/qauth/              # the library: core, models, migrations, FastAPI routers
├── server/                 # qauth-server: FastAPI app, env config, Dockerfile
│   └── src/qauth_server/
├── ui/                     # web UI: login, MFA, invitations, sessions, admin
├── clients/typescript/     # JWT/JWKS verifier for QBase and other TS products
├── docs/  tests/  server/tests/
└── docker-compose.yml      # qauth-server + postgres (+ optional redis)
```

- **Library:** `pip install qubdi-auth` (extras `fastapi`, `redis`, `postgres`). The default for Python products.
- **Server:** the library wrapped as a Docker image with the UI built in. Each product install can run its own container (isolated, the default), or several products can point at one (optional shared login).
- **Rules:** the library never imports from `server/` or `ui/` (a test enforces it). Library tests must pass without the server or UI installed. CI jobs run per changed folder. One changelog. Tags `lib-vX`, `server-vX` if release rhythms drift.
- **Server mode specifics:** products verify EdDSA JWTs through a JWKS endpoint. Roles travel as a token claim, and fine-grained resource rules stay in each product. Revocation is either strict (shared Redis or a call to the server) or short-lived tokens (5 to 10 minutes). The UI starts small, server-rendered and unbranded.

### 1a. Optional Redis (on top of Postgres)

- **Off by default.** Enabled by one setting (`redis_url`). The product starts and works identically without it.
- **Postgres stays the source of truth** for users, sessions, refresh tokens, invitations, audit and keys. Losing Redis never loses accounts or sessions.
- **What Redis takes over when enabled:**

| Job | Without Redis (default) | With Redis |
|---|---|---|
| Throttle and lockout counters | `qauth_throttle_counters` table | Redis keys with TTL |
| Per-request revocation check (`sid`, `sv`) | Database lookup, optional short in-process cache | Redis cache, invalidated on revoke |
| `last_seen_at` writes | Throttled database update | Buffered in Redis, flushed to Postgres in batches |
| MFA ticket single-use and TOTP replay marks | Database columns | Redis keys with TTL |
| Audit buffering for failure events | Direct insert | Redis stream drained into Postgres |
| Rate limiting of invitations and forgot-password | Database counter | Redis counter |

- **Fail-safe rule:** if Redis is unreachable, `qauth` falls back to Postgres for the same job (slower, not broken). Security checks **fail closed** where a missing answer could allow access: a revocation check that cannot reach either store denies the request.
- **No Redis-only data.** Nothing security-critical exists only in Redis, so no backup or persistence setup is required for it.
- **Shape:** three small interfaces, `ThrottleStore`, `RevocationCache` and `EphemeralStore`, each with a Postgres implementation and a Redis implementation. A product or deployer picks by config, and a custom store can be plugged in.

### Public API shape (what a product writes)

```python
auth = Qauth(QauthConfig(secret_key=..., product="qplan", redis_url=None))  # redis_url optional
auth.registry.register("qplan", {"qplan.issue.create": "Create issues", ...})
auth.registry.set_role("member", ["qplan.issue.create", ...])
app.include_router(create_auth_router(auth, get_session))

@app.post("/projects/{id}/delete")
async def delete(p: Principal = Depends(require_step_up), ...):
    await auth.rbac.require(session, p, "qplan.project.delete", Scope("project", id))
```

Events a product can subscribe to: `session.revoked`, `user.disabled`, `role.changed`.

---

## 2. Features

### 2.1 In v1 (the core, from DESIGN.md)

| # | Feature | Short description |
|---|---|---|
| F1 | Bootstrap | First admin is created only while zero users exist, under a lock, with an optional `SETUP_TOKEN`. |
| F2 | Invitations | Hashed 32-byte token, role and scope, expiry, max uses, optional email binding, revoke, list redemptions. |
| F3 | Invite-only registration | `signup_mode = invite_only or closed`. No open signup. |
| F4 | Admin-created accounts | Created with `must_change_password`. |
| F5 | Login | argon2id, dummy hash for unknown emails, identical failure for wrong, disabled or locked accounts. |
| F6 | Sessions | EdDSA access JWT (10 min), rotating opaque refresh token, reuse detection, grace window, idle timeout, `max_sessions`. |
| F7 | Immediate revocation | Every request checks session id and session version in the database. |
| F8 | Cookies and CSRF | `__Host-` refresh cookie, `SameSite=Lax`, double-submit CSRF on refresh and logout. |
| F9 | Passwords | Configurable rules returning broken rule IDs, change with current password, other sessions revoked, admin temporary password. |
| F10 | TOTP MFA | Enroll and confirm, replay protection, 10 recovery codes (hashed), disable, regenerate. |
| F11 | MFA enforcement | Required for admins with a 7-day grace period. After it, the session is restricted to enrollment. |
| F12 | Step-up | `require_step_up` dependency, window stored on the session row. |
| F13 | Lockout and rate limits | Per account and address, per account across addresses, known-address exemption, per-minute limit, separate MFA counter. |
| F14 | Audit log | Append-only table, written in the same transaction as the action, filter and export. |
| F15 | API tokens | `q_<prefix>_<secret>`, hashed, scoped, optional scope binding, expiry, revoke. Never more rights than the owner. |
| F16 | RBAC | Namespaced permissions registered by products, roles as bundles, `can()` with scope and parent scopes, wildcard support, instance admin. |
| F17 | Key management | Ed25519 key ring stored encrypted in the database, rotation without downtime, `alg=none` and HS-confusion protection. |
| F18 | Events | Hooks for `session.revoked`, `user.disabled`, `role.changed`. |
| F19 | Capability endpoint | Public `GET /auth/config` so the frontend knows what is enabled. |
| F20 | Migrations | Alembic migration shipped with the package, with a documented upgrade policy. |
| F21 | Optional Redis layer | Postgres by default. With `redis_url` set, Redis takes over counters, revocation cache, buffering and one-time marks, with automatic fallback to Postgres. |

### 2.2 Proposed additions (new, not in DESIGN.md yet: please approve or strike each)

| # | Feature | Why | Phase |
|---|---|---|---|
| N1 | Email verification and password reset | Needed once SMTP exists. Admin reset-link and temporary password cover the no-SMTP case. | v1.1 |
| N2 | Outbox and `Mailer` interface (SMTP, disabled) | Mail never blocks a request. Test-email button before enabling. | v1.1 |
| N3 | OIDC client login (generic OIDC) | Optional one login across apps and company SSO, invite-only. | v1.2 |
| N4 | Admin API for users | List, search, disable, enable, force sign-out, reset MFA, set temporary password. | v1 |
| N5 | CLI (`qauth mfa-reset`, `create-admin`, `enable-password-login`, `rotate-keys`, `purge-audit`) | Lockout recovery and operations without the web UI. | v1 |
| N6 | "My sign-in history" and session device list | Users see their own sessions and sign-ins. | v1 |
| N7 | Sign-in alerts | Email (and event) when a new address signs in or a password or MFA changes. | v1.1 |
| N8 | Breached-password check (HIBP k-anonymity, optional) | Blocks known-leaked passwords. Off by default, since it needs network. | v1.1 |
| N9 | Custom roles | Admins create roles from registered permissions. | v1.3 |
| N10 | Audit sinks (webhook, syslog) and CSV/JSON export | Send events to a SIEM. | v1.2 |
| N11 | Account deletion and data export | Privacy requirement. Anonymizes audit rows to a hash. | v1.3 |
| N12 | WebAuthn / passkeys as MFA | Phishing-resistant second factor, later passwordless. | v2 |
| N13 | Trusted-proxy handling for client IP | `X-Forwarded-For` trusted only for configured proxies. | v1 |
| N14 | Health and metrics hooks | Throttle store, outbox and key age exposed for monitoring. | v1.2 |
| N15 | Redis throttle store and revocation cache | **Promoted into v1 as F21** (S6 and S6b). Extras later: Redis audit stream, health metrics. | v1 |
| N16 | Password expiry and history (optional) | For regulated customers. Off by default. | v2 |
| N17 | Admin impersonation (optional, off by default) | Support use. Requires step-up, always audited, visible banner claim. | v2 |
| N18 | Back-channel logout for federated mode | A logout at the identity provider revokes the product session. | v1.3 |

---

## 3. Build tasks, step by step

Each step ends with tests passing and a short commit. A step is not done until its **acceptance** line is true. Tests use SQLite (aiosqlite) for speed, and a Postgres run (docker `postgres:19`) in step 15 for locks and constraints.

### Phase 0: Foundations

- [x] **S0. Repository and tooling.** `pyproject`, ruff, pytest, a CI script, a dev Docker image, `.gitignore`, `NOTICE`, SPDX headers. *Acceptance:* `pytest` and `ruff` run green in the container on an empty test.
- [x] **S1. Core types and config.** `errors`, `QauthConfig`, `RequestContext`, UTC datetime type, injectable clock. (Scaffolded.) *Acceptance:* unit tests for config validation.
- [x] **S2. Models and migrations.** All tables in section 4. Initial Alembic migration. `create_all` helper for tests. *Acceptance:* migration applies to a clean Postgres and SQLite, and `alembic check` shows no drift.

### Phase 1: Security primitives

- [x] **S3. Passwords.** argon2id hash, verify, `needs_rehash`, dummy-hash verification, rule checker returning rule IDs (`min_length`, `too_long`, `contains_email_name`, `too_common`, `all_same_char`; replaced with QBase's list once verified). *Acceptance:* tests per rule, timing test that unknown email costs a hash.
- [x] **S4. Tokens and key ring.** Opaque tokens and hashing. `KeyStore`: generate, store encrypted (Fernet from `secret_key`), rotate, retire, verify by `kid`, EdDSA only. *Acceptance:* tests that `alg=none`, HS256 with the public key, unknown `kid` and expired tokens are rejected, and that rotation keeps old tokens valid.
- [x] **S5. Audit writer.** Event names, outcome, actor and target, same-transaction write, keyed hash for failed-login identifiers, redaction rules. *Acceptance:* test that secrets never appear in `details`, and that rollback removes the row.
- [x] **S6. Store interfaces and Postgres stores.** `ThrottleStore`, `RevocationCache` and `EphemeralStore` interfaces, with DB and in-memory implementations, fixed-window lock, known-address table. *Acceptance:* tests for the three tiers, the known-address exemption and the per-minute limit.
- [x] **S6b. Redis stores (optional extra).** Redis implementations of the three interfaces (`pip install qubdi-auth[redis]`), a `Qauth` factory that picks stores from `redis_url`, automatic fallback to Postgres when Redis is down, and fail-closed behavior for revocation. *Acceptance:* the same store test suite passes against both backends (run against a `redis:8` container), killing Redis mid-test does not break login, and a revocation made with Redis on is honored after Redis is turned off.
- [x] **S7. Events and RBAC registry.** `EventBus`, `PermissionRegistry`, role definitions, wildcard matching. *Acceptance:* handler errors never break the caller, and wildcard tests pass.

### Phase 2: Accounts and sessions

- [x] **S8. Accounts.** Bootstrap (lock, setup token), admin-created user, invitations (create, list, revoke, redeem in one transaction with a row lock, email binding, generic errors), disable and enable user. *Acceptance:* race test (two parallel redemptions of a one-use invite give one winner), and bootstrap works only once.
- [x] **S9. Login and sessions.** Login with throttle, MFA ticket hook, access and refresh issue, rotation with grace and reuse detection, logout, logout-all, idle timeout, `max_sessions`, session version bump, principal authentication, `last_seen` throttling. *Acceptance:* reuse of a revoked refresh token kills the family, a disabled user's access token fails on the next request, and a locked account answers like a wrong password.
- [x] **S10. Password change and admin reset.** Rules, current-password check, reuse rejection, other sessions revoked in the same transaction, temporary password with `must_change_password`. *Acceptance:* tests for each path.

### Phase 3: MFA, step-up, RBAC, tokens

- [x] **S11. TOTP MFA.** Enroll, confirm, replay protection, recovery codes, disable, regenerate, login challenge flow, separate counter, admin MFA reset. *Acceptance:* a used code and a replayed step are rejected, and a recovery code works once.
- [x] **S12. MFA enforcement and step-up.** Grace period, restricted principal after grace, `step_up_until`, `require_step_up`. *Acceptance:* a restricted principal can only reach enrollment and logout.
- [x] **S13. RBAC.** Role assignments by scope, `can()` with parent scopes, instance admin, role-change event, admin APIs. *Acceptance:* a role change applies on the next request.
- [x] **S14. API tokens.** Create, authenticate, scope intersection with the owner's rights, scope binding, expiry, revoke, throttling. *Acceptance:* a token never exceeds its owner's permissions, even after the owner is downgraded.

### Phase 4: Delivery layer

- [x] **S15. FastAPI layer.** Routers (endpoints in section 5), dependencies (`current_principal`, `require_permission`, `require_step_up`), cookies and CSRF, client-IP and trusted-proxy handling, error mapping, `Retry-After`. *Acceptance:* end-to-end tests with httpx for every endpoint, including CSRF failure and cookie flags.
- [x] **S16. Postgres and Redis runs.** The whole suite on `postgres:19` alone, and again on `postgres:19` + `redis:8`, including advisory lock bootstrap and row-lock redemption. *Acceptance:* green in both setups.
- [x] **S17. CLI (N5).** `create-admin`, `reset-password`, `mfa-reset`, `rotate-keys`, `purge-audit`, `maintenance`, `migrate`. `enable-password-login` is deferred until SSO exists (password login cannot be switched off before then). *Acceptance:* each command tested against a temp database.
- [x] **S18. Admin and audit APIs (N4, N6).** User management, audit query and export, sign-in history. *Acceptance:* per-scope visibility rules tested.

### Phase 5: Quality and release of v1

- [x] **S19. Threat model and security tests.** Written threat model, tests for enumeration, timing, CSRF, token confusion, replay, privilege escalation. *Acceptance:* every threat has a test or a documented mitigation.
- [x] **S20. Docs and example app.** Integration guide, configuration reference, error catalog, upgrade policy, and a runnable example FastAPI app. *Acceptance:* a new developer can integrate in under an hour using only the docs.
- [ ] **S21. First integration: QPlan. DEFERRED by decision (not needed now); see [QPLAN-INTEGRATION.md](QPLAN-INTEGRATION.md) if it is picked up later.** Assessment done (nothing changed in QPlan). It needs, first: email verification and reset (N1, N2), a `signup_mode="open"`, API-token format compatibility, and a QPlan-side compatibility router for `/api/v1/auth/*`. Then Phase A (identity only) on a branch. *Acceptance:* QPlan's full test and e2e suites pass unchanged.
- [ ] **S22. External security review (needs a person, cannot be automated)** before any customer data is protected.

### Phase 6: Server, UI and TypeScript client (after library v1)

- [x] **S23. Server skeleton.** `server/` package, env-based config, health endpoint, Dockerfile, `docker-compose.yml` (server + Postgres, optional Redis). *Acceptance:* `docker compose up` gives a working bootstrap call.
- [x] **S24. Token contract.** JWKS endpoint, documented claims (`sub`, `sid`, `sv`, `roles`, `kid`), introspection or revocation endpoint for strict mode. *Acceptance:* a contract test verifies a token with only the public keys.
- [x] **S25. UI v1.** Server-rendered pages for login, MFA challenge and enrollment, invitation signup, password change, sessions, and a minimal admin (users, invitations, audit). Accessible, English first, themeable by CSS variables. *Acceptance:* browser e2e for each flow on Chromium.
- [x] **S26. TypeScript client.** JWKS verification, role claim helpers, an Express/Fastify middleware example. *Acceptance:* verifies server-issued tokens in CI, rejects `alg=none`, wrong `kid` and expired tokens.
- [x] **S27. Federated mode.** Several products pointed at one server (clients, redirect URIs, per-product roles), off by default. *Acceptance:* two sample products share one login while keeping separate roles.
- [x] **S28. Release pipeline.** Docker image to a registry, PyPI and npm publish, per-folder CI, changelog. *Acceptance:* a tagged release builds and publishes in a dry run.
- [ ] **S29. QBase integration. DEFERRED by decision (adoption is not needed now).** using the TypeScript client and server mode. *Acceptance:* QBase signs in through the server with its own e2e green.
- [ ] **S30. Security review of server and UI** (CSRF, clickjacking, CSP, open redirects). *Acceptance:* findings fixed or documented.

### Later phases (only after v1 is approved and used)

- **v1.1 (optional, only if S21 is picked up):** N1, N2 (email verification and reset, mailer, outbox), `signup_mode="open"`, API-token format compatibility; then N7, N8 (alerts, breached passwords).
- **v1.2:** N3, N10, N14 (OIDC client, audit sinks, metrics; Redis audit stream as an extra).
- **v1.3:** N9, N11, N18 (custom roles, deletion and export, back-channel logout).
- **v2:** N12, N16, N17 (passkeys, password policy extras, impersonation).

---

## 4. Data model (v1 tables)

`qauth_users`, `qauth_sessions`, `qauth_refresh_tokens`, `qauth_invitations`, `qauth_invitation_redemptions`, `qauth_recovery_codes`, `qauth_throttle_counters`, `qauth_known_addresses`, `qauth_api_tokens`, `qauth_role_assignments`, `qauth_audit_log`, `qauth_signing_keys`, `qauth_instance_settings`.
Redis holds no tables, only short-lived keys under the `qauth:` prefix.
Added later: `email_tokens`, `outbox`, `auth_identities`, `sso_providers`, `custom_roles`.
Column details are in `src/qauth/models.py`.

## 5. Endpoint list (v1, under a configurable prefix, default `/auth`)

| Method | Path | Who |
|---|---|---|
| GET | `/config` | public |
| POST | `/bootstrap` | public, once |
| POST | `/register` | public, needs a valid invitation |
| POST | `/login` | public |
| POST | `/mfa/verify` | with MFA ticket |
| POST | `/refresh`, `/logout` | refresh cookie + CSRF |
| POST | `/logout-all` | signed in |
| GET / DELETE | `/sessions`, `/sessions/{id}` | signed in |
| POST | `/change-password` | signed in (+ MFA code if enabled) |
| POST | `/mfa/enroll`, `/mfa/confirm`, `/mfa/disable`, `/mfa/recovery-codes` | signed in |
| POST | `/step-up` | signed in |
| GET / POST / DELETE | `/invitations` | permission `qauth.invitation.manage` |
| GET / POST / DELETE | `/api-tokens` | signed in |
| GET / PATCH | `/admin/users`, `/admin/users/{id}` (+ reset-mfa, force-signout, temp-password) | admin |
| GET | `/admin/audit` (+ export), `/me/history` | admin / signed in |
| GET / POST / DELETE | `/admin/roles/assignments` | permission `qauth.role.manage` |

Error codes (stable): `invalid_credentials`, `invalid_token`, `token_expired`, `forbidden`, `step_up_required`, `mfa_required`, `mfa_enrollment_required`, `must_change_password`, `weak_password`, `signup_disabled`, `invitation_invalid`, `conflict`, `not_found`, `rate_limited`.

## 6. Decisions I need from you

1. **Features:** approve, strike or move each item in section 2.2 (N1–N18).
2. **Async or sync:** I plan async SQLAlchemy to match QPlan. QDoc's rewrite should also be async. OK?
3. **Lockout style:** fixed lockout window in v1 (simple), exponential backoff later. OK?
4. **QBase values:** I'll mark password rules, TOTP parameters and thresholds as placeholders until you let me read `QBase/server/src/auth/*`. Should I read it before S3?
5. **Package name:** `qauth` on PyPI is taken by an unrelated package. DECIDED: import name `qauth`, distribution `qubdi-auth`.
6. **Where does it run in tests:** the `qauth-dev` Docker image I built from `qplan-pydev` (the host has no `pip`). OK?
7. **Repo layout:** library, server, UI and TypeScript client live in this one repo (section 1b). Approved.
8. **Redis:** optional and on top of Postgres, in v1 (F21, S6b). Without it, revocation is a database lookup on every authenticated request (plus a tiny in-process cache of a few seconds, which delays revocation by at most that long; or set it to 0 for strict). Is a small in-process cache acceptable, or do you want strict immediate revocation even without Redis?
9. **Redis failure policy:** fall back to Postgres automatically (my default), or fail the request? Fallback keeps users signed in during a Redis outage.

## 7. Known risks

- **Security-critical code written by us.** Mitigated by maintained crypto libraries, a threat model (S19) and an outside review (S22).
- **Shared schema across products.** Breaking changes hit every product. Mitigated by migrations shipped with the package and semantic versioning (S2, S20).
- **QBase placeholders** may force small changes in password and lockout rules.
- **Two backends to keep identical.** Redis and Postgres stores must behave the same. Mitigated by one shared test suite run against both (S6b, S16).
- **Redis outage handling.** Wrong fallback logic could either lock people out or skip a revocation. Mitigated by the fail-closed rule for revocation and explicit outage tests.
- **Scope is large.** If it needs trimming, cut in this order: N-items first, then S18, then F8's cookie options.


## 8. Status (updated)

Built and tested: S0 to S20, and the library-side extras N1, N2, N3, N7, N8, N9, N10, N11, N12 (as a second factor), N14, N16, N17, N18 (plus N4, N5, N6, N13, N15 from before). Deferred by decision: S21 (QPlan adoption) and QBase adoption. Needs a person: S22 (external security review). The Docker server, web UI, TypeScript client, token contract, shared-login (OIDC provider) mode and the release pipeline (S23 to S28) are built. S30 (own security review of the server and UI) was done as part of the threat model and browser tests; an external review (S22) is still needed.
