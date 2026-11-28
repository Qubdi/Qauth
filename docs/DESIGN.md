<!-- SPDX-License-Identifier: Apache-2.0 -->
# qauth: Shared Identity Module Design

> **Decision, November 2026: QAuth is shipped as a product, not as a library.** The release is the `qauth-server` image and the TypeScript client. The Python code is not published to PyPI and has no stability promise; apps connect to the server with OpenID Connect or the REST API ([SERVER.md](SERVER.md), [FEDERATION.md](FEDERATION.md), [OWN-SCREENS.md](OWN-SCREENS.md)). The sections below that speak of an embedded library, `pip install` and mounting the routers in a product are the original plan and are kept as history; using the code in-process is described in [EMBEDDING.md](EMBEDDING.md).


Shared Python identity module for **Qbase**, **QDoc** and **QPlan** (Apache 2.0).
Working name: `qauth`.

**Status:** draft v1. Merges the QBase and QPlan auth flows.
**Caveat:** QBase specifics (thresholds, rule IDs, event names, TOTP parameters) were drafted from memory of that code and are superseded by the implementation and the other docs.

**Review score: 74/100.** Strong on security design and flow coverage. Weak on specificity (endpoints, full schema, error catalog), RBAC detail, and verification against the QBase source. See section 21.

---

## 1. Purpose and principles

- One identity layer for registration, login, sessions, MFA, RBAC, audit and API tokens, so the three products never reimplement security.
- Self-hosted first. Works with Postgres only. SMTP, SSO and Redis are optional and switched on from the admin UI.
- Invite-only. There is no open signup.
- No account-state leaks. Wrong password, disabled account, locked account and unknown email look the same to the caller.
- Products stay thin. Each product registers its permissions and event hooks, and `qauth` does the rest.

## 2. Architecture

- **Layers:** a framework-agnostic service core (pure Python, no web imports), a SQLAlchemy models and repository layer, and FastAPI routers and dependencies on top.
- **Embedded, not a separate service.** Each product mounts the routers. Because tokens are EdDSA JWTs verified through a JWKS-style KeyRing, the module can later become a standalone SSO service without a rewrite.
- **Stack suggestion:** FastAPI, SQLAlchemy 2 with Alembic, argon2-cffi, PyJWT or joserfc (EdDSA), pyotp (TOTP), Authlib (OIDC). Check each license for Apache 2.0 compatibility before adopting.
- **Pluggable interfaces:** `ThrottleStore` (memory, DB, Redis), `RevocationCache` (DB, Redis), `Mailer` (SMTP, disabled), `EventBus` (product hooks).
- **Capability endpoint:** public `GET /auth/config` returns `{signup_mode, email, sso: [...], password_login, mfa_policy}`. The frontend shows or hides features from it.
- **Config precedence:** environment variables override the `instance_settings` table. A setting fixed by env is shown read-only in the UI.

## 3. Registration

Three paths. After bootstrap, `POST /register` without an invitation returns `403 signup_disabled`.

| Path | Who | Result |
|---|---|---|
| Bootstrap | Only while zero users exist, with `SETUP_TOKEN` if set | First user becomes instance admin with a local password. The check runs under a Postgres advisory lock. |
| Invitation link | Anyone with a valid link | Self-registration with the role and workspace the invitation grants |
| Admin-created | Admin | Account created directly with `must_change_password` set |

`signup_mode` is `closed` or `invite_only`. The first admin is always local, because SSO must be configured by someone who can already log in.

## 4. Invitations

- **Token:** 32 random bytes, only the hash is stored, and the link is shown once. Pages under `/invite/<token>` send `Referrer-Policy: no-referrer`.
- **Options:** role, workspace, expiry (default 7 days), max uses (default 1), optional email binding.
- **Redemption:** token check, `uses < max_uses`, user creation and the use-count increment happen in one transaction with a row lock.
- **Errors:** invalid, expired, revoked and used-up all return the same generic response. Endpoints are rate-limited.
- **Email-bound invitations** sent by the system set `email_verified=true`. A manually copied link never does.
- **Management:** list, revoke, see who redeemed. All of it is audited.

## 5. SMTP (optional, UI-configured)

- **Settings:** host, port, credentials and from-address live in `instance_settings`, with the password encrypted by the KeyRing.
- **Enabling:** a "send test email" button. SMTP is marked enabled only after a successful test.
- **Delivery:** through an outbox with retries, so a mail outage never blocks a request.
- **Without SMTP:** invitations are copy-link only, forgot-password and resend-verification are hidden (the endpoints return "not available"), and admins reset passwords.

## 6. SSO (optional, UI-configured)

- **Scope:** generic OIDC first. Google and GitHub presets later. SAML only if enterprise demand appears.
- **Provider settings:** issuer URL (discovery), client ID, encrypted client secret, scopes, button label, optional allowed email domains, and a "test connection" check.
- **Invite-only:** an SSO login succeeds only for an existing user (matched by `(provider, subject)`, or by email when the IdP reports `email_verified=true`) or for someone redeeming a valid invitation. Anyone else gets the generic rejection. Allowed domains only restrict who can be invited or linked.
- **Invitations through SSO:** the token travels in a signed state cookie and is consumed on the callback. An email-bound invitation must match the IdP's email.
- **MFA:** SSO users skip local TOTP. The IdP owns it.
- **Lockout safety:** password login can be disabled once SSO works. A CLI command re-enables it if the IdP breaks.

## 7. Email verification and password reset (QPlan flows)

- **Tokens:** 32 random bytes, hashed, single-use. Verification lasts 24h and reset 1h. One active token per purpose per user.
- **Verification:** bound invitations count as verified, with no email sent. Copied links and admin-created accounts start unverified, and with SMTP on they get a verification email. Admins can mark an email verified manually.
- **Email change:** the new address must be verified before it takes effect, and the old address is notified.
- **Gating:** `require_verified_email` is off by default, so turning SMTP on later locks nobody out.
- **Forgot-password:** an identical `202` for unknown, disabled and SSO-only accounts, with similar timing. Disabled users get no email. SSO-only users get an email saying to sign in with SSO.
- **Completing a reset:** the password policy applies, all sessions and pending reset tokens are revoked, and a "password changed" notification is sent. **MFA is not bypassed.**
- **Without SMTP:** admins can issue a one-time reset link or a temporary password with `must_change_password`.

## 8. Sessions

- **Access token:** short-lived EdDSA JWT (about 10 minutes) in the `Authorization` header. Claims include `sub`, `sid` (session id), `sv` (session version) and `kid`.
- **Refresh token:** opaque, 30 days, in an httpOnly cookie scoped to the auth path. It rotates on every use, and reuse of a revoked token revokes the whole family. A 10s grace window, with a cap on replays, handles tabs restored together.
- **Cookie:** `__Host-` prefix over https, `SameSite=Lax`, plus a double-submit CSRF cookie and `X-CSRF-Token` header on refresh and logout.
- **Idle timeout:** 14 days (QBase default). `last_seen_at` is updated at most every 5 minutes.
- **Immediate revocation:** each request checks `sid` and `sv` against the `RevocationCache`. Without Redis it falls back to a short-TTL in-process cache over the DB.
- **Multiple devices:** many sessions per user, with list and revoke. `max_sessions` is configurable, so QBase can set it to 1.
- **Revocation events:** password change or reset, user disabled, role downgrade, MFA reset, sign-out-everywhere. Each emits a `session.revoked` event so products can clean up (for example, releasing diagram edit locks).

## 9. Passwords (QBase rules)

- QBase's `checkPassword` is ported as-is: the same rule IDs, a configurable minimum length, and results returned as a list of broken rule IDs.
- Rules apply only when a password is set (invitation registration, change, reset, admin temporary password), never at login.
- **Hashing:** argon2id with a dummy hash for unknown emails. `needs_rehash` upgrades hashes on login.
- **Change:** needs the current password (plus an MFA code when enabled), rejects reusing the same password, and deletes all other sessions in the same transaction.

## 10. MFA (QBase flow)

- **TOTP** with recovery codes. Placeholder defaults: 6 digits, 30s, SHA-1, a ±1 step window, and used codes rejected for replay. Ten single-use recovery codes of 80 bits, stored as a keyed HMAC and shown once.
- **Secret storage:** encrypted with the KeyRing.
- **Login:** password verification returns a short-lived **MFA challenge ticket**. No session exists until the code is verified.
- **Own lockout:** a separate failure counter for MFA attempts.
- **Required for:** change-password, disabling MFA, regenerating recovery codes.
- **Recovery:** the `mfa-reset` CLI, plus admin MFA reset in the UI (with step-up, audit, session revocation and an email notice when SMTP is on).
- **Enforcement:** required for admins, optional for users. "Admin" means instance admins and anyone holding a step-up-level permission. They have a 7-day grace period to enroll, after which login forces enrollment. SSO users are exempt.

## 11. Step-up auth (QBase `step-up.ts`)

- A `require_step_up` dependency that any product attaches to a sensitive route. Examples: `qplan.workspace.delete`, `qdoc.space.delete`, `qbase.connection.export_credentials`.
- It re-asks for the password plus an MFA code when enabled.
- **State:** `step_up_until` on the session row, not in the JWT. A revoked session loses it immediately. Default window 5 minutes, configurable per permission.
- **SSO users** re-authenticate at the IdP with `max_age=0`.

## 12. Lockout and rate limiting (QBase design)

- **Three tiers:** failures per address and account, failures per account across all addresses (about 5x the ceiling), and a 30-day known-address exemption so strangers can't lock the owner out. A per-minute rate limit sits on top. Take the real thresholds from QBase.
- **Coverage:** login, MFA attempts (separate counter), invitation redemption, forgot-password, reset, verify-email, refresh and API-token auth.
- **Backend:** pluggable, with a DB-backed counter as the default so no Redis is required.
- **No state leaks:** a locked account answers like a wrong password, apart from a `Retry-After` header.
- **Client IP:** trusted from `X-Forwarded-For` only when `trusted_proxies` is set. Otherwise the socket address is used.
- **Lockout duration (open):** assumed exponential backoff with a cap, with the counter resetting after a quiet period. Fixed windows are the alternative.

## 13. Audit (QBase design, extended)

- **Events:** QBase's set (sign-in, failure, lockout, logout, password change, MFA, register), plus invitations, email flows, sessions (including refresh-reuse detection), step-up, SSO, instance settings, account changes, API tokens, RBAC changes and key rotation.
- **Record:** `occurred_at`, namespaced `event`, `outcome`, `product`, `workspace_id`, actor (type, id, email snapshot), target, IP, user agent, `request_id`, and a small `details` JSON.
- **Rules:**
  - Append-only by convention unless you split the roles: account erasure anonymises rows (actor, target, address, browser, identifier hash) and the retention job (`qauth maintenance`) deletes old ones, so both need UPDATE and DELETE. Set `QAUTH_MAINTENANCE_DATABASE_URL` (library: `q.audit.maintenance_factory`) and those two jobs run on a separate role, leaving the application's role INSERT and SELECT only; the grants are in SERVER.md.
  - Security-critical events are written in the same transaction as the action. Failure events use a buffered write.
  - Failed-login identifiers are stored as keyed hashes.
  - Passwords, tokens, codes and secrets are never stored.
  - Retention defaults to 365 days.
  - No hash chain. The docs should say a database owner can still edit rows.
- **Reading:** a filterable admin UI with CSV and JSON export, per-workspace visibility through `audit.read`, a "my sign-in history" view for users, and an optional webhook or syslog sink configured from the UI.

## 14. API tokens (from QPlan)

- **Format:** `q_<prefix>_<secret>`, with only the hash stored.
- **Properties:** scopes, workspace binding, expiry and revocation. They authenticate through the same `Principal` abstraction (`user` or `token`) as sessions.
- **Rules:** a token can never hold more permissions than its owner, and it is subject to throttling and audit.

## 15. RBAC (new)

- **Permissions** are namespaced strings that each product registers: `qplan.issue.create`, `qdoc.document.publish`, `qbase.diagram.edit`.
- **Roles** are bundles of permissions. Built-ins are `owner`, `admin`, `member` and `viewer`. Custom roles come later.
- **Scopes** are instance, workspace and resource (project, space, diagram).
- **One check path:** `can(principal, permission, resource)`, used by users and API tokens alike.
- **Defense in depth (optional):** Postgres RLS for workspace isolation, as in QPlan.
- **Proposed, not yet decided:** a role change bumps `sv` so the revocation check applies it immediately.
- **Open:** how resource-level grants are stored, and role inheritance.

## 16. Key management

- A rotatable Ed25519 KeyRing (from QPlan) with `kid`, zero-downtime rotation, and `alg=none` and HS-confusion protection.
- The same KeyRing encrypts MFA secrets, the SMTP password and the SSO client secrets. Rotation re-encrypts them in the background.

## 17. Data model (core tables)

| Table | Holds |
|---|---|
| `users` | email, password hash, status, `must_change_password`, `email_verified`, `mfa_state` |
| `auth_identities` | `(provider, subject)` links for SSO |
| `sessions` | token family, `sv`, `last_seen_at`, `step_up_until`, device info |
| `refresh_tokens` | hashed tokens, family id, rotation and reuse state |
| `invitations`, `invitation_redemptions` | invitation settings and who redeemed them |
| `email_tokens` | verification and reset tokens (hashed) |
| `mfa_credentials`, `recovery_codes` | encrypted TOTP secret, hashed recovery codes |
| `throttle_counters`, `known_addresses` | failure counts and the 30-day known-address exemption |
| `api_tokens` | hashed tokens, scopes, expiry |
| `roles`, `role_permissions`, `role_assignments` | RBAC |
| `instance_settings`, `sso_providers`, `keyring` | configuration and keys |
| `audit_log` | events, only added by the code (erasure anonymises and retention deletes; see section 13) |
| `outbox` | email delivery queue |

## 18. Integration surface for each product

- Mount the routers and the `can()` dependency.
- Register permissions at startup.
- Subscribe to events: `session.revoked`, `user.disabled`, `role.changed`.
- Mark sensitive routes with `require_step_up`.
- Write product-specific audit rows through the shared writer.

## 19. Decision status

| Decided | Assumed (change if wrong) | Open |
|---|---|---|
| Python backend, Apache 2.0 | Embedded library with a JWKS-ready design | Lockout duration: fixed window or exponential backoff |
| QBase registration flow plus invitation links | Immediate session revocation check (JWT plus `sid`/`sv`) | RBAC details (section 15) |
| Optional SMTP and SSO, UI-configured | Reset link and temporary password both offered | Real QBase thresholds and rule IDs |
| SSO is invite-only | 7-day MFA grace period, 10-minute access token | |
| Email flows from QPlan | Default audit retention of 365 days | |
| MFA, step-up and passwords from QBase | Audit shape and extra events | |
| MFA required for admins, optional for users | | |
| Audit from QBase (append-only by convention; enforced by database permissions when a maintenance role is configured) | | |

## 20. Suggested implementation order

1. Core: models, KeyRing, password hashing, audit writer, `instance_settings`.
2. Sessions: login, JWT plus rotating refresh, revocation check, throttling.
3. Registration: bootstrap, invitations, admin-created accounts.
4. MFA and step-up.
5. RBAC and API tokens.
6. SMTP, email verification and reset.
7. OIDC.
8. Admin UI screens and the CLI (`mfa-reset`, re-enable password login).

## 21. Review: score 74/100 and known gaps

| Area | Score | Note |
|---|---|---|
| Flow coverage | 90 | All major flows are present |
| Security design | 85 | Layered controls, no state leaks, immediate revocation |
| Specificity | 55 | No endpoint list, column-level schema or error-code catalog |
| RBAC | 55 | Thinnest section, and all three products depend on it |
| Verified against source | 50 | QBase values are placeholders |

**Not yet covered (roadmap):**

- Endpoint list and error-code catalog
- Column-level schema and migration strategy from the existing QBase and QPlan user tables
- Threat model and test plan
- Account deletion and data export
- WebAuthn and passkeys
- Breached-password check
- Observability (metrics, health of the outbox and throttle store)
- Admin UI and CLI specification
