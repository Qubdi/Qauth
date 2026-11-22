<!-- SPDX-License-Identifier: Apache-2.0 -->
# qauth threat model

Scope: the `qauth` library, its FastAPI layer (`qauth.fastapi`) and its CLI, as shipped in this repository.
Out of scope: the host product's own routes and data, the database server, the reverse proxy, the browser, and the optional future parts (email, SSO, WebAuthn, the server and UI).

Each threat names who attacks, what they try, which control stops it and the test that proves the control. A control without a test is listed as a gap.

## 1. What is protected

| Asset | Why it matters |
|---|---|
| Account takeover resistance | Anyone who signs in as someone else gets everything that person can do |
| Passwords (hashes), MFA secrets, recovery codes | Reuse and offline cracking; bypassing the second factor |
| Signing keys and `secret_key` | Forging any session; reading MFA secrets |
| Sessions and refresh tokens | Staying signed in as someone else |
| API tokens | Long-lived access without a password |
| The role and permission data | Privilege escalation |
| The audit log | Evidence after an incident; must not leak or be forged |
| Availability of sign-in | Locking real people out |

## 2. Actors and trust boundaries

| Actor | Trust |
|---|---|
| Anonymous client on the network | None. Can call only the public endpoints |
| Signed-in person | Trusted with their own account only |
| Holder of an API token | Trusted with at most the token's scopes and the owner's rights |
| Staff with `qauth.*` permissions | Trusted to administer, but not above their own rights (no escalation) |
| Instance admin | Trusted with everything, still constrained by step-up and the audit log |
| The host product's code | Trusted. It decides which permission a route needs |
| The database operator | Trusted. Can read and edit anything the application role can |
| Someone with the database only | Must learn no password, token or MFA secret from it |

Boundaries: network to application (the FastAPI layer), application to database, application to Redis (optional, never the source of truth), browser to application (cookies and CSRF).

## 3. Threats and controls

| # | Threat | Control | Test |
|---|---|---|---|
| T1 | An anonymous caller reaches an authenticated route, or a cookie alone authenticates a state-changing request | Every route except a short, explicit public list requires a bearer token. Cookies authenticate only `refresh` and `logout`, and those need a CSRF header | `test_T1_every_route_that_is_not_public_rejects_anonymous_callers` (generated from the real routes, so a new endpoint cannot ship open), `test_T1_cookies_alone_never_authenticate_a_request` |
| T2 | Token confusion: using a refresh token, MFA ticket, invitation or API token where an access token belongs | Token types (`typ`), separate prefixes, EdDSA-only verification (`alg=none` and HS256-with-public-key rejected), unknown `kid` rejected | `test_T2_each_token_type_works_only_where_it_belongs`, `test_tokens_keys.py` |
| T3 | Account enumeration through login responses or timing | Wrong password, unknown email, disabled, password-less, malformed email and locked accounts return the same status and body; a locked account differs only by `Retry-After`; each costs exactly one password hash | `test_T3_*`, `test_every_failure_looks_the_same_and_costs_one_hash` |
| T4 | Injection and mass assignment | SQLAlchemy parameters only, LIKE escaping, NUL characters rejected, explicit request models (extra fields ignored), role and admin fields only settable through guarded endpoints | `test_T4_*`, `test_T13_*` |
| T5 | Privilege escalation: through invitations, role assignment, API tokens, or admin endpoints | No-escalation rule for granting roles and invitations; tokens are intersected with their owner's live rights and optional scope binding; only instance admins manage admins; tokens can never step up | `test_authz.py`, `test_T5_*`, `test_invitations_cannot_grant_more_than_the_inviter_holds`, `test_only_instance_admins_may_manage_instance_admins` |
| T6 | Stolen or reused sessions and refresh tokens | Short access tokens, rotating refresh tokens, reuse beyond a 10 s grace window revokes the whole session, idle timeout, immediate revocation checked in the database on every request, session version, new session on every login | `test_sessions.py`, `test_T6_*`, `test_refresh_rotates_and_reuse_ends_the_session` |
| T7 | Secrets exposed at rest, in responses or in logs | Passwords argon2id; refresh, invitation and API token secrets stored as SHA-256 only; MFA secrets and signing keys encrypted with a key derived from `secret_key`; recovery codes hashed; audit redacts credential-like fields and stores failed-login identifiers only as keyed hashes; error bodies carry only a code | `test_T7_no_secret_is_stored_in_plaintext_anywhere` (runs every secret-bearing flow, then searches the whole database), `test_T7_error_responses_never_reveal_internals`, `test_audit.py` |
| T8 | Missing evidence after an incident | Audit rows for sign-in and failures, lockout, step-up, MFA changes, role and admin changes, invitations, tokens, key rotation; written in the same transaction as the action | `test_T8_*` |
| T9 | Resource exhaustion through throttle and audit state | Idle throttle counters, expired marks and stale known addresses are purged by `qauth maintenance`; audit retention purge; request field length limits; per-address rate limit | `test_T9_*` |
| T10 | A compromised account keeps working through API tokens after sign-out or reset | Admin force sign-out and admin password reset revoke the person's API tokens (opt-out only for force sign-out) | `test_T10_*` |
| T11 | Refresh cookie sent over plain http or readable by another host | `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, path `/`, no Domain; `cookie_secure` is on by default and never guessed from the request scheme | `test_T11_*`, `test_secure_cookies_use_the_host_prefix` |
| T12 | Brute force of passwords, MFA codes, invitations, tokens and recovery codes | Per account and address lockout, per account ceiling with the known-address exemption, per-minute rate limit, separate MFA counter, TOTP replay protection, recovery codes single-use, invitation and API-token failure throttling | `test_sessions.py`, `test_mfa.py`, `test_accounts.py`, `test_apitokens.py` |
| T13 | Malformed input that breaks the database layer (NUL characters, oversized fields, bad types) | Rejected at the HTTP boundary (422) and handled inside the library | `test_T13_*` |
| T14 | CSV injection through the audit export | Cells beginning with `=`, `+`, `-`, `@`, tab or carriage return are prefixed | `test_audit_export_csv_and_json` |
| T15 | Race conditions: double-spending an invitation, two bootstraps, a replayed TOTP code, lost throttle counts | Row locks, unique claims, atomic claims in the throttle and ephemeral stores; run against real Postgres | the `*_have_one_winner` tests in `test_accounts.py`, `test_mfa.py`, `test_stores.py` (Postgres run) |
| T16 | Redis outage, or a stale cache, lets a revoked session through | Redis is never the source of truth; a cache can only deny, never allow; a failed revoke makes the cache step aside; fallback to Postgres | `test_redis_integration.py` |

## 4. Residual risks (accepted, with the mitigation the deployer must provide)

| Risk | Why it remains | Deployer action |
|---|---|---|
| Open bootstrap until the first user exists | The first admin has to be created somehow | Set `setup_token`, or create the admin with `qauth create-admin` and never expose the endpoint before then |
| CPU use from unauthenticated password hashing | Every login attempt costs an argon2 hash, and the per-address limit can be spread over many addresses | Rate limit at the proxy or WAF; size the workers |
| Large request bodies | The library limits fields, not the whole body | Set a body size limit in the proxy (for example 64 KiB for `/auth`) |
| Audit growth from failed sign-ins | Each failure is recorded | Retention (`qauth maintenance`), alerting on `auth.lockout` |
| `secret_key` loss or leak | It protects MFA secrets, signing keys and the keyed hashes | Store in a secrets manager; rotate keys with `qauth rotate-keys`; losing it forces MFA re-enrollment and new keys |
| A database owner can edit audit rows | There is no hash chain | Use a separate role with INSERT and SELECT only for the application; ship audit to an external sink |
| `X-Forwarded-For` trust | Wrong trusted-proxy settings let a client pick its address and bypass the per-address limits | Set `trusted_proxies` to exactly your proxies |
| Revocation latency with a local cache | `LocalRevocationCache` can delay another process's revocation by its TTL | Keep it at 0 (the default) for strict revocation |
| API tokens survive the owner's own password change | Rotating a password is not a compromise signal on its own | Revoke tokens explicitly, or use admin reset or force sign-out after a suspected compromise |
| Admin email enumeration on registration | `email_taken` is shown to someone who holds a valid invitation | Acceptable: an invitation is already a secret; attempts are rate limited |

## 5. Not covered yet

- Email-based flows (verification, reset), SSO/OIDC, WebAuthn, the server and UI. Each will get its own section before it ships.
- Clickjacking, CSP and open-redirect review of the UI (plan step S30).
- An external review (plan step S22). This model is the author's own and has not been independently checked.

## 6. Changes this review caused

Writing the model and its tests found and fixed these defects:

1. Throttle counters were never purged, so random emails could grow the table without bound (now purged by `qauth maintenance`).
2. `cookie_secure` guessed from the request scheme, which is wrong behind a TLS-terminating proxy (now an explicit setting that defaults to secure).
3. API tokens survived admin force sign-out and password reset (now revoked).
4. A NUL character in a search term matched every row on SQLite and would have been a server error on Postgres (now rejected at the boundary and handled in the library).
5. An error response put `retry_after` in the body, which made a locked account distinguishable from a wrong password (now header only).
