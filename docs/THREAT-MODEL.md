<!-- SPDX-License-Identifier: Apache-2.0 -->
# qauth threat model

Scope: the `qauth` library, its FastAPI layer (`qauth.fastapi`) and its CLI, as shipped in this repository.
Out of scope: the host product's own routes and data, the database server, the reverse proxy, the browser, the mail server, the identity provider's own security, and the deployment around the server.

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
| T1 | An anonymous caller reaches an authenticated route, or a cookie alone authenticates a state-changing request | Every route except a short, explicit public list requires a bearer token. Cookies authenticate only `refresh` and `logout`, and those need a CSRF header; the OIDC `authorize` and `logout` endpoints also read the refresh cookie, and need no header because they are top-level browser navigations that only redirect to a registered address and cannot be read cross-site | `test_T1_every_route_that_is_not_public_rejects_anonymous_callers` (generated from the real routes, so a new endpoint cannot ship open), `test_T1_cookies_alone_never_authenticate_a_request` |
| T2 | Token confusion: using a refresh token, MFA ticket, invitation or API token where an access token belongs | Token types (`typ`), separate prefixes, EdDSA-only verification (`alg=none` and HS256-with-public-key rejected), unknown `kid` rejected | `test_T2_each_token_type_works_only_where_it_belongs`, `test_tokens_keys.py` |
| T3 | Account enumeration through login responses or timing | Wrong password, unknown email, disabled, password-less, malformed email and locked accounts return the same status and body; a locked account differs only by `Retry-After`; each costs exactly one password hash | `test_T3_*`, `test_every_failure_looks_the_same_and_costs_one_hash` |
| T4 | Injection and mass assignment | SQLAlchemy parameters only, LIKE escaping, NUL characters rejected, explicit request models (extra fields ignored), role and admin fields only settable through guarded endpoints | `test_T4_*`, `test_T13_*` |
| T5 | Privilege escalation: through invitations, role assignment, API tokens, or admin endpoints | No-escalation rule for granting roles and invitations (a non-admin may only hand out a role whose permissions they hold; instance admins hold everything, so the rule does not bind them); an API token is checked on every use against the owner's live account, admin flag and roles, then against its own scope list and optional scope binding, so it can never do more than its owner can now; tokens cannot create tokens or perform step-up actions; only instance admins manage admins. Not covered: a token's role-granting check is limited to the token's own scopes as well as its owner's rights, and role changes over HTTP need a step-up, which tokens cannot do; a token created through the library may have no expiry (the HTTP route caps it at 3650 days, default 365) | `test_authz.py`, `test_T5_*`, `test_invitations_cannot_grant_more_than_the_inviter_holds`, `test_only_instance_admins_may_manage_instance_admins` |
| T6 | Stolen or reused sessions and refresh tokens | Short access tokens, rotating refresh tokens, reuse beyond a 10 s grace window revokes the whole session, idle timeout, immediate revocation checked in the database on every request, session version, new session on every login | `test_sessions.py`, `test_T6_*`, `test_refresh_rotates_and_reuse_ends_the_session` |
| T7 | Secrets exposed at rest, in responses or in logs | Passwords argon2id; refresh, invitation and API token secrets stored as SHA-256 only; MFA secrets and signing keys encrypted with a key derived from `secret_key`; recovery codes hashed; audit redacts credential-like fields and stores failed-login identifiers only as keyed hashes; error bodies carry only a code | `test_T7_no_secret_is_stored_in_plaintext_anywhere` (runs every secret-bearing flow, then searches the whole database), `test_T7_error_responses_never_reveal_internals`, `test_audit.py` |
| T8 | Missing evidence after an incident | Audit rows for sign-in and failures, lockout, step-up, MFA changes, role and admin changes, invitations, tokens, key rotation. Rows are added to the caller's database session, so a successful action and its row commit or roll back together; a refused sign-in raises, so that path commits its failure and lockout rows itself before raising. A row can still be lost if the process dies before the commit, and not every read is audited (user-data export is; the table is append-only by convention only: erasure anonymises rows and retention deletes them, so the application role needs UPDATE and DELETE unless you set `QAUTH_MAINTENANCE_DATABASE_URL`, which moves those two jobs to a separate role; see SERVER.md) | `test_T8_*` |
| T9 | Resource exhaustion through throttle and audit state | Idle throttle counters, expired marks and stale known addresses are purged by `qauth maintenance`; audit retention purge; request field length limits; per-address rate limit | `test_T9_*` |
| T10 | A compromised account keeps working through API tokens after sign-out or reset | Admin force sign-out and admin password reset revoke the person's API tokens (opt-out only for force sign-out) | `test_T10_*` |
| T11 | Refresh cookie sent over plain http or readable by another host | `__Host-` prefix, `Secure`, `HttpOnly`, `SameSite=Lax`, path `/`, no Domain; `cookie_secure` is on by default and never guessed from the request scheme | `test_T11_*`, `test_secure_cookies_use_the_host_prefix` |
| T12 | Brute force of passwords, MFA codes, invitations, tokens and recovery codes | Per account and address lockout, per account ceiling with the known-address exemption, per-minute rate limit, separate MFA counter, TOTP replay protection, recovery codes single-use, invitation and API-token failure throttling | `test_sessions.py`, `test_mfa.py`, `test_accounts.py`, `test_apitokens.py` |
| T13 | Malformed input that breaks the database layer (NUL characters, oversized fields, bad types) | Rejected at the HTTP boundary (422) and handled inside the library | `test_T13_*` |
| T14 | CSV injection through the audit export | Cells beginning with `=`, `+`, `-`, `@`, tab or carriage return are prefixed | `test_audit_export_csv_and_json` |
| T15 | Race conditions: double-spending an invitation, two bootstraps, a replayed TOTP code, lost throttle counts | Row locks, unique claims, atomic claims in the throttle and ephemeral stores; run against real Postgres | the `*_have_one_winner` tests in `test_accounts.py`, `test_mfa.py`, `test_stores.py` (Postgres run) |
| T16 | Redis outage, or a stale cache, lets a revoked session through | Redis is never the source of truth; a cache can only deny, never allow; a failed revoke makes the cache step aside; fallback to Postgres | `test_redis_integration.py` |
| T17 | Account takeover through email: forged or replayed reset and verification links, flooding someone's inbox, learning which emails have accounts | Single-use hashed tokens with short life; older links die when a new one is issued; a weak password does not burn the link; identical answer for every address; limits of 3 an hour for each address and caller pair and 10 an hour for each address over all callers; a reset ends every session and API token and never bypasses MFA; the old address is told of email changes; mail is queued and sent outside requests | `test_email.py`, `test_email_http.py` |
| T18 | Forged or misdirected single sign-on: login CSRF, stolen authorization codes, replayed or forged ID tokens, `alg=none`, confused audience, an unverified email used to take over an account | `state` bound to the browser by a signed cookie, `nonce`, PKCE (the verifier never leaves the server), issuer, audience and expiry checked against the injectable clock, an algorithm whitelist, signature by the provider's published key (re-read once on an unknown key), unverified emails never link, invite-only, allowed domains, one generic error with the reason only in the audit log. Verified by breaking each check on purpose and watching tests fail | `test_sso.py`, `test_sso_http.py` |
| T19 | A fake "logout" call that signs people out, or a replayed one | Logout tokens are verified like ID tokens, must carry the logout event and no nonce, `jti` cannot repeat | `test_backchannel_logout_*` |
| T20 | Security-key attacks: a key used on another site, replayed assertions, cloned authenticators, a challenge answered twice, adding a key to someone else's account | Origin and relying-party id checked, counter must increase once it is above zero, challenges live in signed single-use state, adding or removing a key needs a fresh step-up, keys are per person | `test_passkeys.py`, `test_passkeys_http.py` |
| T21 | Abuse of support impersonation | Off by default; instance admins only; fresh step-up and a written reason; never an admin or oneself; hard time limit, no refresh; the person is emailed; start and end are audited; every account-security action is refused while impersonating | `test_impersonation.py` |
| T22 | Audit webhook, single-sign-on discovery, OIDC back-channel logout or SMTP used to reach internal services (SSRF, DNS rebinding), or to forge events | Private, loopback and link-local addresses refused when saved and before every send; https only (plain http only with `allow_private_webhooks`); the name is resolved once and the connection goes to that checked address (the original name is kept for the Host header and TLS), so a second DNS answer cannot redirect it; the same pinning covers identity-provider fetches and back-channel logout calls, and the SMTP client resolves once and dials those addresses. Limits: a client or mailer you inject is your own transport and is not pinned; `allow_private_webhooks` and `allow_private_idp` switch the check off; only the first resolved address is used for HTTP; redirects not followed; payload signed with HMAC, plus a timestamp and delivery id covered by a second signature so receivers can reject replays; audit rows and stored errors hold the host or the error class, never the URL; secret encrypted at rest | `test_sinks.py` |
| T23 | Escalation through admin-defined roles | A custom role may only contain permissions its creator holds (and only added permissions are checked on update); code-defined roles cannot be edited; deleting a role in use needs an explicit force | `test_custom_roles.py` |
| T24 | Personal data kept after a deletion request, or leaked by an export | Deletion removes sessions, tokens, roles, keys and identities and replaces the person in the audit trail with a one-way pseudonym (address and browser blanked); export never contains a secret; the last admin cannot be deleted | `test_privacy.py` |
| T25 | Locking everyone out by switching password sign-in off | Refused unless an SSO provider is enabled; the last provider cannot be disabled or deleted while passwords are off; `qauth enable-password-login` reverses it | `test_password_login_*` |
| T26 | A product (or an attacker posing as one) abusing provider mode: a stolen or reused authorization code, an open redirect, a forged client, a code for another client | PKCE (S256) required for every client, exact-match redirect addresses (https, or localhost for development), a code is signed, lives 60 s and works once, bound to the client and redirect address, client secrets are stored only as hashes and compared in constant time, problems with the client or redirect are shown and never redirected, an ended session or disabled person cannot complete the exchange | `test_oidc_provider.py` |
| T27 | Logout that does not reach a product, or a forged logout call to a product | The central instance records which sessions signed in to which product and sends a signed back-channel logout to that product's registered address (public addresses only, no redirects), best effort and audited; the product verifies it like any identity token (issuer, audience, signature, replay) | `test_a_logout_here_notifies_products...`, `test_signing_out_at_the_central_instance_ends_the_shops_session` |
| T28 | The web UI turning server data into script (XSS), clickjacking, a hostile page driving the API, a wrong "signed out" state | Pages are built from text nodes only (a test forbids `innerHTML` and similar), a strict content security policy with no inline script or style, the page cannot be framed, no referrer is sent (links carry secrets), state-changing calls carry the CSRF header, and a failed sign-out is reported instead of hidden | `server/tests/test_ui.py`, `e2e/tests/ui.spec.ts` |

## 4. Residual risks (accepted, with the mitigation the deployer must provide)

| Risk | Why it remains | Deployer action |
|---|---|---|
| Open bootstrap until the first user exists | The first admin has to be created somehow | Set `setup_token`, or create the admin with `qauth create-admin` and never expose the endpoint before then |
| CPU use from unauthenticated password hashing | Every login attempt costs an argon2 hash, and the per-address limit can be spread over many addresses | Rate limit at the proxy or WAF; size the workers |
| Large request bodies | The library limits fields, not the whole body | Set a body size limit in the proxy (for example 64 KiB for `/auth`) |
| Audit growth from failed sign-ins | Each failure is recorded | Retention (`qauth maintenance`), alerting on `auth.lockout` |
| `secret_key` loss or leak | It protects MFA secrets, signing keys and the keyed hashes | Store in a secrets manager; rotate signing keys with `qauth rotate-keys` and the secret itself with `qauth rotate-secret` (see CONFIGURATION.md); losing it forces MFA re-enrollment and new keys |
| A database owner can edit audit rows | There is no hash chain | Use a separate role with INSERT and SELECT only for the application; ship audit to an external sink |
| `X-Forwarded-For` trust | Wrong trusted-proxy settings let a client pick its address and bypass the per-address limits | Set `trusted_proxies` to exactly your proxies |
| Revocation latency with a local cache | `LocalRevocationCache` can delay another process's revocation by its TTL | Keep it at 0 (the default) for strict revocation |
| API tokens survive the owner's own password change | Rotating a password is not a compromise signal on its own | Revoke tokens explicitly, or use admin reset or force sign-out after a suspected compromise |
| Admin email enumeration on registration | `email_taken` is shown to someone who holds a valid invitation | Acceptable: an invitation is already a secret; attempts are rate limited |

## 5. Not covered yet

- The Docker server and the web UI ship, but have no section of their own in this model yet.
- Residual risks specific to the new features: an identity provider you trust can sign in as any linked person (choose it carefully and use allowed domains); a person whose only second factor is a security key depends on recovery codes if the key is lost; the webhook and the back-channel logout call connect to the address they just checked (by name only for TLS), but other outbound calls (identity provider discovery, SMTP) still resolve names twice, so DNS rebinding can defeat their address check (put outbound traffic behind a proxy for strict isolation); the outbox holds reset and verification links in clear text until they are sent (the body is blanked then) or expire after two days (restrict database access to the outbox table).
- Clickjacking, CSP and open-redirect review of the UI.
- An external review (plan step S22). This model is the author's own and has not been independently checked.

## 6. Changes reviews have caused

Writing the model and its tests found and fixed these defects:

1. Throttle counters were never purged, so random emails could grow the table without bound (now purged by `qauth maintenance`).
2. `cookie_secure` guessed from the request scheme, which is wrong behind a TLS-terminating proxy (now an explicit setting that defaults to secure).
3. API tokens survived admin force sign-out and password reset (now revoked).
4. A NUL character in a search term matched every row on SQLite and would have been a server error on Postgres (now rejected at the boundary and handled in the library).
5. An error response put `retry_after` in the body, which made a locked account distinguishable from a wrong password (now header only).
6. (SSO review) Completing an SSO step-up cleared the browser's refresh cookie: the callback used the helper that clears all auth cookies.
7. (passkey review) Recovery codes did not work for an account whose only second factor is a security key.
8. (route review) `DELETE /roles/assignments` was shadowed by `/roles/{name}` declared earlier.
9. (UI browser tests) Signing out silently failed because the page did not send the CSRF header; the first Tab skipped the skip link; an autofocus trapped focus in the form; a button's accessible name was blank because of a layout hack.
10. (packaging smoke test) A different package named `qauth` exists on PyPI, so the Docker image installed the wrong one. The Python package is named `qubdi-auth` (it is not published) and the image installs its own wheel by path first.
