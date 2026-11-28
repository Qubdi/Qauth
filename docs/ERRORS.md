<!-- SPDX-License-Identifier: Apache-2.0 -->
# Error catalog

This page covers the routes of the library under the API prefix (`/auth`). The server adds `/auth/live`, `/auth/ready` and `/metrics`; they are not in `openapi.json` and answer `200` or `503` with a small body, not this error shape.

Over HTTP every error has this shape, and the HTTP status is the one in the table:

```json
{"error": {"code": "weak_password", "rules": ["min_length"]}}
```

Only `rules` (weak passwords), `scope` (an invalid API-token scope), `holders` (how many people still hold the role, sent with `role_in_use`) and `reason` (why a settings change or connection test was refused) ever appear besides `code`. A request whose parameters fail validation answers `422` with `invalid_request` and the offending `fields`. The generated route reference (`openapi.json`) declares this body as `ErrorOut` for the common `401`, `403`, `404`, `409`, `422` and `429` answers of the routes that can give them; the OpenID Connect endpoints answer in the OAuth shape (`error`, `error_description`) and the SCIM routes in the SCIM shape. A `401` carries `WWW-Authenticate: Bearer`. A lockout adds `Retry-After: <seconds>` to a `401 invalid_credentials`, and a throttled request returns `429 rate_limited` with the same header.

In Python every error is an `AuthError` with `.code`, `.status` and `.extra`.

## Authentication (401)

| Code | Meaning | Client should |
|---|---|---|
| `invalid_credentials` | Wrong password, unknown email, disabled, password-less or locked account, wrong MFA code. Deliberately identical for all of them | Show "email or password is incorrect"; honor `Retry-After` |
| `invalid_token` | Missing, malformed, revoked, wrong-type or unknown token | Try `/auth/refresh` once, then sign in again |
| `token_expired` | Access token expired | Call `/auth/refresh` |
| `mfa_required` | The action needs an MFA code (or a security-key step-up) and none was sent | Ask for a code and retry |

## Authorization (403)

| Code | Meaning |
|---|---|
| `forbidden` | The caller lacks the permission at that scope |
| `mfa_enrollment_required` | MFA is mandatory and its grace period is over. Only enrollment endpoints work until it is set up |
| `must_change_password` | A temporary password must be replaced first (`/auth/change-password`) |
| `step_up_required` | Re-enter the password (and code) with `/auth/step-up`, then retry. Needed for role and role-definition changes and for invitations that carry a role or make administrators |
| `group_admin_required` | What applies to every app of a group (its sign-in providers, directory keys, password sign-in switch, retention) is changed by someone who administers all of the group's apps |
| `step_up_not_available_for_tokens` | API tokens can never step up |
| `session_required` | An account endpoint was called with an API token |
| `tokens_cannot_create_tokens` | Create tokens with a signed-in session |
| `csrf_failed` | The `X-CSRF-Token` header did not match the CSRF cookie |
| `cannot_grant_more_than_you_hold` | A role, invitation or admin grant would exceed the caller's own rights |
| `instance_admin_required` | Changing identity providers or the password-login switch needs an instance administrator |
| `pool_private` | QAuth's administrators may not read an app's people (members, invitations, activity, reports); only a person of that app may |
| `realm_has_users` | 409: its people still has people, so the app cannot move out of it (or the group be deleted) |
| `realm_has_apps` | 409: a group that still has apps cannot be deleted |
| `admin_only_in_instance` | 422: only QAuth's own people can be administrators of QAuth |
| `cannot_manage_admin` | Only instance admins may act on instance admins, and a user manager may not reset the MFA or password of, or make a reset link for, someone whose roles hold more than their own, and an app user manager may not act on someone whose app roles hold more than their own |
| `signup_disabled` | Registration is closed, or sign-up without an invitation is not open, or the first user already exists |
| `email_domain_not_allowed` | Open sign-up only accepts the email domains an administrator listed |
| `aal2_required` | The session proved only one factor (for example single sign-on) and the action or app needs two. Step up with the second factor (`/auth/step-up`) |
| `setup_token_invalid` | Bootstrap needs the configured setup token |
| `body_too_large` | The request body is over `max_body_bytes` (answered with 413) |
| `setup_token_required` | Bootstrap is refused because no `setup_token` is configured (set one, create the admin with the CLI, or switch `allow_open_bootstrap` on) |
| `impersonation_disabled`, `impersonation_not_allowed`, `cannot_impersonate_admin` | Support impersonation is off, the caller is not an instance admin, or the target is an admin |
| `not_while_impersonating` | Account-security actions are refused during an impersonation |
| `email_not_verified` | Sign-in requires a verified email (only shown after the correct password) |
| `builtin_role` | A role defined in code cannot be edited or deleted |

## Not found (404)

An unknown route under the API prefix answers `404 {"error": {"code": "not_found"}}`, and a known route with the wrong method `405 {"error": {"code": "method_not_allowed"}}` with an `Allow` header. Other framework refusals under the prefix (for example a bad `Content-Type` handled by the framework) use `http_error` with their own status. The SCIM endpoints keep the SCIM error schema, and a product's own routes keep the framework's answers.

`user_not_found`, `session_not_found`, `invitation_not_found`, `token_not_found`, `role_not_found`, `realm_not_found`, `provider_not_found`, `security_key_not_found`, `client_not_found`, `not_available` (email flows when email is not set up). Someone else's session or token looks the same as one that does not exist. Adding an app member by email never answers `user_not_found`: the answer is the same for an unknown address.

## Conflict (409)

| Code | Meaning |
|---|---|
| `email_taken` | An account with that email exists (open sign-up answers this only when email is not set up; otherwise it answers like a new account) |
| `no_password_account` | An administrator tried to reset the password of an account that signs in only through single sign-on (it has no password) |
| `mfa_already_enabled`, `mfa_not_started`, `mfa_not_enabled` | MFA is in a different state than the call needs |
| `last_admin` | The last active instance admin cannot be disabled or demoted |
| `cannot_modify_self` | Use the account pages, not the admin endpoints, on yourself |
| `cannot_retire_active_key` | Rotate keys first |
| `role_exists`, `provider_exists`, `security_key_exists` | The name or key is already registered |
| `role_in_use` | A role still has holders (`force` removes the assignments); the body also carries `holders`, the number of assignments |
| `no_sso_provider`, `last_sign_in_method` | Turning off password sign-in, or the last SSO provider, would lock everyone out |
| `invalid_lifecycle_uri` | The address for people events must be https (http only where private addresses are allowed) and reachable from outside |
| `sso_not_verified` | An administrator (of QAuth, an app or a group) tried to require single sign-on without having signed in through one of its providers first |
| `password_login_disabled` | This app's or group's people sign in with single sign-on only (registration with a password, or a password sign-in by someone who is not an administrator of it) |
| `user_disabled`, `not_impersonating` | The target of an impersonation is disabled / you are not impersonating |
| `too_many_keys` | At most ten security keys per person |
| `public_client_has_no_secret` | A public OpenID Connect client has no secret to rotate |
| `no_security_keys` | The person has no security key to step up with |
| `idempotency_in_progress` | The first request with this `Idempotency-Key` has not finished; try again shortly |

## Invalid input

| Code | Status | Meaning |
|---|---|---|
| `client_address_unknown` | 400 | The request carries no client address (see `allow_unknown_client_address`) |
| `link_invalid` | 400 | A verification, reset or confirmation link that is unknown, used or expired |
| `sso_failed` | 400 | Any problem with a single sign-on attempt (the reason is only in the audit log) |
| `sso_not_invited` | 403 | The identity provider signed the person in, but they have no account and no invitation |
| `link_needs_user_session` | 403 | Linking an identity provider needs a signed-in person, not an API token |
| `invalid_risk_mode` | 422 | The sign-in risk choice is not off, notify or challenge |
| `auto_create_needs_domains` | 422 | Creating accounts on first sign-in is on (or being turned on) for a provider that lists no email domains |
| `too_many_rows`, `too_many_scim_tokens` | 422 | A bulk invitation has more than 500 addresses, or a set of people already holds five live SCIM keys |
| `invitation_invalid` | 400 | Unknown, expired, revoked, used-up or wrongly bound. One answer for all of them |
| `weak_password` | 422 | `rules` lists the broken rules: `min_length`, `too_long`, `uppercase`, `number`, `symbol`, `contains_email_name`, `too_common`, `all_same_char`, `breached`, `recently_used` |
| `invalid_email`, `invalid_code`, `invalid_name`, `invalid_scope`, `invalid_expiry`, `invalid_ttl`, `invalid_max_uses`, `invalid_role_name`, `invalid_permission`, `invalid_realm`, `invalid_rotation_days`, `secret_key_previous_missing`, `invalid_password_rules`, `invalid_provider`, `invalid_issuer`, `invalid_client_settings`, `invalid_redirect_uri`, `invalid_logout_uri`, `invalid_smtp_settings`, `invalid_security_key`, `unknown_role`, `password_unchanged`, `reason_required`, `webhook_url_not_allowed`, `webhook_secret_required` | 422 | The value is not acceptable |
| `smtp_test_failed`, `sso_test_failed`, `webhook_test_failed` | 502 | The test connection failed (`reason` is shown to the admin) |
| `invalid_project_policy` | 422 | A per-app choice is not one of the allowed values, or "only these providers" lists none |
| `unknown_project` | 422 | An invitation names an app that is not registered |
| `idempotency_key_reused` | 422 | The `Idempotency-Key` was used before with a different method, path or body |
| `not_a_member` | — | Given to an app as `access_denied` / `not_a_member` when a members-only app is opened by someone who was not added to it |
| `invalid_report_period` | 422 | A report covers 1 to 90 days |
| `unsupported_token_type` | 400 | (OAuth shape) An access token cannot be revoked on its own |
| `invalid_mail_link` | 422 | A mail link template needs `{token}` once, an https address, and an origin the app registered |
| `invalid_origin` | 422 | Not an origin: scheme and host only, https (or http for localhost), no wildcard |
| `origin_not_allowed` | 403 | A browser preflight from an origin no app listed |
| `domain_not_verified` | 409 | The DNS record proving an email domain was not found (yet) |
| `dns_unavailable` | 503 | The DNS lookup could not be made; try again |
| `invalid_domain` | 422 | Not a domain name |
| `roles_are_not_kept_for_apps` | 422 | A role cannot be given at an app's scope: apps keep their own roles (use the administrator flag) |
| `role_invitation_needs_address_or_single_use` | 422 | An invitation with a role is for one person: give the address it is for, or leave `max_uses` at 1 |
| `invalid_invitation_scope` | 422 | An invitation to an app carries no role; use `administrator`. `POST /auth/invitations` is for QAuth's own people |
| `invalid_signup_settings` | 422 | The sign-up mode or domain list is not acceptable |
| `email_not_set_up` | 409 | "Require a verified email" needs email to be set up first |
| `verified_email_required` | 409 | Email cannot be turned off while "require a verified email" is on (turn that off first) |
| `smtp_not_tested` | 409 | An app cannot use its own mail server until a real test message has been delivered with it |
| `webauthn_not_configured`, `public_url_required` | 404 / 500 | Security keys or SSO need `public_url` (or explicit WebAuthn settings) |
| (validation errors) | 422 | FastAPI's standard body for malformed requests, including NUL characters |
| `rate_limited` | 429 | Too many attempts from this address. Honor `Retry-After` |
| `server_busy` | 503 | Every password-hashing slot on this copy is in use for longer than the wait. Retry after `Retry-After` (2 s) |
| `invalid_retention` | 422 | An audit-retention choice outside the allowed range (30 days to 10 years), or set for QAuth's own log, which follows the instance setting |
| `administrator_invite_needs_email_and_single_use` | 422 | An invitation that makes an administrator must name one email and allow exactly one use |

## Server (500)

An unexpected failure under the API prefix answers `500 {"error": {"code": "internal_error"}}` and nothing about the cause; the details are in the server log.

`secret_unreadable` (the `secret_key` does not match what encrypted the stored value), `bad_signing_key` and `public_url_required`. These mean a configuration problem, not a client mistake.

## OpenID Connect endpoints (provider mode)

`/auth/oidc/token` and `/auth/oidc/authorize` answer in the shape RFC 6749 requires rather than the shape above: `{"error": "invalid_grant", "error_description": "..."}`. Codes: `invalid_client` (401, with `WWW-Authenticate: Basic`), `invalid_grant` (a bad, expired, reused or mismatched code, a wrong PKCE verifier, a redirect mismatch, an ended session), `invalid_request`, `invalid_scope`, `unsupported_grant_type`, `unsupported_response_type`, `login_required`. Problems with the client or its redirect address are never redirected: they are shown to the person. `/auth/oidc/userinfo` answers `401 {"error": "invalid_token"}`.

## Conventions and versioning

- **Version.** Every answer under the API prefix carries `X-Qauth-Api: 1`. The number rises only for a breaking change to the HTTP contract (a removed route or field, a changed meaning). Additions (new routes, optional parameters, new response fields, new error codes) do not change it, so clients must ignore fields and codes they do not know. A route that is going away is announced in the changelog for at least one release before it is removed, and answers with a `Deprecation: true` header during that time.
- **Caching.** Answers are `Cache-Control: no-store` except the public documents: the key sets (`/auth/jwks`, `/auth/jwks/{realm}`) and the OIDC discovery documents are `public, max-age=60`. A verifier that meets an unknown `kid` should fetch the key set again, as usual.
- **Removing a role.** `DELETE /auth/admin/roles/assignments?user_id=...&role=...&scope_type=...&scope_id=...` (query parameters, which proxies do not strip). The JSON body used before still works.
- **Erasing your account.** `POST /auth/me/delete` with `{"password": ..., "mfa_code": ...}` is the same call as `DELETE /auth/me`, for clients and proxies that drop a DELETE body.
- **Scope types** (`scope_type`, `bound_scope_type`) are lower-case words: letters, digits, `_`, `.`, `-`, starting with a letter. The type itself is the product's to choose.
- **OIDC.** `/auth/oidc/authorize` accepts a form `POST` as well as `GET` (OIDC Core 3.1.2.1); `/auth/oidc/logout` and `/auth/oidc/userinfo` accept both too.
- **SCIM paging.** `startIndex` below 1 is taken as 1, `count` below 0 as 0 and above 100 is clamped to 100; a value that is not a whole number answers `400` with SCIM `invalidValue`.
- **Idempotency.** `POST` routes that create people, pools of people, roles and role assignments, and SSO providers (`/auth/admin/users`, `/realms`, `/roles`, `/roles/assignments`, `/sso-providers` and the per-app `/projects/{client_id}/sso-providers`) accept an optional `Idempotency-Key` header (up to 255 characters). A repeat with the same key, from the same caller, runs once: the first success is returned again for 24 hours with `Idempotency-Replayed: true`. A refused request does not keep its key. Routes whose answer shows a secret once (API tokens, SCIM keys, app secrets, invitation links) do not take the header, so no secret is stored.
- **Route reference.** `docs/openapi.json` is the committed OpenAPI description of every `/auth` route (the server itself does not serve `/openapi.json`). A test fails when it is out of date.
