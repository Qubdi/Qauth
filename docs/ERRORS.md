<!-- SPDX-License-Identifier: Apache-2.0 -->
# Error catalog

Over HTTP every error has this shape, and the HTTP status is the one in the table:

```json
{"error": {"code": "weak_password", "rules": ["min_length"]}}
```

Only `rules` (weak passwords) and `scope` (an invalid API-token scope) ever appear besides `code`. A `401` carries `WWW-Authenticate: Bearer`. A lockout adds `Retry-After: <seconds>` to a `401 invalid_credentials`, and a throttled request returns `429 rate_limited` with the same header.

In Python every error is an `AuthError` with `.code`, `.status` and `.extra`.

## Authentication (401)

| Code | Meaning | Client should |
|---|---|---|
| `invalid_credentials` | Wrong password, unknown email, disabled, password-less or locked account, wrong MFA code. Deliberately identical for all of them | Show "email or password is incorrect"; honor `Retry-After` |
| `invalid_token` | Missing, malformed, revoked, wrong-type or unknown token | Try `/auth/refresh` once, then sign in again |
| `token_expired` | Access token expired | Call `/auth/refresh` |
| `mfa_required` | The action needs an MFA code and none was sent | Ask for a code and retry |

## Authorization (403)

| Code | Meaning |
|---|---|
| `forbidden` | The caller lacks the permission at that scope |
| `mfa_enrollment_required` | MFA is mandatory and its grace period is over. Only enrollment endpoints work until it is set up |
| `must_change_password` | A temporary password must be replaced first (`/auth/change-password`) |
| `step_up_required` | Re-enter the password (and code) with `/auth/step-up`, then retry |
| `step_up_not_available_for_tokens` | API tokens can never step up |
| `session_required` | An account endpoint was called with an API token |
| `tokens_cannot_create_tokens` | Create tokens with a signed-in session |
| `csrf_failed` | The `X-CSRF-Token` header did not match the CSRF cookie |
| `cannot_grant_more_than_you_hold` | A role, invitation or admin grant would exceed the caller's own rights |
| `cannot_manage_admin` | Only instance admins may act on instance admins |
| `signup_disabled` | Registration is closed, or the first user already exists |
| `setup_token_invalid` | Bootstrap needs the configured setup token |

## Not found (404)

`user_not_found`, `session_not_found`, `invitation_not_found`, `token_not_found`. Someone else's session or token looks the same as one that does not exist.

## Conflict (409)

| Code | Meaning |
|---|---|
| `email_taken` | An account with that email exists |
| `mfa_already_enabled`, `mfa_not_started`, `mfa_not_enabled` | MFA is in a different state than the call needs |
| `last_admin` | The last active instance admin cannot be disabled or demoted |
| `cannot_modify_self` | Use the account pages, not the admin endpoints, on yourself |
| `cannot_retire_active_key` | Rotate keys first |

## Invalid input

| Code | Status | Meaning |
|---|---|---|
| `invitation_invalid` | 400 | Unknown, expired, revoked, used-up or wrongly bound. One answer for all of them |
| `weak_password` | 422 | `rules` lists the broken rules: `min_length`, `too_long`, `contains_email_name`, `too_common`, `all_same_char` |
| `invalid_email`, `invalid_code`, `invalid_name`, `invalid_scope`, `invalid_expiry`, `invalid_ttl`, `invalid_max_uses`, `unknown_role`, `password_unchanged` | 422 | The value is not acceptable |
| (validation errors) | 422 | FastAPI's standard body for malformed requests, including NUL characters |
| `rate_limited` | 429 | Too many attempts from this address. Honor `Retry-After` |

## Server (500)

`secret_unreadable` (the `secret_key` does not match what encrypted the stored value) and `bad_signing_key`. Both mean a configuration problem, not a client mistake.
