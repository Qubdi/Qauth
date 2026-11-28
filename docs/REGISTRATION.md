<!-- SPDX-License-Identifier: Apache-2.0 -->
# Registration

Who may create an account is an administrator's choice, made in the web UI (**People → Registration**) or with `PUT /auth/admin/signup` (needs the settings permission and a fresh step-up). `QauthConfig.signup_mode` only sets the starting point; once a choice is saved it is kept in the database and wins.

| Mode | Behaviour |
|---|---|
| `invite_only` (default) | Registration needs an invitation. `POST /auth/register` without a token is `403 signup_disabled`. |
| `open` | Anyone may register with an email and a password: `POST /auth/register` without `token`. Invitations still work. |
| `closed` | Nobody registers, not even with an invitation. Administrators create accounts. |

## Open sign-up options

- **No role.** Open sign-up gives nobody a role: QAuth only says who the person is, and an app decides what they may do. The first administrator is always created locally. In a group or an app, a person becomes a member of its people's apps once they have opened their verification link.
- **Email domains** (optional). When listed, only those domains may sign up (`403 email_domain_not_allowed`). For a group or an app a domain counts only once its ownership is proved (see "Domain ownership" in [APPS.md](APPS.md)): a list with no verified domain lets nobody in. QAuth's own sign-up list is not checked this way.
- **Require a verified email.** People who signed themselves up cannot sign in until they open the link (`403 email_not_verified`). It needs email to be set up first (`409 email_not_set_up`); invited people and accounts made by an administrator are not held back. Turning email off is refused while this rule is on (`409 verified_email_required`), and if email breaks anyway the rule stays on for self-registered people; instance administrators are still let in.

`GET /auth/config` reports the effective `signup_mode`, so the sign-in page shows or hides "Create an account".

## Minors and age

QAuth has no age gate: the sign-up form asks for no date of birth or age, and `qauth_users` stores none ([DATABASE.md](DATABASE.md)). Whether people under a given age may have an account, and whether a parent or guardian must agree, is a policy the operator of the instance (or of an app or group) sets and enforces outside QAuth, for example by keeping sign-up `invite_only` or `closed`, by limiting open sign-up to `Email domains`, or by showing your own terms in your app. QAuth keeps what a normal account has (email, display name, sign-in address and device, audit rows) and no more for anyone younger. Erasure works the same for everyone (`DELETE /auth/me`, or an administrator).

## Things to know

- Open sign-up is rate limited per address with the same limit as invitation redemption (`redeem_attempts`), and a weak or breached password is refused.
- When email is set up, sign-up for an address that already has an account answers exactly like a new one (`201`, "check your email"), nothing is stored, and the owner of the address gets an "someone tried to register" notice. When email is not set up, an existing address answers `409 email_taken` (there is no other way to tell the person), so open sign-up then lets a visitor learn whether an address has an account. Limit the domains if that matters.
- Every change is in the audit log as `signup.settings_changed`. People who joined this way are marked `self_registered` and counted in the reports.
