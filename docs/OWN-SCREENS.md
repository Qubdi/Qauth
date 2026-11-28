<!-- SPDX-License-Identifier: Apache-2.0 -->
# Building your own sign-in screens

An app can use QAuth in two ways, and both stay supported (see [SERVER.md](SERVER.md) and [FEDERATION.md](FEDERATION.md)):

| | OpenID Connect (redirect) | REST API (your own screens) |
|---|---|---|
| Sign-in screens | QAuth's pages | yours |
| Single sign-on across your apps | yes | no (the apps share accounts, not sessions) |
| Passkeys | yes | **no**: a browser lets a passkey work only on the address it was made for, which is QAuth's own |
| Single sign-on with a company identity provider | yes | only by sending the person to the redirect way |
| You build | a callback | the forms, the two-step screen, the reset and verification pages |

This guide is the second way: your app shows its own forms and calls QAuth's `/auth/*` with a `client_id`. [QBase](https://github.com/qubdi/qbase) does exactly this (`AUTH_PROVIDER=qauth`, its server calls QAuth and keeps its own roles); its `tools/qauth-integration` checks the whole flow against a real QAuth.

The calls below are in a typed, dependency-free wrapper, [`examples/own-screens/qauth-screens.ts`](../examples/own-screens/qauth-screens.ts), which is type-checked and was run against a real server. Copy it.

## 0. Set up QAuth for your app

1. **Register the app** (Admin → Apps → Add an app, or `POST /auth/admin/oidc-clients`). You get a `client_id`. The app gets its own people people, or joins a group that shares them. Invite its first administrator.
2. **Choose where the tokens live.** A web page keeps its tokens itself; a server keeps them for the browser.
   - *Your server calls QAuth* (a backend for your screens, like QBase): nothing to configure except `QAUTH_TRUSTED_PROXIES` at QAuth, so the browser's address you forward in `X-Forwarded-For` is the one QAuth throttles by (otherwise every person looks like your server and shares one limit).
   - *The browser calls QAuth directly:* list your page's address under **Websites that may call the API** (`PUT /auth/admin/projects/{client_id}/origins`, see [APPS.md](APPS.md)), and run QAuth with `QAUTH_REFRESH_IN_BODY=true` so the refresh token comes back in the answer. Without it the refresh token is an `HttpOnly` cookie that never crosses sites. There is never a wildcard and never `Allow-Credentials`.
   - *Where the browser keeps the refresh token.* Anything the page can read, a cross-site-scripting bug can steal, and a refresh token is a long-lived key. Prefer the backend-held option above: keep the refresh token on your server (in your own `HttpOnly` cookie or session) and give the page nothing long-lived. If the page must hold it, keep it in memory only (the person signs in again after a reload), never in local storage, and serve the page with a strict content security policy.
3. **Make the mail lead to you**: under **Links in the mail** (`PUT /auth/admin/projects/{client_id}/mail-links`), tell QAuth the addresses of your verification, reset and invitation pages, each with `{token}`. They must be on an origin you registered.

## 1. What to show: `GET /auth/config?client_id=…`

Public. It says what this app allows, so your forms match: `password_login` (false: its people requires single sign-on, only its administrators may use a password), `signup_mode` (`invite_only`, `open`), `email` and `password_reset` (false: hide "forgot password"), `password_rules` (to tick a checklist as people type), `passkeys`, and `sso_providers`.

## 2. Sign in

```ts
const qauth = createScreens({ baseUrl: "https://id.example.com", clientId: "c_…" });

const result = await qauth.login(email, password);          // POST /auth/login
if ("mfa_ticket" in result) {
  // the person has a second step: ask for the code, then
  const tokens = await qauth.verifyMfa(result.mfa_ticket, code);   // POST /auth/mfa/verify
}
```

- A success is `{access_token, expires_in, refresh_token?, must_change_password, mfa_enrollment_required}`. The access token lasts `expires_in` seconds (10 minutes by default); send it as `Authorization: Bearer …`.
- `device_id`: QAuth remembers the devices a person signs in from. Your screens have no QAuth cookie, so keep the `device_id` of a completed sign-in (per browser or device, for example in local storage) and send it as `device_id` to `login` and `verifyMfa` next time. Without it, a group that chose "ask for a code on a new device" asks for a code at every sign-in. The code step is an `mfa_required` answer with `methods: ["email"]`: show a code field and send it with `verifyMfa`. See [RISK.md](RISK.md).
- `must_change_password`: a temporary password; send the person to a change-password screen before anything else. `mfa_enrollment_required`: QAuth demands a second step and the grace period is over; only the enrollment calls work until it is set up (`POST /auth/mfa/enroll` and `/confirm`).
- A wrong password, an unknown address, a disabled or locked account and a wrong code all answer `401 invalid_credentials`, on purpose. Show one message, and when `Retry-After` is present, wait that long. `403 email_not_verified` (when its people requires it) means "open the link we mailed you".
- `GET /auth/me` says who the person is (`user.id` is what your own roles and data hang on). **QAuth tells you who; what they may do in your app is yours.**

## 3. Stay signed in, sign out

- Before the access token expires (or on `401 token_expired`): `qauth.refresh(refreshToken)` → new tokens **and a new refresh token**; store the new one, the old one is spent. A spent token used again (a copy was stolen) ends that sign-in at QAuth.
- A refresh also tells you the person is still signed in at QAuth: a server can do it every few minutes and end its own session when it fails (that is how QBase notices a password change or a disabled account).
- `qauth.logout(accessToken)` (`POST /auth/logout`) ends the sign-in.

## 4. Create accounts, verify, reset

| Screen | Call | Notes |
|---|---|---|
| Register from an invitation | `POST /auth/register` `{token, email, password, client_id}` | the token comes from the invitation link your page received |
| Open sign-up (if the app allows it) | the same without `token` | the account does nothing until the address is verified; a company-domain rule counts only verified domains |
| "Verify your address" page | `POST /auth/verify-email` `{token}` | the token is in the link QAuth mailed (your page, if you set the mail links) |
| "Forgot password" | `POST /auth/forgot-password` `{email, client_id}` | `202`, the same answer whether or not the address exists; `404 not_available` when QAuth has no email (hide the link: `config.password_reset`) |
| "Choose a new password" page | `POST /auth/reset-password` `{token, new_password}` | `204`; every session of the person ends |
| Change password (signed in) | `POST /auth/change-password` | needs the current password, and a code when two-step is on |
| Change my display name | `PATCH /auth/me` `{display_name}` (one change every few seconds; not allowed in a support session) | |
| New email address | `POST /auth/email-change`, then `POST /auth/confirm-email-change` `{token}` | |

A weak password is `422 weak_password` with `error.rules` listing what failed (`min_length`, `uppercase`, `number`, `symbol`, `too_common`, `breached`). Show them next to the field.

## 5. Two-step verification and passkeys

- **Two-step with an authenticator app** works through the API: enrolment (`/auth/mfa/enroll` → QR → `/auth/mfa/confirm` → recovery codes), the second step at sign-in (`/auth/mfa/verify`), and `/auth/mfa/disable`. Enrolment and changes need a fresh `POST /auth/step-up` (the person's password and code).
- **Security keys as a second step** work in a browser on your address only if you make them yourself; **passkeys do not work through the API at all**: the browser binds a passkey to the address it was created on, which is QAuth's, so your page cannot use it. A person who needs passkeys uses the redirect way (QAuth's pages).

## 6. Single sign-on

QAuth's own SSO buttons (`/auth/sso/{slug}/login`) end on QAuth's address and set QAuth's cookie, so an app with its own screens cannot receive the result. If a set of people requires SSO, send people through the redirect way (`/auth/oidc/authorize`, [FEDERATION.md](FEDERATION.md)), or run both: the app's own form for password people and a "Sign in with your company account" button that starts the OpenID Connect flow.

## 7. Check the token in your own backend

If your page talks to your own API with the access token, verify it there with the TypeScript client (no call to QAuth per request):

```ts
import { createVerifier, jwksUrlFor, expressMiddleware } from "@qubdi/qauth-client";

const verifier = createVerifier({
  jwksUrl: jwksUrlFor("https://id.example.com", REALM_ID),   // your app's people, on its Connection tab
  issuer: "qauth",
  realmId: REALM_ID,
});
app.use("/api", expressMiddleware(verifier));                 // req.auth.sub is the person
```

Or call `POST /auth/introspect` with the app's own credentials when you need to see a revocation at once ([TOKEN-CONTRACT.md](TOKEN-CONTRACT.md)). Neither gives you roles: keep them in your own database, keyed on `sub`.

## 8. Errors

Every failure is `{"error": {"code": …}}` with the status in [ERRORS.md](ERRORS.md); the wrapper turns it into a `QauthError` with `status`, `code`, `retryAfter` and `extra`. Treat a `5xx` or no answer as "QAuth is unavailable": a server that already has a session for the person can keep it and ask again later (QBase does).

## What QBase does, as a worked example

QBase keeps its sign-in form. Its server forwards the form to `POST /auth/login` (with the browser's address in `X-Forwarded-For`), passes an `mfa_required` answer on as its own second-step screen, then opens its own session and stores QAuth's refresh token (encrypted) with it. It matches the person to its own account by `user.id`, makes the first person its administrator, keeps its apps and diagram access as its own, refreshes every five minutes to notice a sign-in that ended, and calls `/auth/logout` when the person signs out. See `docs/configuration.md` ("Signing in through QAuth") in QBase.
