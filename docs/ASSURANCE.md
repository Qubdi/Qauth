<!-- SPDX-License-Identifier: Apache-2.0 -->
# Assurance levels

Every session records how strongly the person proved who they are.

| Level | Meaning | Earned by |
|---|---|---|
| `aal1` | One factor | a password, or single sign-on; also a password plus a code mailed to the person's address (a check of the mailbox, not a second factor) |
| `aal2` | Two factors | a password plus an authenticator code, recovery code or security key |

The level is stored on the session (`auth_sessions.aal`) and is never higher than what was proved. Having two-step verification *set up* does not raise it: someone who signs in with single sign-on and has an authenticator app is still at `aal1` until they use it.

## Raising a session

`POST /auth/step-up` with the password and a code or key proves both factors for someone who has two-step verification, and raises the session to `aal2` for good (not only for the five-minute step-up window). The web UI offers it on **Two-step (2FA) → This sign-in**.

## Asking for a level

- **Your routes:** `Depends(kit.require_aal(2))`. A person with no two-step set up gets `403 mfa_enrollment_required`; one who has it but is at `aal1` gets `403 aal2_required`, which a client answers with a step-up.
- **Apps that sign in here (OpenID Connect):** an app set to *Required* two-step ([APPS.md](APPS.md)) is let in only at `aal2`. Someone at `aal1` is sent to the two-step page to confirm and then continues; an app that asked with `prompt=none` gets `access_denied` / `aal2_required`.
- **Reading it:** `GET /auth/me` returns `aal` (this session) and `aal_possible` (2 once two-step is set up). `Principal.aal` is available in handlers. ID tokens carry `acr` (`aal1` or `aal2`) and `amr` (RFC 8176: `pwd`, `otp`, `hwk`, `fed`, `mfa`), and discovery lists `acr_values_supported`.

## Limits

- Sessions that began with single sign-on are `aal1` even when the identity provider did its own second step: qauth cannot verify that claim.
- API tokens have no level; `require_aal` is for people.
- Sessions created before this existed read as `aal1`.
