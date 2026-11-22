<!-- SPDX-License-Identifier: Apache-2.0 -->
# Apps and per-app choices

When several applications sign people in through one qauth server (see [FEDERATION.md](FEDERATION.md)), each registered application is a **project**. Nothing is forced on a project: two-step verification, single sign-on and email each either **follow the instance** (the default) or are **decided for that project alone**.

| Choice | Values | What it controls |
|---|---|---|
| Access | `members` (default), `everyone` | Whether only people who were added to the project can open it, or every person on the instance |
| Two-step verification (2FA) | `inherit`, `required`, `off` | Whether a person must pass the project's own second step before it lets them in. The second step is an authenticator app **set up for that project** (below) |
| Single sign-on | `inherit`, `selected` (with a list of provider slugs), `none` | Which single sign-on providers can sign people in to that project, and which buttons its sign-in page shows |
| Email | `inherit`, `own`, `off` | The instance mail server, the project's own SMTP server, or no email for that project |

**Instance default.** The default for two-step verification (`required` or `off`, initially `off`) is saved with `PUT /auth/admin/app-defaults`. A project set to `inherit` follows it.

**Where it is enforced.**

- *Two-step verification and single sign-on* are checked when the project asks qauth to sign someone in (`/auth/oidc/authorize`). Someone without two-step is sent to the two-step page and can continue to the app once it is on (an app that asked with `prompt=none` gets `access_denied` / `two_step_required`). Required two-step means the session proved two factors (assurance level 2, see [ASSURANCE.md](ASSURANCE.md)): someone who has it set up but signed in with single sign-on is asked to confirm their second step first (`aal2_required`). A session that began with a provider the project does not accept gets `access_denied` / `sign_in_method_not_allowed`. Password sign-ins are never refused by the single sign-on choice.
- *The sign-in page* asks `GET /auth/config?client_id=...` and shows only that project's providers.
- *Email* is applied to messages that belong to a project: an invitation created with `project` (and `send_email`) is queued with that project and leaves through the choice made for it. `off` queues nothing and the link is only shown. `own` uses the project's own SMTP settings, which must have delivered a real test message first (`smtp_not_tested` otherwise). Messages that are not about a project (password resets, security alerts) use the instance mail server.

**What it does not do.** The administration console of this server keeps its own rules (`mfa_admins_required`). Accounts live on the server, but access does not: see *Membership* below. For products that must share no accounts at all, run separate instances, which is the default for embedded use.

**Interface.** Under Connections, Apps lists each app; its Settings page has the three choices. Deleting an app deletes its own SMTP settings. Every change is written to the security log as `project.policy_changed`.

| Method and path | Needs |
|---|---|
| `GET`/`PUT /auth/admin/app-defaults` | settings permission (step-up to change) |
| `GET`/`PATCH /auth/admin/projects/{client_id}` | same; body `{"mfa", "sso": {"mode", "providers"}, "email"}` |
| `PUT /auth/admin/projects/{client_id}/email`, `POST .../email/test` | same; the SMTP form is the same as the instance one |


## Membership: projects are independent

By default a person can open **only the projects they belong to**. Belonging to Shop gives no access to Docs.

- **Joining.** An administrator adds a person on the project's page (People), or invites them *for* the project (an invitation with `project` makes the new person a member when they register). A project can instead be set to `everyone`.
- **Refusal.** Someone who is not a member gets `access_denied` with `error_description=not_a_member` from `/auth/oidc/authorize`. Their other projects are unaffected.
- **Roles are per project.** A role given in a project has scope `project` / `<client_id>`, so someone can be an administrator in one project and an ordinary member of another. An invitation for a project scopes its role to that project. Tokens carry only the roles held in *that* project (`roles` in the ID token and userinfo), never what the person holds elsewhere.
- **Leaving.** Removing a person takes their access, their roles in it and their authenticator for it. Their account and other projects are untouched. Deleting a project removes its members, roles and authenticators.
- **Seeing it.** A person's page lists their projects; the Two-step (2FA) page lists theirs (`GET /auth/projects`).

## A different authenticator, and QR code, for every project

Two-step verification for a project is the person's own authenticator app **for that project**: its own secret, its own QR code (the entry in the app is named after the project), its own recovery codes. A code for one project never works for another, and a person must belong to a project to set one up (a stranger gets `404`).

1. `POST /auth/projects/{client_id}/mfa/enroll` returns the secret and `otpauth://` link (drawn as a QR code by the UI).
2. `POST .../mfa/confirm` with a code turns it on and returns 8 recovery codes, once. That session has then passed the project's second step.
3. At sign-in to a project that requires two-step, `/auth/oidc/authorize` sends the person to the Two-step page for that project if they have none (`two_step_required`), or asks for a code if this session has not passed it yet (`aal2_required`): `POST .../mfa/verify` with a code or a recovery code. A session remembers which projects it passed.
4. `POST .../mfa/disable` (fresh step-up and a current code) turns it off. An administrator can clear a lost one with `DELETE /auth/admin/projects/{client_id}/members/{user_id}/mfa`.

The authenticator under *Your account* (`/auth/mfa/*`) is separate: it protects this account page and the administration area. Security keys stay on the account. The ID token has `acr` `aal2` and `amr` `otp` when the person passed the project's second step.

| Method and path | Needs |
|---|---|
| `GET /auth/projects` | signed-in person: the projects they can open |
| `GET`, `POST .../mfa/enroll`, `confirm`, `verify`, `disable` under `/auth/projects/{client_id}/mfa` | signed-in member |
| `GET`/`POST /auth/admin/projects/{client_id}/members` | settings permission (step-up to add); body `{"email", "role"}` |
| `DELETE /auth/admin/projects/{client_id}/members/{user_id}` and `.../mfa` | same |
| `GET /auth/admin/users/{user_id}/projects` | user management permission |

Audit events: `project.member_changed`, `project.mfa_changed`.

**Not covered.** Only instance administrators manage members; a project's own administrator role does not yet let someone manage that project's people. Open sign-up creates people who belong to no project until they are added.
