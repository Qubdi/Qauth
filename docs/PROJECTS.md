<!-- SPDX-License-Identifier: Apache-2.0 -->
# Apps and per-app choices

When several applications sign people in through one qauth server (see [FEDERATION.md](FEDERATION.md)), each registered application is a **project**. Nothing is forced on a project: two-step verification, single sign-on and email each either **follow the instance** (the default) or are **decided for that project alone**.

| Choice | Values | What it controls |
|---|---|---|
| Two-step verification (2FA) | `inherit`, `required`, `off` | Whether a person must have two-step verification set up before the project lets them in |
| Single sign-on | `inherit`, `selected` (with a list of provider slugs), `none` | Which single sign-on providers can sign people in to that project, and which buttons its sign-in page shows |
| Email | `inherit`, `own`, `off` | The instance mail server, the project's own SMTP server, or no email for that project |

**Instance default.** The default for two-step verification (`required` or `off`, initially `off`) is saved with `PUT /auth/admin/app-defaults`. A project set to `inherit` follows it.

**Where it is enforced.**

- *Two-step verification and single sign-on* are checked when the project asks qauth to sign someone in (`/auth/oidc/authorize`). Someone without two-step is sent to the two-step page and can continue to the app once it is on (an app that asked with `prompt=none` gets `access_denied` / `two_step_required`). Required two-step means the session proved two factors (assurance level 2, see [ASSURANCE.md](ASSURANCE.md)): someone who has it set up but signed in with single sign-on is asked to confirm their second step first (`aal2_required`). A session that began with a provider the project does not accept gets `access_denied` / `sign_in_method_not_allowed`. Password sign-ins are never refused by the single sign-on choice.
- *The sign-in page* asks `GET /auth/config?client_id=...` and shows only that project's providers.
- *Email* is applied to messages that belong to a project: an invitation created with `project` (and `send_email`) is queued with that project and leaves through the choice made for it. `off` queues nothing and the link is only shown. `own` uses the project's own SMTP settings, which must have delivered a real test message first (`smtp_not_tested` otherwise). Messages that are not about a project (password resets, security alerts) use the instance mail server.

**What it does not do.** The administration console of this server keeps its own rules (`mfa_admins_required`). Users are shared by every project on the same server; if two products must never share people, run separate instances, which is the default for embedded use.

**Interface.** Under Connections, Apps lists each app; its Settings page has the three choices. Deleting an app deletes its own SMTP settings. Every change is written to the security log as `project.policy_changed`.

| Method and path | Needs |
|---|---|
| `GET`/`PUT /auth/admin/app-defaults` | settings permission (step-up to change) |
| `GET`/`PATCH /auth/admin/projects/{client_id}` | same; body `{"mfa", "sso": {"mode", "providers"}, "email"}` |
| `PUT /auth/admin/projects/{client_id}/email`, `POST .../email/test` | same; the SMTP form is the same as the instance one |
