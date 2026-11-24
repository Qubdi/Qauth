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
- *Email* is applied to messages that belong to a project: an invitation created with `project` (and `send_email`) is queued with that project and leaves through the choice made for it. `off` queues nothing and the link is only shown. `own` uses the project's own SMTP settings (port 25, 465, 587 or 2525, and a public address unless `allow_private_smtp` is on; the test shows no server answer), which must have delivered a real test message first (`smtp_not_tested` otherwise). Messages that are not about a project (password resets, security alerts) use the instance mail server.

**What it does not do.** The administration console of this server keeps its own rules (`mfa_admins_required`). Accounts live on the server, but access does not: see *Membership* below. For products that must share no accounts at all, run separate instances, which is the default for embedded use.

**Interface.** Under Connections, Apps lists each project; **Open** takes you inside it (see *Inside a project* below). Deleting an app deletes its own SMTP settings. Every change is written to the security log as `project.policy_changed`.

| Method and path | Needs |
|---|---|
| `GET`/`PUT /auth/admin/app-defaults` | settings permission (step-up to change) |
| `GET`/`PATCH /auth/admin/projects/{client_id}` | same; body `{"mfa", "sso": {"mode", "providers"}, "email"}` |
| `PUT /auth/admin/projects/{client_id}/email`, `POST .../email/test` | same; the SMTP form is the same as the instance one |


## User pools: groups and standalone apps

QAuth keeps **separate pools of people**. Nothing is shared between pools unless you put apps in the same group.

| Pool | Who is in it | Apps |
|---|---|---|
| **QAuth itself** | QAuth's own administrators | none: it is not an app |
| **A group** (Admin → Groups) | everyone who signs in to any of the group's apps | several apps: one sign-in, the same people |
| **Standalone** | the people of one app | exactly one app (the default for a new app) |

- The same email in two pools is two separate accounts. A person of one pool cannot sign in to, be added to, be found by, or hold a token for an app of another pool.
- Sign-in is among **one pool's** people: `POST /auth/login` and `POST /auth/forgot-password` take an optional `client_id` (the app); without it they look in QAuth's own pool. An unknown `client_id` answers like a wrong password. The sign-in page the apps are sent to (`/login?client_id=...`) does this for you.
- **Administrators of QAuth can set an app up but cannot read its people.** They cannot list members, invitations, activity or reports (`403 pool_private`), and `/auth/admin/users*` only ever acts on QAuth's own people. Only `is_admin` accounts in QAuth's pool exist; nobody else can be made an instance administrator.
- **Break-glass, both audited and needing a fresh step-up** (instance administrator): `POST /auth/admin/projects/{client_id}/first-admin` with `{"email"}` invites the first administrator of an app's pool, who then manages the pool's people; `POST /auth/admin/projects/{client_id}/reset-password` with `{"email"}` sets a temporary password for a person who lost theirs. Nothing else about the people is visible.
- **One app may ask for more than its group.** Two-step verification and "who may open it" are the group's choices, shared by its apps. An app of a group can raise them for itself, never lower them: `extra_mfa` ("also require two-step for this app only") and `extra_members_only` ("only people added to this app") on `PATCH /auth/admin/projects/{client_id}`, kept on the app apart from the group's own choice, so the group's other apps are unaffected. Two-step is required if the group or the app asks; access is members-only if either does. They exist only for apps in a group (`422` for an app with its own people, whose choices are already its own). The view says what the group already asks (`group_asks_mfa`, `group_asks_members_only`) and what this app adds (`extra`); the app's Sign-in settings show a checkbox under the group's choice, disabled with a note when the group already asks.
- **Moving an app** into a group, out of one, or between groups is allowed only while the pool it leaves has **no people** (`409 realm_has_users`). A group can be deleted only when it has no apps and no people.
- **Deleting an app** that has its own pool erases that pool and its people. Deleting an app of a group leaves the group and its people.
- **Each pool signs with its own keys.** A pool's tokens are signed by that pool's key and carry `rlm` (the pool); QAuth refuses a token whose key and pool disagree. An app uses *its pool's* addresses, shown on its Connection tab: issuer `…/auth/oidc/realms/{realm_id}`, discovery `…/auth/oidc/realms/{realm_id}/.well-known/openid-configuration`, key set `…/auth/jwks/{realm_id}` (QAuth's own pool keeps `…/auth/oidc` and `…/auth/jwks`). An app that verifies tokens with another pool's key set rejects them. `qauth rotate-keys` rotates every pool's key together.
- **The audit log is per pool.** Every row names the pool it is about. QAuth's administrators read only QAuth's own rows (the audit page, exports, reports and log delivery), including the break-glass actions they took for an app; an app's activity page shows its pool's rows and those break-glass actions.
- **Limits to know about:**
  - Single sign-on providers sign in QAuth's own people only. An app's sign-in page lists none, and an SSO login cannot open an app.
  - Open sign-up creates accounts in QAuth's own pool only. The people of an app join by invitation.
  - A browser holds one session on QAuth's sign-in page, so signing in to another pool replaces the current login there (apps keep their own sessions).

## Membership: projects are independent

By default a person can open **only the projects they belong to**. Belonging to Shop gives no access to Docs.

- **Joining.** An administrator adds a person on the project's page (People), or invites them *for* the project (an invitation with `project` makes the new person a member when they register). A project can instead be set to `everyone`.
- **Refusal.** Someone who is not a member gets `access_denied` with `error_description=not_a_member` from `/auth/oidc/authorize`. Their other projects are unaffected.
- **No roles for apps.** QAuth says who a person is, not what they may do inside an app. Your app keeps its own roles and permissions, keyed on the person's `sub`. QAuth knows one thing besides membership: whether a person is an **administrator of the app** (a flag on their membership, `administrator` in the member list), who may manage the app's settings and people here. Someone can administer one app and be an ordinary member of another. Tokens never carry roles: there is no `roles` claim or scope (a client that still asks for the `roles` scope is not refused; the scope is ignored).
- **Leaving.** Removing a person takes their access, their administrator flag and their authenticator for it. Their account and other projects are untouched. Deleting a project removes its members and authenticators.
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
| `GET`/`POST /auth/admin/projects/{client_id}/members` | user management permission `qauth.user.manage` (step-up to add); body `{"email", "administrator"}` (`administrator` is optional); the answer (the member list) is the same whether or not the email has an account, so the call cannot be used to find out which addresses exist (nothing is added when there is no such account) |
| `DELETE /auth/admin/projects/{client_id}/members/{user_id}` and `.../mfa` | same |
| `GET /auth/admin/users/{user_id}/projects` | user management permission |

Audit events: `project.member_changed`, `project.mfa_changed`.

**Not covered.** Open sign-up creates people who belong to no project until they are added.


## Inside a project

The switcher at the top left ("QAuth ▾") moves between QAuth itself and your projects. **Outside a project, every screen applies to QAuth itself** (your account, people, roles, single sign-on, email, reports, the security log). **Inside a project (`/p/<client_id>/…`) the same kinds of screens apply to that project only.** Members see only their projects in the switcher; instance administrators see all of them.

| Screen | For | What it does |
|---|---|---|
| Overview | members | Whether you administer it, whether your authenticator is on, and (for administrators) the last 7 days |
| My two-step | members | Your authenticator and QR code for this project |
| People | project administrators | Who may open it, add or remove people, make or unmake administrators, reset a lost authenticator |
| Invitations | project administrators | Invite people to this project only (optionally as administrators) |
| Sign-in settings | project administrators | Access, two-step, single sign-on and email for this project |
| Activity, Reports | project administrators | This project's sign-ins and changes only |
| Connection | project administrators | Client ID, addresses, secret (a QAuth administrator rotates or deletes) |

**Project administrators.** A person with the administrator flag *in a project* manages that project from inside it, and nothing else: the project screens check the flag for that project (it stands for the settings, people, invitation and activity permissions), so they get `403` for any other project and for every QAuth-level screen. Only an administrator of the project can make another one (`PUT /auth/admin/projects/{client_id}/members/{user_id}/administrator` with `{"administrator": true|false}`, or `administrator` when adding a person or inviting one). Creating projects, rotating a secret and deleting a project stay with QAuth administrators. Changes need a fresh step-up, as at the QAuth level.

QAuth's own roles (owner, admin, custom roles) are for the people who run QAuth itself.

| Method and path | Needs, in the project |
|---|---|
| `GET /auth/projects` | signed in: your projects, with `can_manage` and `administrator` |
| `GET`/`PATCH /auth/admin/projects/{client_id}`, `PUT .../email`, `POST .../email/test` | `qauth.settings.manage` |
| `GET`/`POST /auth/admin/projects/{client_id}/members`, `DELETE .../members/{user_id}` and `.../mfa` | `qauth.user.manage` |
| `GET`/`POST /auth/admin/projects/{client_id}/invitations`, `DELETE .../invitations/{id}` | `qauth.invitation.manage` (at most 50 uses each; refused while sign-up is closed) |
| `GET /auth/admin/projects/{client_id}/reports`, `/audit` | `qauth.audit.read` |

When an app sends someone to set up or confirm its two-step, they land inside the project on **My two-step** (`/p/<client_id>/two-step`).


## Mail links that point to the app

The mail QAuth sends to an app's people (verify your address, reset your password, an invitation, confirm a new address) carries a link. By default it leads to QAuth's own pages (`/verify-email`, `/reset-password`, `/register`, `/confirm-email-change`). An app that built its own sign-in screens (the REST way, see [INTEGRATION.md](INTEGRATION.md)) says where those links should lead instead:

```
PUT /auth/admin/projects/{client_id}/mail-links    (the app's administrators; needs a fresh step-up)
{"verify": "https://app.example.com/verify-email?token={token}",
 "reset": "https://app.example.com/reset-password?token={token}",
 "invite": "https://app.example.com/join?invite={token}",
 "email_change": "https://app.example.com/confirm-email?token={token}"}
```

- Each template holds `{token}` exactly once, is `https` (or `http://localhost`), and must stay on an origin the app has registered (a redirect address or a post-logout address), so a link in QAuth's mail can never lead somewhere the app did not choose. The set is replaced as a whole; a kind left out or empty goes back to QAuth's page. The view (`GET /auth/admin/projects/{client_id}`) shows `mail_links`.
- The app's page takes the token from the link and calls the same API as QAuth's own page: `POST /auth/verify-email`, `/auth/reset-password`, `/auth/register` (with the invitation `token`) and `/auth/confirm-email-change`.
- Which app: an invitation uses the app it was made for, a reset the app the person asked from (`client_id` on `POST /auth/forgot-password`), and the other mail the oldest app of the person's pool that has a link for it. People of QAuth itself, and apps without a template, keep QAuth's pages. New migration `0013_app_mail_links`.

## Allowed origins (calling the API from a browser)

Until now nothing answered CORS, so a web page on another address could not call QAuth. An app whose sign-in screens are such a page lists its origins:

```
PUT /auth/admin/projects/{client_id}/origins    (the app's administrators; fresh step-up)
{"origins": ["https://app.example.com", "http://localhost:3000"]}
```

- An origin is scheme and host (and port) only: `https`, or `http` for `localhost`. No path, no wildcard. At most 20 per app.
- A browser request from a listed origin (of any enabled app) gets `Access-Control-Allow-Origin` for exactly that origin, `Vary: Origin`, and a preflight (`OPTIONS`) is answered for the methods and the headers `Authorization`, `Content-Type`. Any other origin gets no CORS headers (a preflight from it is `403 origin_not_allowed`), so its page cannot read the answers.
- **Never a wildcard and never credentials**: cookies do not cross origins here. Such a page keeps its tokens itself: the deployment returns the refresh token in the body (`QAUTH_REFRESH_IN_BODY=true`), and the page sends the access token as `Authorization: Bearer`. QAuth's own pages (same origin) and requests without `Origin` (servers, curl) are untouched.
- Only under the API prefix (`/auth`). A change shows in every process within about ten seconds. A turned-off app's origins stop counting. Passkeys still work only on QAuth's own address (see the todo on the two ways to integrate). New migration `0014_app_allowed_origins`; embedding products add `qauth.fastapi.cors.OriginsMiddleware` themselves (the server does).

## Domain ownership

A group's or app's administrator can list company email domains (`acme.com`) for self sign-up and as the domains a single sign-on provider accepts. Nothing proves they own the domain, so a domain rule only counts for **verified** domains:

1. Every listed domain is shown under the app's Sign-in settings as "not verified", with a TXT record to publish: name `_qauth-challenge.<domain>`, value `qauth-verification=<token>` (`GET /auth/admin/projects/{client_id}/domains`).
2. Publish it and press "Check now" (`POST /auth/admin/projects/{client_id}/domains/{domain}/verify`, needs a fresh step-up). `409 domain_not_verified` means the record was not found yet; `503 dns_unavailable` means the lookup itself failed.
3. A rule lists domains but accepts only the verified ones; unverified ones are kept and do nothing. A list with no verified domain accepts nobody (it never falls back to "anyone"). Leaving the list empty is the same as before: no domain restriction.
4. Verified domains are looked at again every `domain_recheck_hours` (default 24; the server does this every hour, or run `qauth recheck-domains`). When the record is gone the domain becomes "not verified" and the pool's log gets `domain.unverified`. A lookup that fails changes nothing. Verifying writes `domain.verified`.

Only the pool's own administrators see or verify domains (not QAuth's), because the domains decide who may join the pool. DNS is asked with the system's resolvers, or `dns_servers`. QAuth's own pool is not affected. New migration `0011_pool_domains`; domains already listed start as "not verified", so after upgrading, verify them or sign-up by domain stops working until you do.
