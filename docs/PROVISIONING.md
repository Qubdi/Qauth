<!-- SPDX-License-Identifier: Apache-2.0 -->
# Bringing people in at scale

Two ways, for two sizes of company. Both work for QAuth's own people and for each app or group, and both work the same whether an app uses the redirect (OpenID Connect) or its own screens (REST).

| You have | Use |
|---|---|
| A list of people (a spreadsheet, an export) | **Bulk invite**: paste addresses or load a CSV |
| A company directory (Microsoft Entra ID, Okta, Google Workspace...) | **Directory sync (SCIM)**: the directory creates, updates and turns off people by itself |

## Bulk invite

On the Invitations page (QAuth's own people) or an app's Invitations tab, "Invite many people": paste one address per line, or load a CSV with an `email` column (without a header row the first column is used). Up to 500 addresses at a time.

Each address gets its own single-use link, tied to that address, valid for the days you choose (7 by default). Tick "Send each link by email" to mail them (through the app's own email choice, as for a single invitation); otherwise the links are shown once and can be downloaded as a CSV (`email,link`) to send yourself.

Rows that cannot be invited are reported, and the rest go ahead:

| Reason | Meaning |
|---|---|
| `invalid_email` | Not an email address |
| `duplicate_in_list` | The address is listed twice |
| `already_has_account` | Already has an account among these people |
| `already_invited` | A live invitation for this address and place exists |

Administrators are not made this way; invite them one at a time (an administrator invitation asks you to confirm it is you).

```
POST /auth/invitations/bulk                          QAuth's own people  (invitation.manage)
POST /auth/admin/projects/{client_id}/invitations/bulk   an app or group (its administrators)
{ "csv": "email\nann@example.com\n", "emails": ["bo@example.com"], "ttl_days": 7, "send_email": false }
-> { "invited": 2, "skipped": 0, "failed": 0, "results": [ { "email", "status", "reason", "id", "token" } ] }
```

`token` is present only when the link was not emailed, and only in this answer. Too many addresses answers `422 too_many_rows`.

## Directory sync (SCIM 2.0)

A directory keeps one set of people in step (QAuth's own people, a group, or an app's own people): it creates people, changes their names, turns them off and on, and removes them. QAuth implements the `User` resource of SCIM 2.0 (RFC 7643 and 7644).

### Set it up

1. Open Single sign-on (QAuth's own people: Settings, Single sign-on; an app or group: its Sign-in settings) and find "Directory sync (SCIM)". Create a key and name it after the directory. Copy the **tenant URL** and the **secret token**; the token is shown once. Each set of people can hold five keys, so one can be replaced without a gap.
2. In the directory, add a provisioning connection: tenant URL `https://<your host>/auth/scim/v2`, authentication "bearer token" with the secret.
3. Choose who is synced and start it.

Who makes the key: for QAuth's own people, an administrator of QAuth (after confirming it is them). For an app's or group's people, that app's or group's own administrators; QAuth's administrators cannot, because a directory decides who has an account there.

### What it does

| Directory does | QAuth does |
|---|---|
| `POST /Users` with `userName` (the email) | Creates the person among the people the key was made for. No password: they sign in through single sign-on, or set one with "Forgot password". `409` if the address is already there |
| `GET /Users?filter=userName eq "ann@example.com"`, `?startIndex=&count=` | Finds or lists those people (up to 100 a page). Only `eq` on `userName`, `emails.value` or `id` is supported |
| `PATCH` / `PUT /Users/{id}` with `active`, `displayName` or `name` | Updates the name; `active: false` disables the account and ends its sessions, `true` enables it again |
| `DELETE /Users/{id}` | Erases the account (its audit trail stays, anonymised) |

Things to know:

- A key reaches only the people it was made for. Anyone else looks as if they do not exist (`404`).
- **QAuth's own administrators are never changed by a directory** (`403`), and a directory cannot make one. This keeps a mistake or a stolen key from locking everyone out.
- `userName` is the email and cannot be changed (`400 mutability`). Groups, roles, passwords and `externalId` are not supported; roles stay in QAuth.
- Apps in a group share the group's people, so deactivating a person through the group's key turns them off for every app in the group.
- Every change appears in the activity log as done by the directory key (`actor_type` `scim`), and apps registered for people events are told as for any other change.
- Wrong keys are throttled per address, like API tokens. Revoking a key stops it at once.
- Errors use the SCIM shape (`schemas`, `status`, `scimType`, `detail`).

### Managing keys by API

```
GET    /auth/admin/scim-tokens                         QAuth's own people
POST   /auth/admin/scim-tokens        {"name": "Entra"}  -> { "id", "token", "base_url", ... } (token shown once)
DELETE /auth/admin/scim-tokens/{id}
GET|POST /auth/admin/projects/{client_id}/scim-tokens  an app's or group's people
DELETE   /auth/admin/projects/{client_id}/scim-tokens/{id}
```

New migration `0015_scim_tokens`. Not included yet: groups and roles, bulk operations, sorting, ETags, and `externalId`.

## Create accounts on first sign-in

A single sign-on provider normally signs in only people who already have an account or an invitation. Turn on "Create an account the first time someone from these domains signs in" on the provider (when adding it, or later with "Create accounts on first sign-in" on its card) and a person from one of its domains gets an account at their first sign-in, with nothing to prepare.

It is deliberately narrow, like open sign-up:

- The provider must list **email domains**. It cannot be turned on for "anyone the provider vouches for", and emptying the list while it is on is refused (`422 auto_create_needs_domains`).
- For an app's or group's provider, only **proved domains** count (see the domains section of `docs/APPS.md`): a domain listed but not yet proved creates nobody.
- The provider must say the address is **verified** (`email_verified: true` in the ID token). Some providers, Microsoft Entra ID among them, leave it out by default; then nobody is created and the person is told they need an invitation. Ask the provider to send the claim, or use SCIM.
- The person has no password, no role and no administrator rights. They join all the apps of their group (or their own app), like someone who signed up themselves. An existing account with the same address is linked (as before), never duplicated, and administrators are still never linked or created by a provider alone.
- Each account is logged as `user.registered` with `source: sso`, and apps registered for people events are told as usual.

```
POST|PATCH /auth/admin/sso-providers[/{slug}]                          { "auto_create": true, "allowed_domains": ["acme.com"] }
POST|PATCH /auth/admin/projects/{client_id}/sso-providers[/{slug}]     the same for an app's or group's people
```

New migration `0016_sso_auto_create`.
