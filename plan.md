# Plan: user pools (realms), groups and standalone apps

Status key: `[ ]` todo, `[~]` in progress, `[x]` done. Update this file with every change.

## Decisions (from the owner)

1. Testing phase: no data migration. A fresh database is fine. Schema still ships as an Alembic revision.
2. Instance (QAuth) admins must **not read** the users of apps or groups. The only break-glass actions are
   **reset a password** and **invite the first admin of a pool**. Both are audited.
3. An app can move between a group and standalone only while its pool has **no users**.
4. The same email in two pools is allowed: separate accounts.
5. Work in three steps, each ending with tests green and the owner's approval.

## Model

- **Realm** = one pool of users. Kinds: `instance` (QAuth's own admins, a fixed id, no row), `group`
  (several apps share it), `standalone` (exactly one app, created with the app).
- `User.realm_id`; email is unique **per realm**.
- `OidcClient.realm_id`: the pool its people live in. Creating an app makes a standalone realm unless a group is given.
- A realm holds the **password rules** (a full, editable set; new realms copy the instance values).
- `Principal.is_admin` means *instance admin* and is true only for instance-realm users.
  Instance admins keep settings access to apps, but not people, invitations or activity of an app's pool.

## Step 1 - data model and isolation  `[x]`

- [x] `Realm` table, `User.realm_id`, `OidcClient.realm_id`, per-realm unique email, Alembic 0004
- [x] `RealmService`: create group, create standalone for an app, move app (only when empty), delete empty realm
- [x] Sign-in is realm-scoped: `login`, forgot/reset, register, create user take a realm; HTTP takes `client_id`
- [x] Only instance-realm users can be admins / hold instance-scope roles (`Principal.is_admin` rule)
- [x] OIDC authorize and token: the signed-in user's realm must equal the app's realm
- [x] Project people / invitations / member add / introspection are limited to the app's realm
- [x] Admin users list and reports show the instance realm only
- [x] Break-glass: instance admin can invite the first admin of a pool and reset a password (audited), nothing else
- [x] SSO is instance-realm only: an app's sign-in page lists no providers and its settings page says so (the stored per-app SSO choice is ignored by the UI; per-pool providers are a future step)
- [x] Tests: isolation (cross-realm login, lookup, membership, tokens), same email twice, move rule
- [x] Docs + changelog
- [x] Postgres + Redis run (`scripts/test-services.sh`): 1255 passed, 8 skipped, after all three steps. It found one real bug (an app was inserted before its pool, a foreign-key error on Postgres only), fixed in `create_client`. Migrations 0004 and 0005 also ran on the live Postgres with data.

## Step 2 - admin UI and API  `[x]` (browser check by the owner pending)

- [x] Groups: list, create, rename, delete (empty only), assign apps (Apps page, `GET/POST/PATCH/DELETE /admin/realms`)
- [x] Create app as standalone or into a group; move rule shown in the UI (`realm_id` on create, `PUT /admin/projects/{id}/realm`)
- [x] Per pool: first-admin invitation, reset password, user count (a number only, no names) (app page, "Its people" card)
- [x] Pool admins (users of the realm with a role) manage that pool's people (covered by `test_break_glass_...`)

## Step 3 - password rules per realm  `[x]` (browser check by the owner pending)

- [x] Rules stored on the realm (`qauth_realms.password_rules`, migration 0005); new realm copies the instance values; every rule editable (looser or stricter)
- [x] Removed "strictest of all projects wins", the per-project `policy["password"]` and the locked checkboxes
- [x] Applied by the person's realm (change, reset, admin reset, invitation, sign-in age/history); instance rules apply to QAuth's own pool only
- [x] Card on the app page (a group's apps share it); hints follow `password_rules` from `/auth/config?client_id=` and `/auth/me`
- [x] Tests (`tests/test_project_passwords.py`, 10), docs, changelog

## Step 4 - audit log and signing keys per pool  `[x]` (browser check by the owner pending)

- [x] `AuditLog.realm_id` (migration 0006); `Actor.realm_id` and `write(realm_id=)`; failures and system events name their pool explicitly
- [x] QAuth's audit page, export, reports and log delivery show QAuth's own pool only; an app's activity page shows its pool plus the break-glass actions about it
- [x] `SigningKey.realm_id` (migration 0006): one active key per pool, made on first use; tokens carry `rlm` and are refused when key and pool disagree
- [x] Per-pool key sets (`GET /auth/jwks/{realm_id}`) and issuers (`/auth/oidc/realms/{realm_id}` with its own discovery); the Connection tab shows them; `rotate-keys`/`retire-keys` cover every pool
- [x] Tests: `tests/test_realm_keys_audit.py` (8); docs and changelog
- [x] Postgres + Redis run: 1271 passed, 8 skipped

## Step 5 - QAuth's own password rules from `.env` and the settings page  `[x]`

- [x] `QAUTH_PASSWORD_*` listed in `.env.example` (and the local `.env`)
- [x] Saved override (`instance_settings` row `password_rules`) over the `.env` values: `RealmService.instance_rules/set_instance_rules/reset_instance_rules`; new pools copy it, existing pools keep theirs
- [x] `GET/PUT/DELETE /admin/password-rules` (instance admin + step-up; reset to `.env`); settings page "Password rules"
- [x] Tests (5 added in `tests/test_project_passwords.py`), docs, changelog; 722 pass on SQLite
- [x] Postgres + Redis run: 1281 passed, 8 skipped

## Step 6 - end-to-end tests, TypeScript client, docs  `[x]`

- [x] Playwright suite moved to the pool model and extended: first administrator from the sign-in page, first administrator of an app by invitation, isolation, lost-password reset, groups and the move rule, QAuth's password rules; 22 pass (`bash test.sh e2e`)
- [x] TypeScript client: `rlm` claim, `jwksUrlFor`, `realmId` option (47 tests pass), README
- [x] UI: QAuth administrators no longer get People/Invitations/Activity/Reports/My two-step for an app (`same_pool`); readable messages for the new error codes
- [x] Sample passwords in `examples/app.py` and `docs/SERVER.md` meet the new rules; `docs/SERVER.md` describes the first-run form

## Known gaps (not in this plan unless the owner asks)

- Single sign-on providers are instance-wide: only the instance realm can use them.
- Open sign-up (`signup`) creates accounts in the instance realm only.
- A browser holds one session: signing in to another pool replaces the current one.

## Change log

- Step 4: audit rows and signing keys carry a pool (migration `0006`); per-pool JWKS and OIDC issuer/discovery; `Actor.realm_id`; readers (audit page, export, reports, log delivery) limited to QAuth's pool; UI Connection tab shows the pool's issuer and key set. 717 tests pass on SQLite.
- Step 1: `qauth_realms` table, `User.realm_id` (email unique per realm), `OidcClient.realm_id`; migration `0004_realms` (existing apps each get a standalone pool, existing people stay in QAuth's).
- Step 1: `src/qauth/realms.py` (`RealmService`: groups, standalone pools, move only when empty, delete empty group); `create_client(realm_id=)`; deleting a standalone app erases its pool and people, deleting a group's app keeps the group.
- Step 1: `login`, `forgot_password`, `register`, `create_user`, `get_by_email`, `list_users` take a realm; `POST /auth/login` and `/auth/forgot-password` take `client_id`; unknown app answers like a wrong password; the OIDC login redirect carries `client_id` and the UI signs in among that app's people.
- Step 1: `Principal.realm_id`; `is_admin` only for instance-pool users; OIDC authorize sends someone from another pool back to sign-in; `add_member` refuses other pools; the project list shows an app only to people of its pool.
- Step 1: admin routes: people/invitations/activity/reports of an app need a person of that pool (`pool_private` 403 for QAuth admins); `/admin/users*` only act on the caller's own pool (404 otherwise); impersonation likewise; break-glass `POST /admin/projects/{id}/first-admin` and `/reset-password` (instance admin, step-up, audited).
- Step 2: `GET/POST/PATCH/DELETE /admin/realms` (instance admins; counts only), `realm_id` on `POST /admin/oidc-clients`, `PUT /admin/projects/{id}/realm`, `realm` in the project view; Apps page: Groups card, "its people" choice and pool per app; app page: "Its people" card with move, first-admin invite and lost-password reset; register response carries `client_id` so an invited person signs in to the right pool; app sign-in page lists no SSO providers and `setup` is false for it.
- Fix: `create_client` flushes the new pool before the app (Postgres foreign key order).
- Step 3: `Realm.password_rules` + `RealmService.password_rules/set_password_rules` (a whole set, validated, audited); `projects.update(password=)` writes the app's pool; `/auth/me` returns the person's pool rules; old per-project add-only rules removed.
- Step 1: tests: `tests/test_realms.py` (11), helpers `group_id`/`pool_user` in `tests/http_helpers.py`; older OIDC/project/isolation tests moved to the pool model. Suite: 709 passed on SQLite after step 2 (15 tests in `tests/test_realms.py`).
