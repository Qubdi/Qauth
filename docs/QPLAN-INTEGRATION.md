<!-- SPDX-License-Identifier: Apache-2.0 -->
# Adopting qauth in QPlan: fit assessment and plan

Written after reading QPlan's `backend/app/modules/identity`, `core/security.py`, `core/policies.yaml` and the frontend's auth client. Nothing in QPlan was changed. This is plan step S21, which is **blocked on the prerequisites in section 3**.

## 1. What already fits

| Area | QPlan today | qauth | Result |
|---|---|---|---|
| Password hashes | argon2-cffi `PasswordHasher()` (argon2id) | same library and defaults | Hashes copy over unchanged; nobody has to reset a password |
| Access tokens | EdDSA JWT with `kid`, rotating key ring | EdDSA JWT with `kid`, rotating key store | Same model; QPlan's keys can be re-created, old tokens simply expire (10 min) |
| Refresh tokens | opaque, SHA-256 of the whole token, rotation, reuse detection, grace window (`grace_uses`) | opaque, SHA-256 of the whole token, rotation, reuse detection, grace window | Same scheme: existing refresh tokens can be migrated so nobody is signed out |
| CSRF | double-submit cookie `qp_csrf` + `X-CSRF-Token` | double-submit cookie + `X-CSRF-Token` | Same pattern, different cookie names |
| Login throttling | per account and address, Redis | per account and address, Postgres or Redis | qauth adds the account ceiling, known-address exemption, MFA counter |
| Redis | already used (arq, rate limits) | optional | Compatible |
| Postgres RLS | workspace isolation via a session GUC | not used by qauth | Unaffected: `qauth_*` tables are not workspace data |
| User ids | UUID primary key on `users`, referenced by many foreign keys | UUID ids | Keep QPlan's `users` table as the profile table and use the **same UUIDs** in `qauth_users`, so no foreign key changes |

## 2. What differs or is missing

| # | Gap | Detail |
|---|---|---|
| G1 | **Email verification and password reset** | QPlan has `/auth/verify-email`, `/auth/forgot-password`, `/auth/reset-password`, `email_verified_at` and `auth_require_verified=True`. qauth v1 has none of this (plan items N1 and N2) |
| G2 | **Open registration** | QPlan lets anyone register (`POST /auth/register`, 202, then verify). qauth only supports `invite_only` and `closed`. Switching QPlan would change the product |
| G3 | **API token format** | QPlan: `qp_<8 hex>_<secret>`, SHA-256 of the **whole** token, scopes like `issues:read`, bound to a workspace. qauth: `q_<prefix>_<secret>`, SHA-256 of the **secret part**, scopes are registered permission names. Existing tokens cannot be converted because their secrets are not stored |
| G4 | **Routes and response shapes** | QPlan serves `/api/v1/auth/*` and `/api/v1/users/me/*`, refresh cookie path `/api/v1/auth`, cookie `qp_csrf`. qauth serves `/auth/*`, cookie path `/`, `__Host-` names, different JSON field names. The QPlan frontend (`features/auth/session.ts`, `api/client.ts`) and its tests assume QPlan's shapes |
| G5 | **Authorization model** | QPlan's `policies.yaml` has 40+ actions with conditional predicates (guest sees only joined projects, members edit only as project admin, reporter-only delete) over `workspace_members` and `project_members`. qauth's RBAC is role to permission by scope, with no resource predicates |
| G6 | **Workspace invitations** | QPlan invites an email to a workspace and the person accepts while signed in. qauth invitations are redeemed at registration. Both are needed |
| G7 | **Profile fields** | `avatar_url`, `locale`, `timezone` have no place in `qauth_users` (they stay in QPlan's own table) |
| G8 | **MFA, step-up, audit, admin API** | QPlan has none. This is the main reason to adopt qauth |
| G9 | **Tests** | QPlan has a large unit, integration and browser e2e suite built around its own endpoints |

## 3. Prerequisites (build these first)

1. **Email flows in qauth (N1, N2):** verification, reset, the mailer interface, outbox and the "disabled" mode. Closes G1.
2. **A `signup_mode="open"`** (with optional required verification), off by default, so QPlan can keep open registration if the product owner wants it. Closes G2. If QPlan moves to invite-only instead, that is a product decision to make explicitly.
3. **API token compatibility:** either accept a configurable second token format (`qp_...`, hash of the whole token) for **new** QPlan tokens issued through qauth, with a mapping from QPlan's coarse scopes (`issues:read`) to permission names, or announce a one-time re-issue of tokens. Closes G3.
4. **A compatibility router in QPlan** (not in qauth) that exposes `/api/v1/auth/*` and `/api/v1/users/me/*` with QPlan's current JSON shapes and cookie names, implemented by calling the qauth services. This lets the frontend and its tests stay untouched. Closes G4.

## 4. Recommended phases

**Phase A: identity only, authorization untouched** (low risk, high value)

- qauth owns authentication: users, passwords, sessions, MFA, step-up, API tokens, audit, admin user management.
- QPlan keeps `workspace_members`, `project_members` and its `PolicyEngine` exactly as they are.
- QPlan's `Principal`/current-user dependency is replaced by `kit.Principal`, and it passes the user id to the existing policy engine.
- Migration: copy `users` rows (id, email, `password_hash`, `is_active` to `status`, `email_verified_at` to `email_verified`, `last_login_at`) into `qauth_users`; optionally copy live refresh tokens into `qauth_sessions` + `qauth_refresh_tokens`.
- MFA is available to everyone; admins (workspace owners and admins) get the mandatory-MFA policy with its grace period.

**Phase B: instance administration**

- Use qauth's admin API and audit export for user management and security events. Keep workspace membership in QPlan.

**Phase C: roles (optional, later)**

- Move the role names (`owner`, `admin`, `member`, `guest`) to qauth role assignments at workspace scope and keep the resource predicates in QPlan. Only worth doing if a second product (QDoc) needs shared roles.

## 5. Acceptance for the switch

- QPlan's existing unit, integration and browser e2e suites pass unchanged (Chrome, Firefox, WebKit).
- A user who was signed in before the migration is still signed in after it (refresh tokens migrated), or is told clearly to sign in again.
- Migration is rehearsed on a copy of production data and can be rolled back (the old tables stay until the next release).
- Threat model section 4 is reviewed against QPlan's deployment.

## 6. Order of work

```
v1.1  email flows (N1, N2) ──┐
      signup_mode "open"    ─┼─> QPlan compatibility router ─> Phase A on a branch ─> e2e green ─> migrate
      token compatibility   ─┘
```

QDoc (being rewritten in Python) should adopt qauth from its first commit and can skip all of this.
