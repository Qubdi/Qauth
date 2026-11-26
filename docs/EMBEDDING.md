<!-- SPDX-License-Identifier: Apache-2.0 -->
# Using the Python code inside an app (not a supported way)

> **QAuth is shipped as a server** ([SERVER.md](SERVER.md)), not as a library. The `qauth` package is not published to PyPI and its Python API carries no stability promise: it can change in any release. This page describes mounting it inside a FastAPI app anyway, for contributors and for the day someone needs it. It matches [`examples/app.py`](../examples/app.py), whose test keeps these steps working. To use QAuth from an app, run the server and connect with [OpenID Connect](FEDERATION.md) or the [REST API](OWN-SCREENS.md).

## 1. Install

From a checkout of this repository (nothing is published):

```bash
pip install -e ".[fastapi,postgres]"        # add ,redis for the optional Redis layer
```

Python 3.12 or newer. qauth is tested on 3.12 and 3.15.

## 2. Create the `Qauth` object once

```python
q = Qauth(QauthConfig(secret_key=os.environ["QAUTH_SECRET_KEY"], product="myapp"))
```

`secret_key` is the one value you must protect (see [CONFIGURATION.md](CONFIGURATION.md)). Settings you will likely change: `setup_token`, `trusted_proxies`, `mfa_required_roles`, `max_sessions`.

## 3. Use the right database session

qauth commits inside its operations, so the session must be created with `expire_on_commit=False`. The easy way:

```python
from qauth.fastapi import session_dependency
get_session = session_dependency(engine)        # a FastAPI dependency yielding AsyncSession
```

If you pass a session of your own that expires on commit, qauth refuses with a clear message instead of failing later in a confusing way. Share the same `engine` with your app if you like; the tables are all prefixed `qauth_`.

## 4. Declare permissions and roles

Permissions are names `product.resource.action`. Roles are bundles of permissions, shared across apps (`owner`, `admin`, `member`, `viewer` exist already; add your own).

```python
q.registry.register("myapp", {
    "myapp.note.read": "Read notes",
    "myapp.note.create": "Create notes",
    "myapp.note.delete": "Delete notes",
})
q.registry.set_role("viewer", ["myapp.note.read"])
q.registry.set_role("member", ["myapp.note.read", "myapp.note.create"])
q.registry.set_role("admin",  ["myapp.*"])              # patterns: "*", "myapp.*", "myapp.note.*"
```

`set_role` adds, so each app contributes its part of a shared role. A permission or role name with a typo raises immediately.

Built-in permissions (granted to `admin` as `qauth.*`, and to everyone by being an instance admin): `qauth.user.manage`, `qauth.invitation.manage`, `qauth.role.manage`, `qauth.audit.read`, `qauth.apitoken.manage`.

### Scopes

A role is assigned at a scope: the whole instance, or one resource.

```python
Scope("workspace", "w1")             # a workspace
Scope("project", "p9")               # a project inside it
```

A workspace role covers its apps when you name the parent: `kit.require("myapp.note.read", scope=project_scope, parents=lambda r: [Scope("workspace", workspace_of(r))])`. An instance-level role applies everywhere. Role changes take effect on the very next request, because permissions are read from the database on every check.

## 5. Mount the router

```python
kit = AuthKit(q, get_session)           # cookie_secure=True by default
app = FastAPI(lifespan=lifespan)        # lifespan runs: await migrate(engine)
kit.install(app)                        # /auth/* and the error handlers
```

Create or upgrade the tables at deploy time with `qauth migrate` or `await migrate(engine)`.

## 6. Protect your routes

```python
@app.get("/me")
async def me(principal: kit.Principal): ...               # signed in (person or API token)

def workspace(request): return Scope("workspace", request.path_params["wid"])

@app.delete("/w/{wid}/notes/{nid}")
async def remove(
    principal: Annotated[Principal, Depends(kit.require("myapp.note.delete", scope=workspace))],
    fresh: Annotated[Principal, Depends(kit.require_step_up())],       # optional: recent password + MFA
): ...
```

- `kit.Principal` rejects callers who still owe MFA enrollment or a password change (`403 mfa_enrollment_required`, `403 must_change_password`), so a restricted account cannot reach your data.
- `kit.require(...)` returns the `Principal` and raises `403 forbidden` otherwise. `scope` and `parents` can be fixed values or functions of the request.
- `kit.require_aal(2)` demands a session that proved two factors, not just one with two-step set up (`403 aal2_required` or `403 mfa_enrollment_required`). See [ASSURANCE.md](ASSURANCE.md).
- `kit.require_step_up(max_age=60)` demands a step-up newer than `max_age` seconds. API tokens can never step up, so they cannot do those actions.
- Inside a handler, use the services directly when you need more than a yes or no: `await q.rbac.can(session, principal, "myapp.note.read", scope)`, `await q.rbac.assign(...)`.

`Principal` has `.kind` (`"user"` or `"token"`), `.user_id`, `.email`, `.is_admin`, `.display_name`.

## 7. The browser sign-in flow

```text
POST /auth/login {email, password}
  200 {"status":"ok","access_token":...,"expires_in":600}      + refresh and CSRF cookies
  200 {"status":"mfa_required","mfa_ticket":...}               -> POST /auth/mfa/verify {ticket, code}
```

Keep the access token in memory and send `Authorization: Bearer <token>`. When it expires (`401`, or before), refresh with the cookie:

```js
async function refresh() {
  const csrf = document.cookie.split("; ").find(c => c.startsWith("__Host-qauth_csrf="))?.split("=")[1];
  const r = await fetch("/auth/refresh", {method: "POST", credentials: "include", headers: {"X-CSRF-Token": csrf}});
  return r.ok ? (await r.json()).access_token : null;     // null: send the person to sign in
}
```

On plain-http development servers the cookie names have no `__Host-` prefix (`cookie_secure=False`).

Non-browser clients (CLIs, mobile) can create `AuthKit(..., refresh_in_body=True)` and keep the refresh token themselves (send your app's `client_id` with the sign-in request, or no token is returned in the body), or simply use API tokens.

### Useful endpoints

| Endpoint | Use |
|---|---|
| `GET /auth/config` | What the sign-in page should show (signup mode, MFA policy) |
| `GET /auth/me` | Who am I, my roles, whether step-up is fresh |
| `GET/DELETE /auth/sessions` | "Where am I signed in", sign out a device |
| `POST /auth/change-password`, `/auth/step-up` | Account pages |
| `POST /auth/mfa/enroll`, `/confirm`, `/disable`, `/recovery-codes` | MFA setup |
| `GET /auth/me/history` | My own sign-in history |
| `GET/POST/DELETE /auth/invitations` | Invite people (needs `qauth.invitation.manage`) |
| `GET/POST/DELETE /auth/api-tokens` | My API tokens |
| `/auth/admin/users`, `/auth/admin/audit`, `/auth/admin/roles/assignments` | Administration |
| `GET /auth/jwks` | Public keys, for services that verify access tokens themselves |

The OpenAPI schema is not served publicly (`/openapi.json` is off); generate it from the app with `app.openapi()`.

## 8. First administrator

Either `qauth create-admin --email you@example.com` (prompts for a password), or `POST /auth/bootstrap`, which works exactly once (while there are no users) and needs `setup_token` (without one it is refused unless `allow_open_bootstrap` is on). After that, registration is only possible with an invitation.

## 9. Events

React to what happens without polling:

```python
@q.events.on("session.revoked")        # session_ids, user_id, reason
async def release_locks(session_ids, user_id, reason): ...

@q.events.on("user.disabled")          # user_id
@q.events.on("role.changed")           # user_id, role, scope_type, scope_id, action
```

A handler that raises is logged and skipped; it can never break the action.

## 10. Redis (optional)

```python
QauthConfig(..., redis_url="redis://localhost:6379/0")
```

Redis takes over counters, one-time marks and a revocation cache. Postgres stays the source of truth, so Redis needs no backup. If Redis is down, qauth falls back to Postgres for the same work, and a revoked session is never allowed because of a stale cache. Without `redis_url` nothing changes except that every request reads the session from Postgres.

## 11. Maintenance

Run `qauth maintenance` daily (cron, a Kubernetes CronJob, ...). It removes audit rows past `audit_retention_days`, expired one-time marks, expired refresh tokens, idle throttle counters and stale known addresses. It never touches accounts.

Rotate signing keys now and then: `qauth rotate-keys`. New tokens use the new key at once and tokens signed with the old key keep working. After the old tokens have expired (access tokens live `access_ttl`, 10 minutes by default, so a few minutes is plenty), run `qauth retire-keys` to remove the inactive keys. Sessions and refresh tokens are not signed, so rotation never signs anyone out. (`qauth rotate-keys --retire-old` does both at once; any access token still alive then stops working and a browser simply refreshes with its cookie.)

## 11a. Email, single sign-on, security keys and the rest

Each of these is optional and off until set up. Details per setting are in [CONFIGURATION.md](CONFIGURATION.md).

- **Email** (verification, forgotten password, change of address, security alerts): set `public_url`, then an admin saves SMTP settings and sends a test (`PUT /auth/admin/email`, `POST /auth/admin/email/test`). Email turns on only after the test succeeds. Messages are queued; run `qauth send-outbox` every minute. Without email, admins reset passwords with `POST /auth/admin/users/{id}/temporary-password` or `/reset-link`. Your frontend needs pages at `/verify-email`, `/reset-password` and `/confirm-email-change` that read `?token=` and call the matching `POST /auth/...` endpoint, and `/register?invite=...`.
- **Single sign-on (OpenID Connect)**: an admin adds a provider (`POST /auth/admin/sso-providers`) with its issuer, client id and secret, and registers `https://<public_url>/auth/sso/<slug>/callback` at the provider. The sign-in page links to `/auth/sso/<slug>/login` (add `?invite=<token>` for a new person, `?next=/path` to return somewhere). After the redirect back, the browser holds the refresh cookie; call `/auth/refresh` for an access token. Back-channel logout: give the provider `https://<public_url>/auth/sso/<slug>/backchannel-logout`. qauth stays invite-only: a login works for a linked identity, an existing account whose email the provider verifies, or while redeeming an invitation. SSO-only accounts have no password and the provider owns their second factor; for step-up they re-authenticate at the provider (`POST /auth/sso/<slug>/step-up`). To go SSO-only, `PUT /auth/admin/password-login {"enabled": false}`; `qauth enable-password-login` turns it back on.
- **Security keys and passkeys** (WebAuthn, as a second factor): needs `public_url` (or the three `webauthn_*` settings). `POST /auth/webauthn/register-options` (needs a fresh step-up) gives options for `navigator.credentials.create()`; send the result to `POST /auth/webauthn/register`. At sign-in, `/auth/login` returns `methods` and `webauthn_options` for `navigator.credentials.get()`; send the result as `webauthn` to `/auth/mfa/verify`. The first key switches MFA on and returns recovery codes.
- **Breached-password check**: `breached_password_check=True`.
- **Custom roles**: admins create roles from registered permissions (`/auth/admin/roles`); nobody can put a permission into a role that they do not hold.
- **Audit sinks**: an admin sets a signed webhook (`PUT /auth/admin/audit-webhook`) or you add `q.sinks.add(SyslogSink(host, port))` in code (TCP by default; `protocol="udp"` has no acknowledgement and drops an oversized event's `details`); run `qauth deliver-audit` regularly. Delivery is in order and at least once, so receivers should de-duplicate on `id`. Each delivery carries `X-Qauth-Signature` (HMAC-SHA256 of the body), `X-Qauth-Delivery` (a unique id) and `X-Qauth-Timestamp`; `X-Qauth-Signature-Timed` is the HMAC of `<timestamp>.<delivery>.<body>`, so a receiver can verify it and reject deliveries that are old or whose id it has seen. The address must be `https` (plain `http` only with `allow_private_webhooks`).
- **Account export and deletion**: `GET /auth/me/export`, `DELETE /auth/me` (the export needs a recent step-up; deletion needs step-up, password, and a code if MFA is on). The audit trail is kept, anonymized.
- **Health and metrics**: `GET /auth/health` for load balancers (`ok` or 503; `degraded` shows only on the admin endpoint); `GET /auth/admin/health` and `/auth/admin/metrics` (Prometheus) need `qauth.audit.read`.
- **Support impersonation**: `impersonation_enabled=True`; an admin posts a reason to `/auth/admin/users/{id}/impersonate`. Account-security actions are refused while it lasts.

## 12. Production checklist

- [ ] `QAUTH_SECRET_KEY` comes from a secrets manager, is at least 32 random bytes, and is backed up.
- [ ] `setup_token` is set (or the first admin is created with `qauth create-admin` before the app is reachable).
- [ ] The site is served over HTTPS and `cookie_secure` is left `True`.
- [ ] `trusted_proxies` lists exactly your reverse proxies, so client addresses and rate limits are real.
- [ ] The proxy limits request body size and applies a coarse per-address rate limit on `/auth`.
- [ ] The application's database role cannot update or delete `qauth_audit_log` (set `q.audit.maintenance_factory` to a session factory on a separate maintenance role, which then runs erasure's audit rewrite and the retention purge; `qauth maintenance` also runs under it).
- [ ] `qauth migrate` runs on every deploy before the new version starts.
- [ ] `qauth maintenance` is scheduled.
- [ ] If email is on: `qauth send-outbox` runs every minute, and `public_url` is the real HTTPS address.
- [ ] If audit sinks are on: `qauth deliver-audit` is scheduled and someone watches `audit_sink_lag`.
- [ ] If SSO is on: the provider's redirect URI and logout URL are registered, and the provider is one you trust to vouch for emails.
- [ ] Alerts exist for `auth.lockout`, `session.refresh_reuse_detected` and `password.reset_by_admin` audit events.
- [ ] You read [THREAT-MODEL.md](THREAT-MODEL.md) section 4 (accepted risks) and each one is covered by your deployment.

## 13. Testing your app

Give qauth a fixed clock and a cheap password hasher so tests are fast and can move time:

```python
from qauth.passwords import PasswordHasher
q = Qauth(QauthConfig(secret_key="k" * 32, clock=my_fake_clock),
          hasher=PasswordHasher(time_cost=1, memory_cost=8, parallelism=1))
```

Create users with `await q.accounts.create_user(session, email=..., password=..., must_change_password=False)`, sign them in with `await q.sessions.login(...)`, and grant roles with `await q.rbac.assign(...)`. Use SQLite (`sqlite+aiosqlite://`) for quick tests and run a Postgres pass in CI. This repository's own `tests/` show the patterns.

## 14. Troubleshooting

| Symptom | Cause |
|---|---|
| `RuntimeError: ... expire_on_commit=False` | The session you passed expires objects on commit. Use `session_dependency(engine)` or `async_sessionmaker(engine, expire_on_commit=False)` |
| `403 csrf_failed` on refresh in local development | `cookie_secure=True` on a plain-http server: the browser drops the cookie. Use `AuthKit(..., cookie_secure=False)` locally only |
| `403 mfa_enrollment_required` for an admin a week after creation | MFA is mandatory for admins; enroll with `POST /auth/mfa/enroll` and `/confirm` |
| `500 secret_unreadable` | `QAUTH_SECRET_KEY` differs from the one that encrypted the data |
| Everyone shares one client address and gets rate limited | The proxy is not in `trusted_proxies`, so every request appears to come from it |
| `RegistryError: unknown permission` | A permission was used before `q.registry.register(...)`, or has a typo |
