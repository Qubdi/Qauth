<!-- SPDX-License-Identifier: Apache-2.0 -->
# Configuration reference

Almost all settings are fields of `QauthConfig`; the few that belong to the FastAPI layer (the route prefix, cookie security, refresh token in the body) are arguments of `AuthKit`, listed under *`AuthKit` options* below. Only `secret_key` is required.

```python
QauthConfig(secret_key="...", product="myapp", setup_token="...", trusted_proxies=("10.0.0.0/8",))
```

## Identity and secrets

| Setting | Default | Meaning |
|---|---|---|
| `secret_key` | required, at least 32 characters | Encrypts MFA secrets and signing keys at rest and keys the failed-login hashes. Keep it stable and secret. Losing it makes stored MFA secrets and keys unreadable (people must re-enroll, new keys are created). Generate one with `QauthConfig.generate_secret()` |
| `secret_key_previous` | `None` | Only while [rotating `secret_key`](#rotating-the-secret-key): the key it replaces. Values written under either can be read; new ones use `secret_key` |
| `issuer` | `"qauth"` | The `iss` claim of access tokens |
| `product` | `"app"` | Name recorded in every audit row |

## Registration

| Setting | Default | Meaning |
|---|---|---|
| `signup_mode` | `"invite_only"` | The starting choice for who may register. `"invite_only"`: a valid invitation is needed. `"open"`: anyone may sign up with an email and password. `"closed"`: no registration at all, accounts are created by admins. An administrator can change it later (Registration in the web UI, `PUT /auth/admin/signup`); the saved choice then wins over this setting. See [REGISTRATION.md](REGISTRATION.md) |
| `setup_token` | `None` | When set, `POST /auth/bootstrap` must send it. Without it that call is refused (`setup_token_required`) unless `allow_open_bootstrap` is on |
| `allow_open_bootstrap` | `False` | Let the first caller of `POST /auth/bootstrap` become the admin when no `setup_token` is set. Only for a private network or a throwaway instance; `qauth create-admin` is not affected |
| `invite_ttl_days` | `7` | Default life of an invitation |

## Sessions

| Setting | Default | Meaning |
|---|---|---|
| `access_ttl` | `600` s | Life of an access token |
| `refresh_ttl` | 30 days | Life of a session's refresh token |
| `idle_timeout` | 14 days | A session unused for this long ends |
| `session_max_age` | 90 days | A session ends this long after sign-in, however active it is (`None` = no limit) |
| `refresh_grace` | `10` s | A just-rotated refresh token may be replayed this long (tabs restored together) |
| `refresh_grace_max_replays` | `3` | How many replays inside the grace window before it counts as theft |
| `refresh_used_history` | `50` | How many already-used refresh tokens are kept per sign-in (and per app, for an app's own), so a copy replayed days later is still caught and ends the sign-in. Older ones are dropped; every row also goes when its own expiry passes. `0` keeps none, which turns late reuse detection off |
| `last_seen_interval` | `300` s | How often `last_seen` is written at most |
| `max_sessions` | `None` | Limit of concurrent sessions per person; the oldest is ended. `None` is unlimited, `1` allows one device |

## Passwords and lockout

| Setting | Default | Meaning |
|---|---|---|
| `password_min_length` | `12` | Minimum length. Every password also needs a capital letter, a number and a symbol (same rules as QBase). Rules: `min_length`, `too_long`, `uppercase`, `number`, `symbol`, `contains_email_name`, `too_common`, `all_same_char` |
| `password_require_capital`, `password_require_number`, `password_require_symbol` | `True` | A password needs a capital letter, a number, a symbol. An app can turn on any of these that the instance leaves off (never turn one off) |
| `password_block_common` | `True` | Refuse the passwords on the shipped common list. An app can turn it on if the instance leaves it off |
| `login_attempts` | `10` | Failures per account and address inside `login_window` before a lockout |
| `login_window` | `300` s | The counting window |
| `account_ceiling_multiplier` | `5` | Failures per account across all addresses, as a multiple of `login_attempts`. The owner's usual address is exempt |
| `lockout_seconds` | `900` | How long a lockout lasts |
| `known_address_days` | `30` | How long a successful sign-in address, device or country counts as "usual" |
| `rate_limit_per_minute` | `30` | Sign-in attempts per address per minute, any outcome |
| `redeem_attempts` | `10` | Invitation redemptions per address per window |

## MFA and step-up

| Setting | Default | Meaning |
|---|---|---|
| `mfa_admins_required` | `True` | MFA is mandatory for instance admins and holders of `mfa_required_roles` |
| `mfa_required_roles` | `{"owner", "admin"}` | Roles that make MFA mandatory |
| `mfa_grace_days` | `7` | Time to enroll before the session is restricted to enrollment |
| `mfa_attempts` | `5` | Wrong codes before MFA locks (a separate counter from passwords) |
| `mfa_ticket_ttl` | `300` s | Life of the ticket between the password step and the code step |
| `totp_issuer` | `"Qauth"` | Name shown in the authenticator app |
| `step_up_ttl` | `300` s | How long a step-up stays fresh (a route may demand less with `require_step_up(max_age=...)`) |

## API tokens

| Setting | Default | Meaning |
|---|---|---|
| `api_token_max_days` | `365` | Longest life of a new API token; `expires_in_days: null` is refused while this is set. `None` allows up to 3650 days and tokens without an end (library calls only: the HTTP body takes 1 to 3650) |
| `max_body_bytes` | `1048576` | Largest request body the auth routes read; more answers `413 body_too_large` |
| `api_token_prefix` | `"q"` | Tokens look like `q_<prefix>_<secret>`. Change it per app if you want to tell them apart |

## Email (optional)

Email is off until an admin saves SMTP settings (`PUT /auth/admin/email`) and a real test message succeeds, or a mailer is passed to `Qauth(..., mailer=...)`. Without it the email flows return `not_available`.

| Setting | Default | Meaning |
|---|---|---|
| `public_url` | `None` | Base of the links in emails and of the SSO callback, for example `https://app.example.com`. Must be an https origin (http only for localhost), with no credentials, query or fragment. Also gives the WebAuthn origin |
| `require_verified_email` | `False` | Refuse sign-in until the address is verified. If email stops working later the gate stays on (nobody can then verify, so they wait for an administrator), except for instance administrators, who are let in so the instance cannot lock itself out. Email cannot be turned off while this (or the sign-up rule) is on: `409 verified_email_required` |
| `send_alerts` | `True` | Email "password changed", "MFA changed", "security key added", "new sign-in address", "administrator signed in as you" |
| `verify_token_hours` | `24` | Life of verification and email-change links |
| `reset_token_minutes` | `60` | Life of password reset links |
| `outbox_max_attempts` | `6` | Delivery attempts (with backoff) before a message is marked failed |
| `outbox_send_timeout` | `600` s | A message being sent is marked "sending" and its row is released; if the sender dies, it is queued again after this long |
| `sink_commit_lag_seconds` | `10` | Audit sinks send only events older than this, so an event written by a slow transaction is not skipped by the cursor. Raise it if your transactions can stay open longer; `0` sends at once |
| `sink_hold_for_open_transactions` | `False` | Postgres only (SRV-025). Audit sinks also wait for the oldest other open transaction, so a transaction that runs longer than `sink_commit_lag_seconds` cannot have its events skipped. A transaction left open for hours holds delivery back. The database user must see other sessions in `pg_stat_activity` (same role, or `pg_read_all_stats`) and the app and database clocks should agree |

Send queued mail with `qauth send-outbox` every minute or so.

## Passwords

| Setting | Default | Meaning |
|---|---|---|
| `breached_password_check` | `False` | Ask Have I Been Pwned (only the first five characters of the hash leave the server). Needs network access; unreachable service lets the password through |
| `breach_recheck_hours` | `24` | With `breached_password_check` on: at a password sign-in, look the password up again, at most this often per person, and if it is now listed in a breach the person must choose a new one before anything else (they are not locked out, and an unreachable service changes nothing). `0` turns the sign-in look off. Logged as `password.found_in_breach`, with an email notice |
| `password_history` | `0` | Refuse reusing the last N passwords |
| `password_max_age_days` | `None` | Force a change after this many days |

## Single sign-on (OpenID Connect)

Providers are added by an admin (`/auth/admin/sso-providers`), not in configuration.

| Setting | Default | Meaning |
|---|---|---|
| `sso_link_by_email` | `True` | An identity provider login links to an existing account when the provider vouches for the email. Never for an administrator, and never for an account that signed itself up and has not verified its email (those fail with `admin_needs_linked_identity` or `account_email_unverified` in the audit log) |
| `dns_servers` | `()` | DNS resolvers (IP addresses) used to check email domain ownership; empty uses the system's |
| `domain_recheck_hours` | `24` | How often a verified email domain is checked again (its own hourly background job, or run `qauth recheck-domains`) |
| `allow_private_idp` | `False` | Allow an identity provider on a private address |
| `sso_clock_leeway` | `60` s | Clock difference tolerated on identity tokens |

## Security keys (WebAuthn)

| Setting | Default | Meaning |
|---|---|---|
| `webauthn_rp_name` | `"Qauth"` | Name the browser shows |
| `webauthn_rp_id` | host of `public_url` | Relying party id |
| `webauthn_origin` | origin of `public_url` | The only origin a key is accepted on |

## One login for several apps (provider mode)

See [FEDERATION.md](FEDERATION.md). Off by default.

| Setting | Default | Meaning |
|---|---|---|
| `oidc_provider_enabled` | `False` | Make this instance an OpenID Connect provider that apps sign in against |
| `oidc_code_ttl` | `60` s | Life of an authorization code |
| `oidc_id_token_ttl` | `300` s | Life of an ID token |
| `oidc_refresh_ttl` | `30` days | How long an app's refresh token lives after its last use |
| `introspection_secret` | `None` | Shared secret (at least 32 characters) for `POST /auth/introspect`; unset means the instance secret is off and the endpoint answers 404 unless an app sends its own client credentials ([TOKEN-CONTRACT.md](TOKEN-CONTRACT.md)). An app can instead use its own client id and secret (Basic auth) and then sees only its own members and roles |
| `allow_private_smtp` | `False` | Let an app's own SMTP server be on a private address (the instance SMTP settings are not restricted). App servers must use port 25, 465, 587 or 2525 either way |

## Support impersonation

| Setting | Default | Meaning |
|---|---|---|
| `impersonation_enabled` | `False` | Let an instance admin sign in as a user for support |
| `impersonation_ttl` | `1800` s | Hard limit, no refresh |

## Audit sinks

| Setting | Default | Meaning |
|---|---|---|
| `allow_private_webhooks` | `False` | Let the audit webhook reach private addresses |

Webhook URL and secret are saved by an admin (`PUT /auth/admin/audit-webhook`); `qauth deliver-audit` sends new events.

## Redis (optional)

| Setting | Default | Meaning |
|---|---|---|
| `redis_url` | `None` | Enables Redis for counters, one-time marks and the revocation cache. Without it everything runs on Postgres |
| `redis_prefix` | `"qauth:"` | Key prefix |
| `revocation_cache_ttl` | `60` s | Cap on how long an "active" cache entry lives |
| `redis_cooldown` | `5.0` s | After a Redis failure, skip Redis for this long and use Postgres |
| `redis_timeout` | `2.0` s | Connect timeout and per-command timeout. A Redis that stops answering counts as a failure after this long |

The server image includes Redis support: set `QAUTH_REDIS_URL` (or run `docker compose --profile redis`).

## Network

| Setting | Default | Meaning |
|---|---|---|
| `trusted_proxies` | `()` | IP addresses or CIDR ranges whose `X-Forwarded-For` header is believed. With none, the socket address is used. Set it to exactly your proxies, or clients can choose their own address |
| `country_header` | unset | Env `QAUTH_COUNTRY_HEADER`. A header a trusted proxy fills in with the client's two-letter country (for example `CF-IPCountry` behind Cloudflare). With it a sign-in from a new country is unusual (see `docs/RISK.md`). Set it only behind a proxy that overwrites the header, or a client could choose its country |
| `allow_unknown_client_address` | `False` | Env `QAUTH_ALLOW_UNKNOWN_CLIENT_ADDRESS`. A request with no client address (the server listens on a unix socket and no trusted proxy forwards one) is refused with `400 client_address_unknown`, because every such caller would share one rate-limit key. Turn it on only for a unix-socket deployment you accept that for; better, put a trusted proxy in front and list it in `trusted_proxies` |

## Audit

| Setting | Default | Meaning |
|---|---|---|
| `public_config_cache_seconds` | `5` | `GET /auth/config` (the sign-in page's public settings) is kept this many seconds per app (SRV-072), so anonymous page loads do not each run about eight queries. A settings change shows within this time on each copy; `0` turns the cache off |
| `password_hash_concurrency` | `4` | Password hashes (argon2) that run at once in one process (SRV-076). Each needs tens of MiB and a core; a request that cannot start its hash within 5 seconds gets a 503 `server_busy` with `Retry-After`. Keep it near the number of cores |
| `key_activation_delay` | `65` | Seconds a new signing key is published before it starts to sign (SRV-341). Copies re-read the key table every 60 s, so with several copies a token signed by a brand-new key could reach one that does not know it yet. The key before it keeps signing meanwhile; `0` signs at once (fine for one copy). A manual rotation therefore takes effect after this delay |
| `audit_retention_days` | `365` | Used by `qauth purge-audit` (needs `--days` of at least 1 and `--yes`) and `qauth maintenance` |
| `expired_retention_days` | `30` | `qauth maintenance` deletes dead sessions (with their address and user agent), used or expired email tokens, expired or revoked API tokens, spent invitations, sent mail and delivered app events once they are this old |
| `unverified_account_days` | `None` | When set, `qauth maintenance` erases (through the normal erasure) accounts that signed themselves up, never verified their address and never signed in, once they are this many days old, a hundred per run. Unset keeps them |

## `AuthKit` options

```python
AuthKit(q, get_session, prefix="/auth", cookie_secure=True, refresh_in_body=False)
```

| Option | Default | Meaning |
|---|---|---|
| `prefix` | `"/auth"` | Where the router is mounted |
| `cookie_secure` | `True` | Refresh cookie is `Secure` and `__Host-` prefixed. Set `False` only for plain-http development. It is never guessed from the request, because behind a TLS-terminating proxy the app sees `http` |
| `refresh_in_body` | `False` | Return and accept the refresh token in JSON, for non-browser clients. The token goes in the answer only when the sign-in request names a registered app (`client_id`); the first-party pages get the cookie alone. Browsers should keep the cookie |

## Environment variables (CLI)

| Variable | Meaning |
|---|---|
| `QAUTH_DATABASE_URL` | SQLAlchemy async URL |
| `QAUTH_SECRET_KEY` | The same secret the application uses |
| `QAUTH_SECRET_KEY_PREVIOUS` | Optional; only while rotating the secret key |
| `QAUTH_REDIS_URL` | Optional |
| `QAUTH_PRODUCT` | Name recorded in audit rows (default `cli`) |

Each of these also accepts `QAUTH_<NAME>_FILE` (a file holding the value). The CLI reads only these variables; every other `QAUTH_*` setting is ignored by it.

## Password rules per app or group of people

The `password_*` settings above (`QAUTH_PASSWORD_MIN_LENGTH`, `QAUTH_PASSWORD_REQUIRE_CAPITAL`, `QAUTH_PASSWORD_REQUIRE_NUMBER`, `QAUTH_PASSWORD_REQUIRE_SYMBOL`, `QAUTH_PASSWORD_BLOCK_COMMON`, `QAUTH_PASSWORD_HISTORY`, `QAUTH_PASSWORD_MAX_AGE_DAYS`) are **QAuth's own** rules, and the defaults. An instance administrator can change them under **Admin → Settings → Password rules** (or `GET`/`PUT`/`DELETE /auth/admin/password-rules`, instance admin and a fresh step-up): what is saved there replaces the `.env` values until it is reset (the page shows which are in use). They are: they apply to QAuth's own people (its administrators) and are what every new app or group starts from. Each app (or group of apps) has its own people of people and its own **full set of rules**, so an app does not have to follow QAuth's choices.

Under **Admin → Apps → (an app) → Password rules** you can change, for that app: the minimum length (8 to 200), the capital / number / symbol / not-a-common-password rules, how often a password must be changed (days, blank for never) and how many earlier passwords cannot be reused. Each can be looser or stricter than QAuth's. The same set goes through `PATCH /auth/admin/projects/{client_id}` as `{"password": {"min_length", "capital", "number", "symbol", "common", "max_age_days", "history"}}` (a whole set, every key; a value out of range is a 422). Apps in a group share their people, so they share the rules: changing them from one app changes them for the group.

- A new group or standalone app **copies QAuth's values** when it is created; later changes to QAuth's settings do not move it.
- The rules apply when someone in that app or group sets a password (change, reset, admin reset, invitation) and, for age, at sign-in. Existing passwords are not re-checked.
- `GET /auth/config?client_id=` and `GET /auth/me` return the rules that apply (`password_rules`) so a form can show the right hint.


## Rotating the secret key

Running several copies? Follow the rolling procedure in [SCALING.md](SCALING.md) instead of restarting them all at once with the new key.

`secret_key` encrypts the stored signing keys, single sign-on provider secrets, mail and log-delivery passwords and authenticator secrets, and keys the hashes of recovery codes and of failed-sign-in identifiers. Change it when it may have leaked (incident response) or on a schedule. Do it this way, which needs no downtime:

1. **Back up the database.**
2. Set the new key and keep the old one: `QAUTH_SECRET_KEY=<new>` and `QAUTH_SECRET_KEY_PREVIOUS=<old>` (both at least 32 characters). Restart every server (and anything that runs `qauth`). From now on new values are written under the new key and values under either key can be read, so servers on the old and the new setting can run side by side during the restart.
3. Look first: `qauth rotate-secret --check` counts what would change and writes nothing. If it reports values "could not be read with either key", one of the two keys is wrong: stop and fix that.
4. Run `qauth rotate-secret --yes`. It re-encrypts everything stored under the old key under the new one in **one transaction**: all of it or none of it. A value that neither key opens stops the run with nothing written (`--skip-unreadable` leaves those values as they are and does the rest). Running it again is harmless; it finds nothing left to do.
5. Remove `QAUTH_SECRET_KEY_PREVIOUS` and restart, once the next point is settled.

**What cannot be carried over.** A keyed hash cannot be re-keyed without the value it was made from. These keep their old-key hash and are looked up under both keys while `QAUTH_SECRET_KEY_PREVIOUS` is set; after you remove it they stop matching:
- **Unused recovery codes.** People's old recovery codes stop working once the previous key is gone; ask people to make new ones (Security page) before you remove it, or keep the previous key set for a few weeks.
- **Failed-sign-in identifiers in the audit log.** Only used to find and drop a person's rows when their account is erased; rows older than the rotation are not found by that after the previous key is gone.
- **Lockout and rate-limit counters.** Short-lived; they start again.

**Rolling back.** Run the same steps with the two keys swapped (`QAUTH_SECRET_KEY=<old>`, `QAUTH_SECRET_KEY_PREVIOUS=<new>`, then `qauth rotate-secret --yes`). Nothing is lost as long as both keys are still known: that is why you keep the previous key until you are sure. If you restore the database from the backup instead, use the key that was current when the backup was taken.

The run is recorded in the audit log (`secret.rotated`), with counts only.


## Rotating the other secrets

`qauth rotate-secret` only covers `secret_key`. The other secrets are plain values you change yourself. Each is read **when the server starts** (from the environment or from a `QAUTH_<NAME>_FILE` file), so the new value takes effect at the next restart of every copy; with several copies, restart them one at a time ([SCALING.md](SCALING.md)). Generate every new value with `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`; for a password that goes into a database URL use only letters, digits, `-` and `_`. None of these steps is recorded for you: note the date and the reason in your own log.

**Database owner password (`POSTGRES_PASSWORD`).** In the bundled compose setup the database container only uses this variable when it first creates its volume, so changing `.env` alone does not change the password in Postgres.
1. Change it in the database: `docker compose exec db psql -U qauth -d qauth` then `\password qauth` (use your `POSTGRES_USER`). Existing connections stay open; new ones need the new password.
2. Put the new value in `.env` (and in the `qauth-owner` Secret on Kubernetes) and run `docker compose up -d` (or `bash run.sh up`) so `api` and `migrate` pick it up. Until then new connections of the old URL fail, so do both steps together.
3. Without the roles overlay this is also the server's password. Check `GET /auth/ready` answers 200.

**Role passwords (`QAUTH_APP_DB_PASSWORD`, `QAUTH_MAINT_DB_PASSWORD`; only with `deploy/docker-compose.roles.yml`).** `deploy/roles/apply-roles.sh` sets the two role passwords from `QAUTH_APP_PASSWORD` and `QAUTH_MAINT_PASSWORD` every time it runs, so: change the values in `.env`, then run `docker compose -f docker-compose.yaml -f docker-compose-build.yaml -f deploy/docker-compose.roles.yml up -d` (the `roles` service applies them with `ALTER ROLE`, then `api` restarts with the new URLs). On Kubernetes, run the script as the owner with the new values, then update the URLs in the `qauth` Secret and restart. Rotate the two independently; the maintenance role (`qauth_maint`) can rewrite the audit log, so rotate it first if you suspect it leaked.

**Metrics token (`QAUTH_METRICS_TOKEN`).** Set a new value of 32 or more characters, restart, and put the same value in the scraper's bearer-token setting. Until both match `/metrics` answers 401. To turn the page off, unset it.

**Setup token (`QAUTH_SETUP_TOKEN`).** It only guards `POST /auth/bootstrap`, the creation of the first administrator, and does nothing once an account exists (`bootstrap_open` is then false). If it leaked before the first administrator was created, change it and restart; if the instance is already set up, remove it from `.env` and restart. Create further administrators from the admin pages, not with the setup token.

**Introspection secret (`QAUTH_INTROSPECTION_SECRET`).** Apps that call `POST /auth/introspect` send this shared secret. There is no overlap period: set the new value of 32 or more characters, restart, and update every caller at the same moment, or they get 401 until they do. Prefer an app's **own client credentials** (Basic auth with its client id and secret): rotate one with `PATCH /auth/admin/oidc-clients/{client_id}` and `{"rotate_secret": true}`, which shows the new secret once and affects only that app; then you can leave the instance secret unset.

**API tokens (`q_...`).** A token is stored only as a hash and shown once, so a leaked one cannot be "rotated": revoke it and issue a new one. The owner revokes in the account area (API tokens) or with `DELETE /auth/api-tokens/{token_id}`, then creates a replacement (`POST /auth/api-tokens`) and gives it to the service. Tokens also end by themselves (`api_token_max_days`). If you do not know which token leaked, revoke all of that person's tokens and check the activity log for what they did.

**SCIM tokens.** Several can exist at once, so rotate without a gap: create a new one (`POST /auth/admin/scim-tokens`, or `/auth/admin/projects/{client_id}/scim-tokens` for an app or group; shown once), put it in the directory's provisioning settings, check a sync works, then delete the old one (`DELETE .../scim-tokens/{id}`). A leaked SCIM token can create, change and delete people in its pool: delete it first, then review the activity log for `scim` actors.

**Anything else that was exposed.** Single sign-on client secrets, app SMTP passwords and the audit webhook secret live in the admin pages (stored encrypted under `secret_key`): change them at the provider and paste the new value there. If `secret_key` itself leaked, use the section above.
