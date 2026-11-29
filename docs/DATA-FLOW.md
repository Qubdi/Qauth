<!-- SPDX-License-Identifier: Apache-2.0 -->
# Where personal data goes

A map of what QAuth stores about people, who else receives it, and how long it is kept, with the setting that controls each. It is a technical reference for the operator of an instance, not legal advice: who the controller is, the legal basis and what to tell people depend on your situation. Column detail is in [DATABASE.md](DATABASE.md), the settings in [CONFIGURATION.md](CONFIGURATION.md), the breach checklist in [RUNBOOK.md](RUNBOOK.md) and the app side in [FEDERATION.md](FEDERATION.md).

## What QAuth holds

| Data class | Where | What is in it |
|---|---|---|
| Account | Postgres `qauth_users` | email, display name, password hash (never the password), flags, sign-in and password-change times, the authenticator secret (encrypted) |
| Credentials | `qauth_recovery_codes`, `qauth_webauthn_credentials`, `qauth_password_history`, `qauth_auth_identities` | hashes of recovery codes and earlier passwords, public keys of security keys, the identity a person has at a single sign-on provider |
| Sessions | `qauth_sessions`, `qauth_refresh_tokens`, `qauth_oidc_grants`, `qauth_oidc_refresh_tokens` | sign-in IP address, the first 400 characters of the user agent, token hashes |
| Sign-in risk | `qauth_known_addresses`, `qauth_known_signals`, `qauth_throttle_counters` | keyed hashes of addresses, devices and countries; attempt counters keyed by address or identifier |
| Audit log | `qauth_audit_log` | actor email, IP, user agent, request id, event details; a keyed hash of the identifier of failed sign-ins |
| Mail queue | `qauth_outbox` | recipient address, subject and body (a body can hold a one-time link) |
| Tokens and invitations | `qauth_api_tokens`, `qauth_email_tokens`, `qauth_invitations`, `qauth_scim_tokens` | hashes of tokens; the invited address |
| Idempotency answers | `qauth_idempotency_keys` | the stored answer to an admin creating something with an `Idempotency-Key`, for a new account its email and name; kept 24 hours, and removed when that person is erased |
| App events | `qauth_app_events` | the person's id, and for a new account email and name, waiting to be sent to an app |
| Cookies | the browser | refresh token, CSRF value, sign-in state, device id ([SERVER.md](SERVER.md), Cookies); no analytics or advertising |
| Redis (optional) | `QAUTH_REDIS_URL` | counters, one-time marks and a revocation cache; no account data. Everything in it is short-lived and can be lost |
| Logs of the process | stdout | request lines and errors; your reverse proxy and platform logs may hold IP addresses and URLs: check them and set their retention |
| Backups | your backup store | a copy of everything above ([BACKUP.md](BACKUP.md)) |

## Who else receives it

| Recipient | When | What leaves QAuth | Controlled by |
|---|---|---|---|
| **Mail server (SMTP)** | every email: verification, reset, invitation, alerts | recipient address, subject, body (links, names) | the SMTP settings an admin saves (`PUT /auth/admin/email`, or per app); `send_alerts`; no SMTP, no mail. An app's own SMTP server must be on a public address unless `allow_private_smtp` |
| **Have I Been Pwned** (`api.pwnedpasswords.com`) | password set or change, and the recheck at sign-in, when on | the first 5 characters of the SHA-1 of the password (k-anonymity); never the password or the person | `breached_password_check` (off by default), `breach_recheck_hours` |
| **Identity providers** (single sign-on) | a person signs in through one | the sign-in request goes to the provider (browser redirect and the code exchange from the server). QAuth receives and stores the provider's subject, and the email and name it vouches for | providers an admin adds (`/auth/admin/sso-providers`); `allow_private_idp`; `sso_link_by_email` |
| **Apps** (QAuth as the provider) | a person signs in to an app; the app introspects or calls back | ID token claims: `sub`, and `email`, `email_verified` and `name` for the scopes the app asked for; introspection answers about that app's own members | the scopes an app is registered with; `introspection_secret` or the app's own client secret |
| **App lifecycle webhooks** (`lifecycle_uri`) | an account is created, disabled, enabled or deleted | signed event: `sub`; for "created" also `email` and `name`; for "deleted" the `sub` only | the app's `lifecycle_uri`; events kept in `qauth_app_events` until delivered, then purged after `expired_retention_days` |
| **Directory (SCIM) clients** | a directory provisions people | not sent from QAuth: the directory writes people in through its token | SCIM tokens an admin creates ([PROVISIONING.md](PROVISIONING.md)) |
| **Audit webhook** | continuously, in order, at least once | every audit event: actor email, IP, user agent, request id, details; and a `privacy.erasure` event carrying the raw id of an erased person | `PUT /auth/admin/audit-webhook` (signed, `https` only); `allow_private_webhooks`; `qauth deliver-audit` |
| **Syslog (library)** | the same events, if you add the sink in code | the same events as the webhook | `q.sinks.add(SyslogSink(host, port, tls=True))` |
| **DNS resolvers** | checking who owns an email domain | the domain name asked, not people | `dns_servers`, `domain_recheck_hours` |
| **Prometheus** | scrapes `GET /metrics` | counts and gauges, no personal data | `QAUTH_METRICS_TOKEN` |

`SyslogSink(tls=True)` (or an `ssl.SSLContext`) wraps the TCP connection in TLS; plain TCP and UDP send emails and IPs in clear text, so use them only on a trusted network.

A person can see what is held about them with `GET /auth/me/export` and can erase the account with `DELETE /auth/me`; an administrator can do the same for a person (`DELETE /auth/admin/users/{user_id}`).

## How long it is kept

`qauth maintenance` (run it on a schedule) does the deleting; nothing below expires by itself without it, except where a token's own expiry applies.

| Data class | Kept for | Setting |
|---|---|---|
| Account | until erased; an unverified self-signed-up account that never signed in can be erased automatically | `unverified_account_days` (unset: kept) |
| Erased account | removed at once: sessions, tokens, roles, MFA, identities. The audit rows stay but the person's id and email become a one-way pseudonym and the address and browser details are blanked | |
| Sessions (address, user agent) | until the session ends (`refresh_ttl`, `idle_timeout`, `session_max_age`), then this long | `expired_retention_days` (30) |
| Refresh tokens and used-token history | until their own expiry; used ones up to a fixed count per sign-in | `refresh_ttl`, `refresh_used_history` |
| Email tokens, API tokens, invitations | until used or expired (or revoked), then this long | `expired_retention_days` (30) |
| Sent mail (outbox) | this long after it is sent | `expired_retention_days` (30) |
| App events | this long after delivery | `expired_retention_days` (30) |
| Known addresses, devices, countries | since the last successful sign-in from them | `known_address_days` (30) |
| Attempt counters | a little longer than the lockout and sign-in windows | `login_window`, `lockout_seconds` |
| Idempotency answers | 24 hours | fixed (`KEEP` in `fastapi/idempotency.py`); removed with the person they describe |
| Password history | the last N passwords per person, while the account exists | `password_history` (0: none kept) |
| Audit log | whole months are dropped once older than this | `audit_retention_days` (365) |
| Audit sinks (webhook, syslog, receivers) | **not controlled by QAuth**: the receiver's own retention. An erasure is announced to the sinks as `privacy.erasure` so a receiver can remove or anonymise the rows; a sink that is down is retried from `qauth_sink_erasure_notices` (up to 7 days, then given up and logged) | the receiver |
| Backups | until you delete them. A backup holds people erased since | your rule ([BACKUP.md](BACKUP.md): 7 daily, 4 weekly by default) |
| Redis | seconds to minutes | `revocation_cache_ttl` and the counter windows |
| Browser cookies | see the Cookies table in [SERVER.md](SERVER.md) | `refresh_ttl`, `known_address_days` |
