<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## Unreleased

QAuth `0.1.0` is not published yet. Entries are added here as changes land; breaking changes are listed first.

- Audit follow-up (sinks and stores): `SyslogSink` now defaults to TCP (pass `protocol="udp"` for the old default; an oversized UDP event keeps valid JSON with `details` dropped) (SRV-108). Sink delivery takes a short database lease instead of a row lock held over the network send (SRV-102). New opt-in `sink_hold_for_open_transactions` (SRV-025). Throttle counters and one-time claims insert with `ON CONFLICT DO NOTHING` instead of a savepoint (DB-070).
- Audit follow-up (third pass, risky Lows): a new signing key is published at once but signs only after `key_activation_delay` seconds (default 65; `0` restores signing at once), so every copy knows it first (SRV-341); key reads are per pool (DB-036); the SSO callback, SSO test button, back-channel logout fan-out and the sign-in breach recheck give the pooled connection back before their outbound calls (DB-061/062/063).
- Audit follow-up (low findings): migrations `0018` (additive indexes, `realm_id` on outbox and invitations, `users.disabled_by_directory`) and `0019` (NOT VALID CHECK constraints, Postgres only). Deleting an app or group removes its sign-in providers, directory keys, signing keys and pool settings. A retired signing key's secret is dropped. SCIM `active: true` no longer re-enables an account an administrator disabled. `migrate()` sets a 15 s lock timeout and retries. New `QAUTH_DB_STATEMENT_CACHE_SIZE`. API: unknown routes, wrong methods and crashes under the prefix answer in the error shape; `X-Qauth-Api` header; `POST /auth/oidc/authorize`; `POST /auth/me/delete`; query parameters for `DELETE /roles/assignments`; `public, max-age=60` on key sets and discovery. See docs/ERRORS.md.
