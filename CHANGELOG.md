<!-- SPDX-License-Identifier: Apache-2.0 -->
# Changelog

## Unreleased

QAuth `0.1.0` is not published yet. Entries are added here as changes land; breaking changes are listed first.

- Audit follow-up (low findings): migrations `0018` (additive indexes, `realm_id` on outbox and invitations, `users.disabled_by_directory`) and `0019` (NOT VALID CHECK constraints, Postgres only). Deleting an app or group removes its sign-in providers, directory keys, signing keys and pool settings. A retired signing key's secret is dropped. SCIM `active: true` no longer re-enables an account an administrator disabled. `migrate()` sets a 15 s lock timeout and retries. New `QAUTH_DB_STATEMENT_CACHE_SIZE`. API: unknown routes, wrong methods and crashes under the prefix answer in the error shape; `X-Qauth-Api` header; `POST /auth/oidc/authorize`; `POST /auth/me/delete`; query parameters for `DELETE /roles/assignments`; `public, max-age=60` on key sets and discovery. See docs/ERRORS.md.
