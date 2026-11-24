# QAuth todo

What is left, in the order I'd do it. Apps that build their own sign-in screens on our API are the main case, so hosted-page branding is not on the list.

## Do first

### 1. Make the OpenID Connect provider usable by real apps (medium)
Refresh tokens and `offline_access`, an RP-initiated logout endpoint, and token revocation, so a third-party app's session does not end when the short token does. This also unblocks connecting QBase and QDoc as real apps (OIDC sign-in with PKCE, and a decision on where each app's admin and roles live).

### 2. Bulk invite, CSV import and SCIM (medium to large)
Bulk invite or CSV import into a pool, and SCIM provisioning so a company directory creates, updates and disables people automatically. It pairs with the events apps already receive.

### 3. Create accounts on first SSO sign-in (small to medium)
A provider's allowed domains create the account automatically, with a chosen role. Needs a verified email and a restricted domain list, like self sign-up.

## Apps with their own interface

### 4. Mail links that point to the app (small to medium)
Verification, password reset and invitation emails link to QAuth's own pages. Add a per-app setting for where those links go, so an app with its own sign-in screens is not sent to ours.

### 5. Allowed origins per app (small)
A per-app list of origins that may call the API from a browser (CORS). Check how it works today first.

### 6. A guide for building your own sign-in screens (small)
How to use `/auth/login`, `/auth/register`, `/auth/passkey/*`, SSO redirects and the email flows from an app's own interface, with the TypeScript client.

## Security hardening

### 7. Passkey autofill (small)
Offer passkeys in the browser's autofill on the email field (conditional UI), so they are found without a button.

### 8. Risk-based sign-in (medium)
Ask for a second step on a new device or country, and notify people about suspicious sign-ins. Known addresses and alerts already exist.

### 9. Finer delegation (medium)
Roles such as "can manage people but not settings", and roles scoped to one app within a group.

### 10. Breached-password re-check at sign-in (small)
Check against known breaches when someone signs in, not only when they set a password.

## Quality and trust

### 11. External security review and real-provider trials
Try Google, Microsoft, Okta and Keycloak as providers, and have the code reviewed from outside.

### 12. Browser tests in CI
Run the Playwright suite in CI and check the new pages (group settings, passkeys, activity log, signing keys).

## Later

- Webhooks for role changes, and a sandbox mode for developers.
- Self-service data export and a privacy report per pool.
