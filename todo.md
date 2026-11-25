# QAuth todo

What is left, in the order to do it, as one list. Apps that build their own sign-in screens on our API are the main case, so hosted-page branding is not on the list.

## Done (items 1 to 13, branch `overnight/todo`, not yet merged or pushed)

Roles removed for apps and groups (administrator flag), domain proof by DNS, secret rotation, per-app extras in a group, OIDC refresh/revoke/logout (tested with QBase on `integration/qauth`), mail links per app, allowed origins per app, a guide for own sign-in screens, one vocabulary, a page per group, settings tabs, scope label, and only the layers a person needs. Details: `task.md`, `OVERNIGHT-NOTES.md`, `CHANGELOG.md`.

## Follow-ups from that run

- Review and merge `overnight/todo` (QAuth) and `integration/qauth` (QBase). Back up before upgrading a real instance: migration 0010 drops non-administrator app roles.
- Try migration 0010, secret rotation and the domain re-check on Postgres with real data (only SQLite or empty Postgres so far).
- QBase: generate the drizzle `meta/0032_snapshot.json`; decide whether to add an OIDC redirect mode next to the REST mode; give it pages for mail links (item 6 was only tested on QAuth's side).
- Connect QDoc the same way as QBase (item 5 named both).
- Internal docs (DESIGN, PLAN, QPLAN-INTEGRATION, THREAT-MODEL, UPGRADING) still say "product" and "pool".
- Items 9 to 13 are one commit; split only if review needs it.

### Two ways to integrate: keep both complete
QAuth supports two ways for an app to use it, and both stay supported:
- **OpenID Connect (redirect):** the app sends people to QAuth's sign-in pages and gets them back signed in. Gives single sign-on across apps, keeps passwords inside QAuth, and works with ready-made apps. Default for the Employees group and for apps such as OpenMetaData.
- **REST API (the app's own screens):** the app shows its own forms and calls `/auth/*` with a `client_id`. Gives full control of the look, but no shared session between apps, and the app builds the two-step, SSO and reset screens itself.

The rule: whatever one way can do, the other should be able to do, so neither is left half-built. The exception that cannot be fixed in QAuth is passkeys: the browser only lets them work on QAuth's own website address, so an app on another address cannot use them through the REST API. Single sign-on across apps is the other difference: it exists only in the redirect way (REST apps share accounts, not sessions). When any item above changes tokens, claims, events or errors (for example removing roles in item 1), change both ways together and update both sets of docs.

## So it can be published

### 14. Open source preparation (Apache 2.0)
The project is released as open source under Apache 2.0. The licence itself is already in place (`LICENSE`, `NOTICE`, `Apache-2.0` in all three packages, an SPDX header on the source files).

Missing for an open source project:
- Add the SPDX header to `src/qauth/migrations/versions/0007_sso_providers_per_pool.py`, the only file without one.
- `CONTRIBUTING.md`: how to run the tests (`scripts/test.sh`), the code style, and how to propose a change. Decide between a DCO sign-off and no extra paperwork (Apache 2.0 already covers contributions, so a CLA is not needed unless wanted).
- `CODE_OF_CONDUCT.md`: a short standard one.
- Name and trademark: check that "QAuth" is not already used by another project before announcing it. Apache 2.0 grants no rights to the name, so say what forks may call themselves.
- Governance in a few lines: who decides, and how to report a security problem (`SECURITY.md` exists; link it from the README).
- Issue and pull request templates.

Things to check before publishing:
- Dependency licences: scan the Python and JavaScript dependencies (for example `pip-licenses` and `license-checker`). MIT, BSD and Apache are fine; GPL and AGPL are not compatible.
- Secrets and personal data in the repository and its history. `.env.example` must keep only dummy values.
- Keep `.claude/worktrees/` out of the repository with a `.gitignore` entry.
- Decide whether `audit/` (audit reports) and `design/` (logos, QR files) are public, and check the licence of the design files.

### 15. Browser tests in CI (small to medium)
Run the Playwright suite in CI and check the new pages (group settings, passkeys, activity log, signing keys).

### 16. External security review and real-provider trials
Try Google, Microsoft, Okta and Keycloak as providers, and have the code reviewed from outside. As open source, other people will rely on the code, so do this before or at the release, not long after.

## After release

### 17. Bulk invite, CSV import and SCIM (medium to large)
Bulk invite or CSV import into a group or app, and SCIM provisioning so a company directory creates, updates and disables people automatically. It pairs with the events apps already receive.

### 18. Create accounts on first SSO sign-in (small to medium)
A provider's allowed domains (verified ones, item 2) create the account automatically. Needs a verified email and a restricted domain list, like self sign-up.

### 19. Passkey autofill (small)
Offer passkeys in the browser's autofill on the email field (conditional UI), so they are found without a button.

### 20. Risk-based sign-in (medium)
Ask for a second step on a new device or country, and notify people about suspicious sign-ins. Known addresses and alerts already exist.

### 21. Breached-password re-check at sign-in (small)
Check against known breaches when someone signs in, not only when they set a password.

### 22. Run several copies of one instance (replication) (medium to large)
One instance has a limit on what a single server process can handle, and larger users will need more. Support running several copies of the server against the same database natively, so capacity grows by adding copies, not by buying a bigger machine.

What to do:
- Find everything that lives in one process's memory and make it safe with several copies: rate limits and failed-sign-in counters, the cached allowed origins (10 seconds), the cached settings, one-time state for sign-in flows, and anything else kept in a dict or lru_cache.
- Background work (hourly domain re-check, maintenance purge, event delivery to apps, mail sending) must run once, not once per copy: a database lock or lease so one copy takes each job, and the others skip it.
- Migrations: only one copy runs them at start (a lock), and an upgrade works with old and new copies running side by side for a short time.
- Signing keys and `QAUTH_SECRET_KEY` are shared by all copies; key rotation and `qauth rotate-secret` must not leave a copy on the old key (say how to roll it out).
- Database: use a connection pool sized per copy, document read replicas as an option (reads of public keys, introspection) and what must stay on the primary.
- Health and readiness endpoints for a load balancer, and a graceful shutdown that finishes requests.
- Document the setup (Docker Compose and Kubernetes examples with 2 to 3 copies behind a proxy) and show the real client address behind the proxy.
- Test it: run the browser and live checks against two copies, kill one during a sign-in, and measure throughput with one, two and four copies (a load test script in `tools/`), so "improves performance" is a number in the docs.

## Later

- A sandbox mode for developers.
- Self-service data export and a privacy report per group or app.

## Dropped

These followed from the "no roles for apps" decision (item 1): role presets and one table of roles, finer delegation (roles such as "can manage people but not settings"), and webhooks for role changes.
