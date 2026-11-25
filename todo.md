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

### 14. Open source preparation (Apache 2.0) - mostly done
Done: SPDX header on migration 0007, `CONTRIBUTING.md` (no CLA, DCO optional), `CODE_OF_CONDUCT.md`, `docs/GOVERNANCE.md` (who decides, the name policy for forks), issue and pull request templates, README links, `.claude/worktrees/` ignored. Dependency licences scanned: all MIT, BSD, Apache, ISC, PSF or Unlicense, plus `certifi` and Playwright's two MPL-2.0 packages (file-level copyleft, used unmodified, fine). No secrets in the tracked files or history; `.env.example` has dummy values only.

Decided:
- Name: the product and the GitHub repository are called QAuth; the PyPI package is `qubdi-auth` (`qauth` is taken on PyPI by QuantumAuth and on npm by a Twitter OAuth helper). The npm client stays `@qubdi/qauth-client`. Check the name again right before announcing.
- `.claude/`, `audit/` and `design/` stay in the repository and public for now.
- History was rewritten to remove the personal author emails and force-pushed. Old commits stay reachable on GitHub by hash until GitHub Support purges them.

### 15. Browser tests in CI - done
The Playwright suite already ran in CI (`ci-e2e.yml`, job `browser`, via `scripts/e2e-ui.sh`). It now also covers the signing keys page (rotate now, new active key, automatic schedule) and an accessibility scan of every account and settings page, 24 tests in all, passing against the real image and Postgres 19. Passkeys (virtual authenticator), the activity log export and group settings were already covered.

### 16. External security review and real-provider trials
Try Google, Microsoft, Okta and Keycloak as providers, and have the code reviewed from outside. As open source, other people will rely on the code, so do this before or at the release, not long after.

## After release

### 17. Bulk invite, CSV import and SCIM - done
Bulk invite from a pasted list or a CSV (QAuth, each app and group) and SCIM 2.0 `User` provisioning per pool, with keys made on the Single sign-on page. See `docs/PROVISIONING.md`. Left for later: SCIM groups and roles, bulk operations and `externalId`; a CSV import that creates accounts directly (with a temporary password) instead of invitations; trying it against a real Entra ID and Okta tenant (part of item 16).

### 18. Create accounts on first SSO sign-in - done
A provider can create the account at first sign-in for its allowed domains (proved ones for an app or group), when the provider vouches for the address. Never for administrators, no role. See `docs/PROVISIONING.md`. Open: Microsoft Entra ID does not send `email_verified` by default, so real-provider trials (item 16) should check what each provider sends and whether a per-provider "trust the address" option is needed.

### 19. Passkey autofill - done
The sign-in page's email field offers passkeys through the browser's autofill (conditional UI) next to the existing button; no server change. The browser's autofill list cannot be driven in the Playwright test, so the test checks that the field is marked and the quiet request is open, not a full sign-in by autofill: try it by hand in Chrome, Safari and Firefox with a real passkey. Apps with their own screens can do the same with the two existing passkey endpoints, only on QAuth's own address (see `docs/OWN-SCREENS.md`).

### 20. Risk-based sign-in - done
Devices (cookie, or `device_id` for apps with their own screens) and countries (proxy header) are remembered; each pool chooses a notice, an emailed code for people without two-step on a new device or country, or nothing. See `docs/RISK.md`. Left: the code step for single sign-on and passkeys, impossible-travel checks, a country database inside QAuth (it uses the proxy's header), and trying the cookie across real browsers and a real mail server.

### 21. Breached-password re-check at sign-in - done
With the breach check on, a password sign-in looks the password up again (once a day per person by default) and a listed password must be changed: `must_change_password`, an email, and a log entry. See `docs/CONFIGURATION.md` (`breach_recheck_hours`). Left: checking people who sign in only through single sign-on or passkeys is not needed (they have no password here); a report of how many people still use a listed password.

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
