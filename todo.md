# QAuth todo

What is left, in the order to do it. Apps that build their own sign-in screens on our API are the main case, so hosted-page branding is not on the list. Finished work is in `CHANGELOG.md` (history in git); this file keeps only what is open.

## Follow-ups

Checks nobody could do from a laptop:
- Try migration 0010 (it drops non-administrator app roles, so back up first), secret rotation and the domain re-check on a Postgres with real data. All migrations up to 0017 and the whole suite pass on an empty Postgres 19 with Redis 8.
- By hand, with real hardware and accounts: passkey sign-in from the browser's autofill list (Chrome, Safari, Firefox); the new-device cookie across real browsers and a real mail server (`docs/RISK.md`); SCIM against a real Entra ID and Okta tenant (`docs/PROVISIONING.md`); what each real provider sends for `email_verified` (Microsoft Entra ID leaves it out by default, so "create accounts on first sign-in" would create nobody there, and a per-provider "trust the address" option may be needed).

QBase and QDoc (other repositories):
- QBase, branch `integration/qauth` (3 commits, signs people in through QAuth's REST API): review and merge it; generate the drizzle `meta/0032_snapshot.json`; decide whether to add an OIDC redirect mode next to the REST mode; give it pages for mail links (only tested on QAuth's side).
- Connect QDoc the same way as QBase.

Cleanup:
- Internal docs (DESIGN, PLAN, QPLAN-INTEGRATION, THREAT-MODEL, UPGRADING) still say "product" and "pool". Add the new features (bulk invite, SCIM, first sign-in accounts, risk-based sign-in, breach re-check) to THREAT-MODEL.

Possible extensions of what was built:
- SCIM: groups and roles, bulk operations, `externalId`. A CSV import that creates accounts directly (with a temporary password) instead of invitations.
- Risk-based sign-in: the code step for single sign-on and passkey sign-ins, impossible-travel checks, a country database inside QAuth (today it uses the proxy's header).
- A report of how many people still use a password that is now in a breach.

### Two ways to integrate: keep both complete
QAuth supports two ways for an app to use it, and both stay supported:
- **OpenID Connect (redirect):** the app sends people to QAuth's sign-in pages and gets them back signed in. Gives single sign-on across apps, keeps passwords inside QAuth, and works with ready-made apps. Default for the Employees group and for apps such as OpenMetaData.
- **REST API (the app's own screens):** the app shows its own forms and calls `/auth/*` with a `client_id`. Gives full control of the look, but no shared session between apps, and the app builds the two-step, SSO and reset screens itself.

The rule: whatever one way can do, the other should be able to do, so neither is left half-built. The exception that cannot be fixed in QAuth is passkeys: the browser only lets them work on QAuth's own website address, so an app on another address cannot use them through the REST API. Single sign-on across apps is the other difference: it exists only in the redirect way (REST apps share accounts, not sessions). When any item above changes tokens, claims, events or errors (for example removing roles in item 1), change both ways together and update both sets of docs.

## So it can be published

### 16. External security review and real-provider trials
Try Google, Microsoft, Okta and Keycloak as providers, and have the code reviewed from outside. As open source, other people will rely on the code, so do this before or at the release, not long after.

### Before announcing
- Check that the name is still free: the product and the GitHub repository are QAuth, the Docker image is `qauth-server`, the npm client is `@qubdi/qauth-client` (`qauth` is taken on PyPI and npm by unrelated projects). The Python package `qubdi-auth` is not published; if that changes, the name is free on PyPI.
- The rewritten history was force-pushed, but GitHub keeps the old commits reachable by hash (and in merged pull request #10) until GitHub Support purges them. Ask for that if the old author emails must disappear completely.
- `.claude/`, `audit/` and `design/` are public on purpose; look at `audit/` again once its findings are fixed.

## After release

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
