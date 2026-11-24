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

## Flows and user experience

The model (apps, groups, settings that follow people) is sound but has many concepts at once. Order: 1 and 2 first (most clarity for the least work), then 3 to 5, then 6.

### 1. One page per group (medium)
A group has its own page listing its apps, its people count and every setting that applies to it (password rules, single sign-on, password sign-in, sign-up, two-step, email, log retention). The settings are edited there only. On an app inside a group the matching cards become a short read-only summary ("Password rules: set by the group Suite") with a link. A standalone app keeps its settings on its own page. The Groups list shows each group's key settings as small badges (SSO on, sign-up open, two-step required).

### 2. One vocabulary (small)
"App" for something that signs people in, "Group" for apps that share people. Drop "pool", "realm", "project" and "product" from screens, error texts and docs (internal names can stay). A one-screen explanation on the Apps page: an app has its own people, or is in a group that shares them.

### 3. Split the long settings page (medium)
Tabs: Sign-in (password, single sign-on, passkeys, two-step), People (sign-up, invitations, access), Email, and Advanced (signing keys, log retention, events, password rule details). Each tab opens with the few most common choices with the safe default selected and a "More options" fold. A setup checklist at the top of a new app shows what is done and what is not.

### 4. Show which administrator a page is for (small)
A label in the page header: "QAuth administrators" or "This app's administrators". Move the QAuth-only items (secrets, redirect addresses, people events, moving an app between groups, deleting) to one tab called Connection. Pool administrators never see controls they cannot use, instead of seeing them disabled.

### 5. Show only the layers a person needs (small to medium)
A QAuth administrator's side panel shows QAuth (its own people and settings) and Apps and groups; a pool's administrator sees only their app or group. Hide "groups" until one exists: a new app starts standalone, and a line on its page offers "Share people with other apps? Create a group". The instance defaults become one page, "Defaults for new apps", that new apps start from as copies.

### 6. Role presets and one table of roles (medium)
Plain role names (Admin, Manager, Member, Viewer) with a one-line description each. In a group a role can be given for the whole group or for one app, and the people page shows a person's roles in one table with a column per app. Membership of each app becomes an advanced option; the page just says which apps a person can open. This one touches how roles are stored and shown, so do it last.

### 7. Let one app in a group ask for more than the group (small to medium)
Two-step verification and "who may open it" are group-wide today, so an app such as finance (QFin) cannot require two-step while its group's other apps (QBase, QDoc) do not. Make the group's choice a minimum that one app can raise but never lower: a per-app "also require it for this app only" for two-step, and "only people added to this app" for access, stored apart from the group's own choice so the group's other apps are unaffected. Effective rule: two-step is required if the group or the app asks for it; access is members-only if either does. Only for apps in a group; an app with its own people already has its own choices. Show it as a checkbox under the group's choice, disabled with a note when the group already asks for it. (A design for this was tried and put back: add it when this item is picked up.)

### 8. No roles for apps or groups: each app builds its own RBAC (medium to large)
QAuth should only know who a person is, not what they may do inside an app. QBase, QDoc and the rest keep their own roles and permissions, keyed on the person's `sub`. QAuth's own roles (RBAC) stay only for the people who run QAuth itself: its administrators, who manage groups, apps and settings.

What this removes or changes:
- Roles on app and group members: the role choice when adding a person, on invitations, on first-administrator invitations and on self sign-up; the role columns on the people and reports pages; the `roles` claim and scope in ID tokens and userinfo; the "role changed" event to apps; custom roles for apps.
- What replaces it where QAuth still needs to know who may manage an app's or group's own settings and people: a plain "administrator of this app or group" flag, not roles and permissions. The same flag is what keeps a way back in when a group requires single sign-on, and what lets an administrator change sign-up, single sign-on, log retention and keys.
- Membership stays: who may open an app is still a list, and is not a role.
- Existing role assignments on apps need a migration (administrators become the new flag; other roles are dropped, with a note so apps can recreate them from `sub`), and the changelog must say this is breaking.
- Update the docs: apps keep their own authorization; QAuth only authenticates and tells the app who the person is (and, through lifecycle events, when they are created, disabled or deleted).

Do this together with item 6 (role presets), which it replaces, so the role table is not built first and thrown away.

## Security hardening

### 7. Passkey autofill (small)
Offer passkeys in the browser's autofill on the email field (conditional UI), so they are found without a button.

### 8. Risk-based sign-in (medium)
Ask for a second step on a new device or country, and notify people about suspicious sign-ins. Known addresses and alerts already exist.

### 9. Finer delegation (medium)
Roles such as "can manage people but not settings", and roles scoped to one app within a group.

### 10. Breached-password re-check at sign-in (small)
Check against known breaches when someone signs in, not only when they set a password.

### 11. Domain ownership proof (small to medium)
Self sign-up and single sign-on let a group's or app's administrator list a company email domain (for example `acme.com`) as the domains that may join or sign in, but nothing proves they own it, so someone could list a domain that is not theirs. Add a DNS check before a domain can be used: QAuth gives a value to publish as a TXT record on the domain, checks it, and shows each domain as "verified" or "not verified". A domain rule (self sign-up domains, a provider's allowed domains) only counts for verified domains; unverified ones are kept but do nothing. Re-check from time to time, and say so in the log when a domain stops being verified.

### 12. Server secret rotation (medium)
`QAUTH_SECRET_KEY` encrypts the stored signing keys, single sign-on provider secrets and mail passwords, and it also keys the hashes of failed-sign-in identifiers and recovery codes. It cannot be changed without breaking those today. Add a command (`qauth rotate-secret`) that takes the new key (with the old one still available), re-encrypts everything stored under it in one go, and says what it could not carry over (for example hashes that cannot be re-keyed and must instead accept both keys for a while). Needed for incident response when the key may have leaked. Document the procedure and test it, including a rollback.

## Quality and trust

### 11. External security review and real-provider trials
Try Google, Microsoft, Okta and Keycloak as providers, and have the code reviewed from outside.

### 12. Browser tests in CI
Run the Playwright suite in CI and check the new pages (group settings, passkeys, activity log, signing keys).

## Later

- Webhooks for role changes, and a sandbox mode for developers.
- Self-service data export and a privacy report per pool.
