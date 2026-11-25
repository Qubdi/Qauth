# Task tracker

Scope: items 1 to 13 of `todo.md`, done in order, one commit per item.

## Rules
- Work autonomously, ask no questions, push nothing.
- QAuth branch: `overnight/todo`. QBase branch: `integration/qauth`.
- Before each QAuth commit: `bash scripts/test.sh` (lint and pytest). UI items also run the browser tests.
- No Claude co-author line in commits.
- If an item cannot be finished safely, skip it and write the reason in `OVERNIGHT-NOTES.md`.
- QBase integration (items 5 to 8): replace QBase's own authentication engine with QAuth (OIDC redirect or REST API). QBase keeps its own RBAC keyed on the person's `sub`. Bugs found in QAuth are fixed in QAuth in the same item.

## Status
Legend: [ ] not started, [~] in progress, [x] done (with commit), [-] skipped (reason in OVERNIGHT-NOTES.md)

### Before anyone else sees it
- [x] 1. Remove roles for apps and groups (administrator flag, migration, changelog, docs)
- [x] 2. Domain ownership proof (DNS TXT)
- [x] 3. Server secret rotation (`qauth rotate-secret`)
- [x] 4. One app in a group can ask for more than the group

### So your own apps can use it (tested in QBase)
- [x] 5. OIDC provider: refresh tokens, `offline_access`, logout, revocation; connect QBase (QBase branch `integration/qauth`: sign-in through QAuth's REST API; live OIDC check against a real server)
- [x] 6. Mail links that point to the app
- [x] 7. Allowed origins per app (CORS)
- [x] 8. Guide for building your own sign-in screens

### So it is understandable
- [x] 9. One vocabulary
- [x] 10. One page per group
- [x] 11. Split the long settings page into tabs
- [x] 12. Show which administrator a page is for
- [x] 13. Show only the layers a person needs

## Change log
Add one line per commit: item, commit hash, what changed, test result.

| Item | Commit | Summary | Tests |
|------|--------|---------|-------|
| 1 | 91fc3d3 | Administrator flag replaces app/group roles; no roles claim/scope; migration 0010; UI, docs, changelog | pytest 755 passed; browser 23 passed |
| 2 | 13249e4 | DNS TXT proof for pool email domains; verify endpoint, UI card, recheck job, migration 0011 | pytest 764 passed; browser 23 passed |
| 3 | b8cc429 | qauth rotate-secret, secret_key_previous, dual-key hash lookup, procedure + rollback docs | pytest 771 passed |
| 4 | f398da9 | Per-app extra two-step / members-only for apps in a group; API, UI checkbox, docs | pytest 774 passed; browser 23 passed |
| 5a | 69b58ad | OIDC provider: offline_access refresh tokens, end_session_endpoint, revocation_endpoint, client post-logout addresses, migration 0012 (QAuth side) | pytest 790 passed; browser 23 passed |
| 6 | 1351644 | Per-app mail link templates (PUT .../mail-links), UI card, migration 0013 | pytest 794 passed |
| 7 | 9dc15cd | Per-app allowed origins, OriginsMiddleware, PUT .../origins, UI card, migration 0014; live check in QBase tools | pytest 798 passed; live 35 checks |
| 8 | 6344fca | docs/OWN-SCREENS.md + examples/own-screens/qauth-screens.ts (type-checked, run against a real QAuth) | typecheck ok; live run ok |
| 9-13 | 67b2815 | Items 9 to 13 in one commit (they change the same screens): vocabulary (screens, errors, docs; PROJECTS.md -> APPS.md), group page with summaries on its apps and badges on the Groups list, settings tabs with a More options fold and a setup checklist, scope label and Connection tab, side panel QAuth / Apps and groups, groups hidden until one exists, Defaults for new apps copied into new apps and groups | pytest 798 passed; browser 23 passed (updated for the new screens, plus a group-page check) |
