# Qauth — Audit

**rev** 5 · **date** 2026-11-24
**method** static analysis · whole-tree read by 10 reviewers (pass 2 re-verified pass 1) · stdlib AST dead-code scan · no secret read · ruff, pytest, vitest, tsc, npm audit and live DB checks not run (tools absent, no throwaway Postgres)
**scope** whole repo except `node_modules/`, `.claude/`, generated files

| Lens | Open | Crit | High | Fixed | Accepted |
|------|-----:|-----:|-----:|------:|---------:|
| Security & secrets | 3 | 0 | 2 | 102 | 4 |
| Repository | 0 | 0 | 0 | 24 | 0 |
| Server | 0 | 0 | 0 | 34 | 0 |
| Database | 0 | 0 | 0 | 22 | 3 |
| Client | 0 | 0 | 0 | 37 | 1 |
| Dead code | 0 | 0 | 0 | 12 | 0 |
| **Total** | 3 | 0 | 2 | 231 | 8 |

## Act first

- `SEC-001` — SSO links by email to unverified self-registered account; attacker password survives
- `SEC-054` — settings.manage holder can add rogue IdP; email link logs in as any admin

---

## Open

### Security & secrets

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| SEC-001 | High | SSO links by email to unverified self-registered account; attacker password survives | `src/qauth/signup.py:135`, `src/qauth/sso.py:609` | Refuse SSO link when account email is unverified; clear its password |
| SEC-054 | High | settings.manage holder can add rogue IdP; email link logs in as any admin | `src/qauth/fastapi/admin.py:722`, `src/qauth/sso.py:609` | Limit SSO provider writes to instance admins; never email-link admins |
| SEC-064 | Med | Docs claimed an insert-only audit role (docs corrected); a separate maintenance DB role is still not built | `src/qauth/audit.py:281`, `src/qauth/privacy.py:217` | Split maintenance role in the library |

### Repository

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|

### Server

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|

### Database

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|

### Client

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|

### Dead code

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|

---

## Fixed

| ID | Lens | Finding |
|----|------|---------|
| SEC-020 | SEC | Back-channel logout matches idp_sid without scoping to provider |
| SEC-021 | SEC | Host resolved separately from connect; DNS rebinding bypasses SSRF check |
| SEC-022 | SEC | Webhook accepts plain http and carries audit data |
| SEC-023 | SEC | Full webhook URL, possibly holding a token, written to audit details |
| SEC-024 | SEC | Webhook signature covers body only; no timestamp, so replayable |
| SEC-025 | SEC | SMTP security none permits cleartext login |
| SEC-026 | SEC | Pending outbox rows keep reset links indefinitely; sent rows 30 days |
| SEC-027 | SEC | SSO test route lacks step-up and audit; webhook test unaudited |
| SEC-028 | SEC | Project add-member answers user_not_found, revealing which emails exist |
| SEC-029 | SEC | remove_member deletes roles and MFA with no audit row or role event |
| SEC-030 | SEC | OIDC userinfo tokens work 10 minutes after session or membership revocation |
| SEC-031 | SEC | Client X-Request-ID stored unsanitised in audit and logs |
| SEC-032 | SEC | Refresh slides indefinitely; no absolute session lifetime |
| SEC-033 | SEC | Replay inside grace window mints parallel refresh chain unseen by reuse detection |
| SEC-034 | SEC | Bootstrap setup_token guesses are not rate-limited |
| SEC-035 | SEC | email_taken answers enumerate accounts to signed-in and anonymous callers |
| SEC-036 | SEC | Email change confirm leaves old reset and verify tokens valid |
| SEC-037 | SEC | Admin temporary password and reset link send no notice to user |
| SEC-038 | SEC | Admin reset on SSO-only account silently adds password login |
| SEC-039 | SEC | Three resets per hour per email lets strangers lock out the owner |
| SEC-040 | SEC | apitokens.revoke lacks forbid_impersonated, contrary to documented rule |
| SEC-041 | SEC | Every unknown kid forces key reload from database, unthrottled |
| SEC-042 | SEC | Python verifier does not require iat, contrary to TOKEN-CONTRACT |
| SEC-043 | SEC | Breach-check failure log can include request URL with 5-char hash prefix |
| SEC-044 | SEC | Common-password list is a placeholder; no Unicode normalisation of passwords |
| SEC-045 | SEC | Address marked known and pair throttle reset before MFA; lifts lockout |
| SEC-046 | SEC | Each unauthenticated bad callback or token request commits an audit row |
| SEC-047 | SEC | Recovery-code regeneration audited as MFA_ENROLLED; no distinct event |
| SEC-048 | SEC | Project activity omits role assign and remove rows (scope_id is project) |
| SEC-049 | SEC | Custom-role permission cut lags 30s on other processes despite docstring |
| SEC-050 | SEC | /_ui/qr renders any otpauth URI for any session, unthrottled |
| SEC-051 | SEC | /openapi.json public although docs and redoc are disabled |
| SEC-053 | SEC | Security-headers middleware does not wrap Starlette 500 responses |
| SEC-068 | SEC | Failed Redis reset leaves counter; user stays locked after recovery |
| SEC-069 | SEC | IPv6 clients keyed per full address; a /64 gives unlimited keys |
| SEC-070 | SEC | redact checks key names only; pattern misses otp, sig, jti |
| SEC-071 | SEC | Memory throttle and ephemeral stores never evict stale keys |
| SEC-072 | SEC | Idle throttle purge deletes hourly reset counters mid-window |
| SEC-073 | SEC | Export omits memberships and invitations; audit page capped |
| SEC-074 | SEC | Export lists audit rows only where user is actor |
| SEC-075 | SEC | SSO-only users cannot self-erase; password check always fails |
| SEC-076 | SEC | Webhook failure text with full URL stored in sink state |
| SEC-077 | SEC | Erasure leaves email in AuditLog.identifier for failed sign-ins |
| SEC-078 | SEC | Access log records full URLs, including reset and SSO tokens |
| SEC-079 | SEC | Refresh, step-up and error responses lack Cache-Control no-store |
| SEC-080 | SEC | Default 422 response echoes submitted input, possibly passwords |
| SEC-081 | SEC | secret_key accepts 16 chars; other secrets have no minimum |
| SEC-082 | SEC | public_url unvalidated; http links possible with secure cookies |
| SEC-083 | SEC | Missing client address shares one rate-limit key for all callers |
| SEC-085 | SEC | /me/export needs no step-up although delete_me does |
| SEC-087 | SEC | Step-up throttle checked before row lock; concurrent guesses pass |
| SEC-088 | SEC | Back-channel logout token has no exp or iat age limit |
| SEC-089 | SEC | Existing SSO identity skips allowed_domains recheck after tightening |
| SEC-090 | SEC | Invite signup accepts IdP email that is not verified |
| SEC-091 | SEC | Password change keeps API tokens while reset revokes them |
| SEC-092 | SEC | Password-change throttle checked before row lock; parallel guesses pass |
| SEC-093 | SEC | Login lock checks precede argon2; parallel burst exceeds attempt limit |
| SEC-094 | SEC | Reset on unverified pre-registered account keeps attacker's MFA and passkeys |
| SEC-095 | SEC | forgot_password timing differs for registered emails |
| SEC-096 | SEC | MFA ticket survives password reset for its 300 second life |
| SEC-097 | SEC | Email normalisation lacks NFKC; lookalike addresses make distinct accounts |
| SEC-098 | SEC | Email regex accepts commas and angle brackets |
| SEC-099 | SEC | Verified-email gate silently off when SMTP is later disabled |
| SEC-100 | SEC | delete_role force strips every holder across scopes unchecked |
| SEC-101 | SEC | SMTP host change keeps stored password; test sends it to new host |
| SEC-103 | SEC | Project invites reach 1000 uses, creating unapproved instance accounts |
| SEC-104 | SEC | Project MFA reset sends no alert and keeps old session proofs |
| SEC-105 | SEC | verify-email needs no step-up; user.manage marks any address verified |
| SEC-106 | SEC | ProjectMember.added_by keeps erased user id |
| SEC-107 | SEC | Unknown-kid back-channel POST forces IdP JWKS refetch every request |
| SEC-108 | SEC | Project invitation routes list or revoke instance invitations tagged project |
| SEC-109 | SEC | /health tells anonymous callers Redis is degraded |
| REPO-003 | REPO | No coverage measurement or threshold in CI |
| REPO-004 | REPO | No SECURITY.md, CODEOWNERS or dependabot.yml |
| REPO-005 | REPO | Base images pinned by tag, not digest |
| REPO-006 | REPO | Release image tagged latest on every server tag |
| REPO-007 | REPO | Dockerfile.dev runs as root |
| REPO-008 | REPO | dockerignore omits .env*, e2e, examples, audit; inflates build context |
| REPO-009 | REPO | Compose db and redis lack cap_drop and no-new-privileges |
| REPO-010 | REPO | gitignore covers .env only, not .env.* variants |
| REPO-011 | REPO | UPGRADING says 0001 is still edited; changelog keeps 0.1.0 under Unreleased |
| REPO-012 | REPO | PROJECTS.md names settings permission; code requires qauth.user.manage |
| REPO-013 | REPO | THREAT-MODEL T5 and T8 contradicted by code; T22 overstates rebinding defence |
| REPO-016 | REPO | No timeout-minutes or concurrency on any workflow |
| REPO-017 | REPO | e2e installs Playwright with npm install and no lockfile |
| REPO-018 | REPO | Image installs dependencies by floor versions, no hashes |
| REPO-020 | REPO | gitignore lacks load results, client build and playwright report |
| REPO-021 | REPO | test-services.sh comment says Postgres 14, script runs 19 |
| REPO-022 | REPO | ERRORS.md omits holders sent with role_in_use |
| REPO-023 | REPO | CONFIGURATION.md claims all settings are QauthConfig fields |
| REPO-024 | REPO | README quickstart uses DATABASE_URL; later block uses QAUTH_DATABASE_URL |
| SRV-001 | SRV | Admin router has no router-level auth dependency; each route repeats guard |
| SRV-002 | SRV | Routes return bare dict[str, Any]; no response_model filtering |
| SRV-003 | SRV | Sync argon2 verify and QR rendering run on the event loop |
| SRV-004 | SRV | List items and dict bodies lack length caps |
| SRV-005 | SRV | Audit fields beyond ip and user agent overflow column limits, aborting the action |
| SRV-006 | SRV | NUL byte in /_ui/ path makes resolve() raise, giving a 500 |
| SRV-007 | SRV | SSO callback URI hardcodes /auth though prefix is configurable |
| SRV-008 | SRV | Project sso_providers not validated against existing provider slugs |
| SRV-009 | SRV | kit.register serves invited and open signup in one function |
| SRV-010 | SRV | Inline __import__("datetime") instead of normal import |
| SRV-011 | SRV | Impersonation stop commits revoke before audit row; not atomic |
| SRV-012 | SRV | start_session revoke commits mid-flow despite caller-commits contract |
| SRV-016 | SRV | Concurrent SinkState creation raises unhandled IntegrityError |
| SRV-017 | SRV | Event handler awaited inline with no timeout |
| SRV-018 | SRV | Long IdP jti overflows String(200) ephemeral key, giving 500 |
| SRV-019 | SRV | purge-audit accepts zero or negative days with no confirmation |
| SRV-020 | SRV | rotate-keys retire options act without confirmation |
| SRV-021 | SRV | CLI maintenance duplicates run_maintenance; fixes diverge |
| SRV-022 | SRV | Numeric settings have no bounds; zero or negative accepted |
| SRV-023 | SRV | Invalid trusted_proxies CIDR raises raw traceback; /0 accepted |
| SRV-024 | SRV | Oversize non-ASCII otpauth URI overflows QR capacity, giving 500 |
| SRV-025 | SRV | /projects runs two RBAC queries per project |
| SRV-026 | SRV | OIDC token route sends non-OidcError AuthErrors in wrong envelope |
| SRV-027 | SRV | Bad QAUTH_LOG_LEVEL raises traceback at startup |
| SRV-028 | SRV | Logout delivery awaited serially, five seconds per client |
| SRV-029 | SRV | Unbounded nonce and state embedded in code JWT and URL |
| SRV-030 | SRV | update_client skips redirect URI cap enforced on create |
| SRV-031 | SRV | IdP discovery, JWKS and token responses read without size cap |
| SRV-032 | SRV | Non-ASCII digits pass isdigit then raise TypeError, giving 500 |
| SRV-033 | SRV | Project people list hides role-only admins from project admins |
| SRV-034 | SRV | Security-headers test never exercises 500 or CSRF failure paths |
| DB-011 | DB | OidcGrant joined and deleted by client_id without index |
| DB-012 | DB | Member, MFA and grant client_id columns are not foreign keys |
| DB-013 | DB | InvitationRedemption.invitation_id FK has no explicit ondelete |
| DB-014 | DB | InvitationRedemption.user_id has no FK or index |
| DB-015 | DB | AuditLog filtered by actor_id and target_id without indexes |
| DB-016 | DB | Audit reports filter event and occurred_at with separate indexes |
| DB-018 | DB | Maintenance and audit purge delete in single unbatched statements |
| DB-019 | DB | No partial index for active sessions per user |
| DB-020 | DB | PasswordHistory rows never pruned |
| DB-023 | DB | count(*) on audit, sessions and throttle tables per health scrape |
| DB-024 | DB | Pending outbox rows never purged when email is unconfigured |
| CLI-001 | CLI | CSV export uses raw fetch: step-up dialog and 401 refresh never trigger |
| CLI-003 | CLI | Reset and verify tokens stay in address bar and history |
| CLI-004 | CLI | safeNext lets tab-prefixed path through; pushState throws, breaking navigation |
| CLI-005 | CLI | Admin run() shows raw error code instead of explain() |
| CLI-006 | CLI | Failed refresh leaves stale state.me and does not redirect to login |
| CLI-007 | CLI | Step-up SSO button has no error handling; redirects to server-given URL |
| CLI-008 | CLI | JWKS and introspect responses unbounded; fetch follows redirects |
| CLI-009 | CLI | Introspect sends secret to any URL without https check |
| CLI-011 | CLI | No aria-invalid or aria-describedby on any field |
| CLI-013 | CLI | role=menu without arrow-key handling is an invalid ARIA menu |
| CLI-014 | CLI | Step-up Esc path leaves dialog in DOM; next dialog duplicates ids |
| CLI-015 | CLI | Destructive project and provider deletes fire without confirmation |
| CLI-016 | CLI | Base font fixed at 15px, ignoring OS text scale |
| CLI-017 | CLI | e2e uses waitForTimeout(300) between deletes |
| CLI-018 | CLI | e2e lacks step-up dialog, CSV export, hostile next and 401 refresh tests |
| CLI-019 | CLI | axe runs once on last project page, serious and critical only |
| CLI-021 | CLI | Wrong authenticator code shows email and password mismatch message |
| CLI-022 | CLI | Eight ERRORS.md codes the UI can hit have no string |
| CLI-023 | CLI | Account panels not awaited; failing fetch leaves blank page |
| CLI-024 | CLI | Reload after mutation is a floating promise with no error message |
| CLI-025 | CLI | Hardcoded /auth/ paths ignore configurable prefix |
| CLI-026 | CLI | Step-up form has no in-flight guard; double submit burns throttle |
| CLI-027 | CLI | switcher adds a document click listener on every render |
| CLI-028 | CLI | WebAuthn cancel shows raw DOMException text |
| CLI-029 | CLI | Password hint hardcodes 10 characters though minimum is configurable |
| CLI-030 | CLI | Account activity prints raw event codes |
| CLI-031 | CLI | New API token has no live region, copy button or focus move |
| CLI-032 | CLI | Copy link has no await and gives no feedback |
| CLI-033 | CLI | Project people list failure is swallowed silently |
| CLI-034 | CLI | radiogroup has no accessible name |
| CLI-035 | CLI | Empty th cells in action columns |
| CLI-036 | CLI | Input border contrast 1.7:1 fails WCAG 1.4.11 |
| CLI-037 | CLI | Placeholder at opacity .8 is 3.97:1, below 4.5:1 |
| CLI-038 | CLI | Hero list text at opacity .92 on gradient about 4.05:1 |
| CLI-039 | CLI | Forged-kid refetch outage gives KeySetError instead of 401; burns refetch slot |
| CLI-040 | CLI | Verifier tests miss absent iat, cache above 600, stale set |
| DEAD-001 | DEAD | PAGE_PREFIXES constant never referenced |
| DEAD-002 | DEAD | UrlOut schema never referenced |
| DEAD-003 | DEAD | Introspection.enabled, Mfa.remaining_recovery_codes, Passkeys.has_credentials used only by tests or nothing |
| DEAD-006 | DEAD | _is_secure(request) parameter unused |
| DEAD-007 | DEAD | Unused icon import in project.js |
| DEAD-008 | DEAD | rows array filled, never read |
| DEAD-009 | DEAD | emailBox called with unused second argument; stray null child in security() |
| DEAD-010 | DEAD | ul.tabs CSS rules have no user |
| DEAD-011 | DEAD | clear exported from dom.js but used only inside it |
| DEAD-014 | DEAD | p.back CSS rule has no user |
| DEAD-015 | DEAD | TYPES maps .ico but no .ico asset exists |
| DEAD-016 | DEAD | models docstring cites nonexistent qauth.create_all |

---
| SEC-002 | SEC | SSO discovery token and JWKS URLs fetched without public-host check |
| SEC-003 | SEC | SMTP host and port unrestricted; project settings writers probe network, errors echoed |
| SEC-004 | SEC | Introspection uses one shared secret and returns roles of every project |
| SEC-005 | SEC | SSO step-up marks the latest-seen session, not the one that began it |
| SEC-006 | SEC | Step-up accepts iat when IdP omits auth_time, so prompt=login is not enforced |
| SEC-007 | SEC | Project user.manage holder can strip any project admin, itself included |
| SEC-008 | SEC | audit.read holder can export full user list with emails and admin flag |
| SEC-009 | SEC | User-data, report CSV and audit exports write no audit row |
| SEC-010 | SEC | Erasure leaves email in outbox and invitations, and user id in redemptions |
| SEC-011 | SEC | MFA enroll and confirm need no step-up; stolen session replaces recovery codes |
| SEC-012 | SEC | API tokens may never expire and need no step-up |
| SEC-013 | SEC | Recovery codes are 48-bit and stored as unsalted SHA-256 |
| SEC-014 | SEC | Password check in mfa.disable and email change is unthrottled |
| SEC-015 | SEC | Impersonation session ignores admin's later disable, demotion or session revocation |
| SEC-016 | SEC | Unknown emails never lock; Retry-After reveals which accounts exist |
| SEC-017 | SEC | Open-signup role not rechecked at register; later-widened role reaches anonymous users |
| SEC-018 | SEC | Two admins demoting each other concurrently can leave zero active admins |
| SEC-019 | SEC | No body size cap; every JSON route buffers whole body before max_length checks |
| SEC-055 | SEC | Bootstrap open to first anonymous caller when setup_token unset |
| SEC-056 | SEC | Emailed bound invite also returns token to creator; redeemer gets verified email |
| SEC-057 | SEC | Signup domain allow-list and role granted without proof of mailbox |
| SEC-058 | SEC | user.manage can reset password or MFA of role-holding admins |
| SEC-059 | SEC | Admin-owned narrow-scope token can grant owner or wildcard roles |
| SEC-060 | SEC | Role assign, create, update and delete need no step-up |
| SEC-061 | SEC | Invitation make_admin needs no step-up and works from scoped tokens |
| SEC-062 | SEC | Actions while impersonating audited as target; impersonator absent |
| SEC-063 | SEC | Self-erasure writes audit row re-adding user id, email and IP |
| SEC-065 | SEC | Redis flush loses code, ticket and TOTP marks, enabling replay |
| SEC-066 | SEC | Redis fallback ignores Redis locks in outage and DB locks after |
| SEC-067 | SEC | Oversize audit details replaced wholesale, blanking identifier evidence |
| REPO-001 | REPO | CI has no dependency audit, secret scan, SAST or image scan |
| REPO-002 | REPO | Release publish action pinned to mutable branch ref; other actions to tags |
| REPO-014 | REPO | workflow_dispatch with dry_run false publishes from any branch, skipping tag check |
| REPO-015 | REPO | npm publish uses long-lived NPM_TOKEN without protected environment |
| REPO-019 | REPO | Compose passes seven env vars; UI tells operators to set others |
| SRV-013 | SRV | Outbox rows without mailer block head of queue |
| SRV-014 | SRV | SMTP sends inside one transaction holding row locks; crash resends mail |
| SRV-015 | SRV | Sink cursor id > last_id skips events from late-committing transactions |
| DB-001 | DB | Migration run takes no advisory lock; replicas race alembic at boot |
| DB-002 | DB | auto_migrate defaults true on every replica |
| DB-003 | DB | Maintenance never purges expired or revoked auth sessions |
| DB-004 | DB | Maintenance skips EmailToken, Invitation and ApiToken expiry cleanup |
| DB-005 | DB | Reports _sign_ins loads every audit row with JSON into memory |
| DB-006 | DB | Reports _apps and project member list have no LIMIT |
| DB-007 | DB | Engine has no pool size, overflow, recycle or timeouts |
| DB-008 | DB | Redis client has no socket or connect timeout |
| DB-009 | DB | ProjectMember lookup by client_id has no index |
| DB-010 | DB | ProjectMfa filtered by client_id without index |
| DB-022 | DB | No guarantee of one active signing key; two active rows possible |
| CLI-020 | CLI | Verifier cacheSeconds unclamped; contract caps key cache at ten minutes |

## Accepted

| ID | Lens | Finding | Why |
|----|------|---------|-----|
| SEC-052 | SEC | Server default bind is 0.0.0.0 | Container needs 0.0.0.0; compose binds 127.0.0.1 |
| DB-025 | DB | Initial migration 0001 edited in place across nine commits | Pre-release, documented in UPGRADING.md; freeze at first tag |
| SEC-084 | SEC | Unauthenticated /config probes project client_ids and returns names | Project client_id is a public OIDC identifier; the sign-in page shows the project name by design |
| SEC-086 | SEC | Failed refresh in parallel-tab race clears cookies and signs user out | Refresh grace window covers parallel tabs; reuse past it revokes the session on purpose |
| SEC-102 | SEC | Project admin can disable project MFA the instance default requires | Instance MFA setting is a documented default that a project may opt out of |
| DB-017 | DB | JSON, not JSONB, used for details, policy and redirect_uris | JSONB rewrite locks the audit table; no SQL query uses JSON operators |
| DB-021 | DB | User list uses offset pagination | /admin/users documents offset and total; keyset paging would break the API |
| CLI-012 | CLI | Login inputs lack spellcheck off and passkey conditional-UI autofill | No passkey sign-in on the login form, so the webauthn autofill token has nothing to attach to |

---

## Dropped

| ID | Finding | Reason |
|----|---------|--------|
| CLI-002 | JWKS refetch failure throws although stale key set is usable | Contract forbids serving key sets older than 10 minutes; throwing is correct |
| CLI-010 | jwtVerify does not pin header typ | Contract says header typ is unused; payload typ is checked |
| DEAD-012 | strings.js error keys not raised by any server module | Every strings.js key has a server source and an ERRORS.md row |
| DEAD-004 | Accounts.assert_not_restricted and Invitations.redemptions used only by tests | Public service API covered by behaviour tests |
| DEAD-005 | AuditWriter.query since/until parameters used only by tests | since/until are used by the admin route and covered by tests |
| DEAD-013 | design/qr/generate.py duplicates QR drawing in qrstyle.py | Standalone design script, not wired to the app; not dead code |

---

## Changelog

| Rev | Date | Change |
|-----|------|--------|
| 5 | 2026-11-24 | every open Medium fixed except SEC-064 (partly: docs corrected, maintenance DB role not built); High findings SEC-001 and SEC-054 untouched |
| 4 | 2026-11-23 | every remaining Low fixed except CLI-012 (accepted); 181 fixed in total; High and Med untouched |
| 3 | 2026-11-23 | 160 fixed (Low findings), 5 accepted, 3 dropped, 12 partly fixed; High and Med untouched |
| 2 | 2026-11-23 | 116 new, 0 fixed, 3 dropped, 2 accepted; wording and anchors corrected |
| 1 | 2026-11-23 | first pass: 131 new, 0 fixed, 0 dropped |
