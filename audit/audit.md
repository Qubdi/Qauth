# Qauth — Audit

**rev** 3 · **date** 2026-11-23
**method** static analysis · whole-tree read by 10 reviewers (pass 2 re-verified pass 1) · stdlib AST dead-code scan · no secret read · ruff, pytest, vitest, tsc, npm audit and live DB checks not run (tools absent, no throwaway Postgres)
**scope** whole repo except `node_modules/`, `.claude/`, generated files

| Lens | Open | Crit | High | Fixed | Accepted |
|------|-----:|-----:|-----:|------:|---------:|
| Security & secrets | 42 | 0 | 2 | 63 | 4 |
| Repository | 11 | 0 | 0 | 13 | 0 |
| Server | 5 | 0 | 0 | 29 | 0 |
| Database | 12 | 0 | 0 | 10 | 3 |
| Client | 4 | 0 | 0 | 34 | 0 |
| Dead code | 1 | 0 | 0 | 11 | 0 |
| **Total** | 75 | 0 | 2 | 160 | 7 |

## Act first

- `SEC-001` — SSO links by email to unverified self-registered account; attacker password survives
- `SEC-054` — settings.manage holder can add rogue IdP; email link logs in as any admin

---

## Open

### Security & secrets

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| SEC-001 | High | SSO links by email to unverified self-registered account; attacker password survives | `src/qauth/signup.py:135`, `src/qauth/sso.py:609` | Refuse SSO link when account email is unverified; clear its password |
| SEC-002 | Med | SSO discovery token and JWKS URLs fetched without public-host check | `src/qauth/sso.py:297`, `src/qauth/sso.py:298` | Run ensure_public_host on every discovery-derived URL |
| SEC-003 | Med | SMTP host and port unrestricted; project settings writers probe network, errors echoed | `src/qauth/email.py:153`, `src/qauth/fastapi/admin.py:473` | Apply ensure_public_host to SMTP host; restrict ports |
| SEC-004 | Med | Introspection uses one shared secret and returns roles of every project | `src/qauth/introspection.py:64` | Use per-project secrets; filter roles to caller's project |
| SEC-005 | Med | SSO step-up marks the latest-seen session, not the one that began it | `src/qauth/sso.py:692` | Carry session id in state cookie and match it |
| SEC-006 | Med | Step-up accepts iat when IdP omits auth_time, so prompt=login is not enforced | `src/qauth/sso.py:674` | Require auth_time claim for step-up |
| SEC-007 | Med | Project user.manage holder can strip any project admin, itself included | `src/qauth/fastapi/admin.py:445`, `src/qauth/fastapi/admin.py:456` | Apply target_of admin guard on member routes |
| SEC-008 | Med | audit.read holder can export full user list with emails and admin flag | `src/qauth/fastapi/admin.py:343`, `src/qauth/reports.py:387` | Require user.manage for the people export |
| SEC-009 | Med | User-data, report CSV and audit exports write no audit row | `src/qauth/fastapi/admin.py:229`, `src/qauth/privacy.py:44` | Write an audit row for every export |
| SEC-010 | Med | Erasure leaves email in outbox and invitations, and user id in redemptions | `src/qauth/privacy.py:201`, `src/qauth/models.py:105` | Delete or pseudonymise those rows on erasure |
| SEC-011 | Med | MFA enroll and confirm need no step-up; stolen session replaces recovery codes | `src/qauth/mfa.py:62`, `src/qauth/mfa.py:78` | Require stepup.require in both enrollment calls |
| SEC-012 | Med | API tokens may never expire and need no step-up | `src/qauth/apitokens.py:62`, `src/qauth/apitokens.py:85` | Require step-up; cap expiry |
| SEC-013 | Med | Recovery codes are 48-bit and stored as unsalted SHA-256 | `src/qauth/mfa.py:48`, `src/qauth/mfa.py:52` | Use 80-bit codes hashed with keyed HMAC |
| SEC-014 | Med | Password check in mfa.disable and email change is unthrottled | `src/qauth/mfa.py:353`, `src/qauth/recovery.py:316` | Apply pwchange throttle pattern from credentials.py |
| SEC-015 | Med | Impersonation session ignores admin's later disable, demotion or session revocation | `src/qauth/sessions.py:411` | Check impersonator is active admin with live session |
| SEC-016 | Med | Unknown emails never lock; Retry-After reveals which accounts exist | `src/qauth/sessions.py:112` | Count failures for unknown emails on keyed hash |
| SEC-017 | Med | Open-signup role not rechecked at register; later-widened role reaches anonymous users | `src/qauth/signup.py:61`, `src/qauth/signup.py:142` | Call _check_role inside register |
| SEC-018 | Med | Two admins demoting each other concurrently can leave zero active admins | `src/qauth/accounts.py:420` | Lock all admin rows before counting |
| SEC-019 | Med | No body size cap; every JSON route buffers whole body before max_length checks | `src/qauth/fastapi/kit.py:537`, `src/qauth/fastapi/kit.py:627` | Add body-size middleware; cap these reads |
| SEC-021 | Low | Host resolved separately from connect; DNS rebinding bypasses SSRF check | `src/qauth/sinks.py:78`, `src/qauth/oidc_provider.py:580` | Remaining: injected HTTP clients, IdP discovery and SMTP resolve twice |
| SEC-028 | Low | Project add-member answers user_not_found, revealing which emails exist | `src/qauth/fastapi/admin.py:432` | Return one generic answer; Needs a product decision (invitation flow) |
| SEC-035 | Low | email_taken answers enumerate accounts to signed-in and anonymous callers | `src/qauth/recovery.py:320`, `src/qauth/signup.py:141` | Remaining: open sign-up still answers email_taken (documented trade-off) |
| SEC-039 | Low | Three resets per hour per email lets strangers lock out the owner | `src/qauth/recovery.py:184` | Skip quota for ineligible or unauthenticated callers; Needs a product decision on the reset quota |
| SEC-044 | Low | Common-password list is a placeholder; no Unicode normalisation of passwords | `src/qauth/passwords.py:26` | Remaining: add a real common-password list |
| SEC-054 | High | settings.manage holder can add rogue IdP; email link logs in as any admin | `src/qauth/fastapi/admin.py:722`, `src/qauth/sso.py:609` | Limit SSO provider writes to instance admins; never email-link admins |
| SEC-055 | Med | Bootstrap open to first anonymous caller when setup_token unset | `src/qauth/accounts.py:79`, `src/qauth/config.py:25` | Refuse bootstrap without setup_token |
| SEC-056 | Med | Emailed bound invite also returns token to creator; redeemer gets verified email | `src/qauth/accounts.py:223`, `src/qauth/fastapi/admin.py:567` | Withhold token when emailed; verify only via mailbox |
| SEC-057 | Med | Signup domain allow-list and role granted without proof of mailbox | `src/qauth/signup.py:131` | Grant role only after email verification |
| SEC-058 | Med | user.manage can reset password or MFA of role-holding admins | `src/qauth/fastapi/admin.py:93` | Refuse targets holding more permissions than manager |
| SEC-059 | Med | Admin-owned narrow-scope token can grant owner or wildcard roles | `src/qauth/authz.py:342` | Intersect granter patterns with token scopes |
| SEC-060 | Med | Role assign, create, update and delete need no step-up | `src/qauth/fastapi/admin.py:800` | Require step-up on all role mutations |
| SEC-061 | Med | Invitation make_admin needs no step-up and works from scoped tokens | `src/qauth/fastapi/kit.py:993` | Require step-up and user session for make_admin |
| SEC-062 | Med | Actions while impersonating audited as target; impersonator absent | `src/qauth/fastapi/admin.py:83` | Put impersonator_id in Actor and details |
| SEC-063 | Med | Self-erasure writes audit row re-adding user id, email and IP | `src/qauth/privacy.py:164` | Write erasure row with pseudonym and blank context |
| SEC-064 | Med | Docs claim insert-only audit role; code updates and deletes audit rows | `src/qauth/audit.py:281`, `src/qauth/privacy.py:217` | Split maintenance role; correct docs |
| SEC-065 | Med | Redis flush loses code, ticket and TOTP marks, enabling replay | `src/qauth/stores/redis_store.py:121` | Claim in Postgres or mirror mark there |
| SEC-066 | Med | Redis fallback ignores Redis locks in outage and DB locks after | `src/qauth/stores/redis_store.py:217` | Check both stores while fallback is active |
| SEC-067 | Med | Oversize audit details replaced wholesale, blanking identifier evidence | `src/qauth/audit.py:194` | Truncate per value; keep identifier_hash |
| SEC-083 | Low | Missing client address shares one rate-limit key for all callers | `src/qauth/fastapi/net.py:32` | Remaining: missing client address is only logged, not refused |
| SEC-090 | Low | Invite signup accepts IdP email that is not verified | `src/qauth/sso.py:634` | Remaining: unbound invitations still accept an unverified email |
| SEC-095 | Low | forgot_password timing differs for registered emails | `src/qauth/recovery.py:191` | Equalise paths; queue work after response; Needs mail and token work queued after the response |
| SEC-099 | Low | Verified-email gate silently off when SMTP is later disabled | `src/qauth/sessions.py:129` | Fail closed when require_verified is set; Needs a product decision; fail-closed locks out unverified admins |

### Repository

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| REPO-001 | Med | CI has no dependency audit, secret scan, SAST or image scan | `.github/workflows/ci.yml:35` | Add pip-audit, npm audit, gitleaks, trivy jobs |
| REPO-002 | Med | Release publish action pinned to mutable branch ref; other actions to tags | `.github/workflows/release.yml:35` | Pin all actions to full commit SHAs |
| REPO-003 | Low | No coverage measurement or threshold in CI | `.github/workflows/ci.yml:36` | Add pytest-cov with fail-under; Needs a measured coverage baseline and pytest-cov |
| REPO-005 | Low | Base images pinned by tag, not digest | `server/Dockerfile:3`, `docker-compose.yml:28` | Pin images by digest; Needs network to read image digests |
| REPO-007 | Low | Dockerfile.dev runs as root | `Dockerfile.dev:9` | Add non-root USER; Dev image is bind-mounted; non-root breaks file ownership |
| REPO-013 | Low | THREAT-MODEL T5 and T8 contradicted by code; T22 overstates rebinding defence | `docs/THREAT-MODEL.md:45`, `docs/THREAT-MODEL.md:48` | Update threat model after fixing related findings; Needs manual review of T5, T8 and T22 claims |
| REPO-014 | Med | workflow_dispatch with dry_run false publishes from any branch, skipping tag check | `.github/workflows/release.yml:17` | Require tag ref for publish steps |
| REPO-015 | Med | npm publish uses long-lived NPM_TOKEN without protected environment | `.github/workflows/release.yml:82` | Add environment; use trusted publishing |
| REPO-017 | Low | e2e installs Playwright with npm install and no lockfile | `scripts/e2e-ui.sh:22` | Commit lockfile; use npm ci; Needs network to generate the lockfile |
| REPO-018 | Low | Image installs dependencies by floor versions, no hashes | `server/Dockerfile:16` | Install from hashed constraints file; Needs network to generate hashed constraints |
| REPO-019 | Med | Compose passes seven env vars; UI tells operators to set others | `docker-compose.yml:14` | Add env_file or pass optional variables |

### Server

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| SRV-002 | Low | Routes return bare dict[str, Any]; no response_model filtering | `src/qauth/fastapi/admin.py:231`, `src/qauth/fastapi/kit.py:846` | Remaining: admin user export is still a free-form dict |
| SRV-013 | Med | Outbox rows without mailer block head of queue | `src/qauth/email.py:309` | Bump next_attempt_at or filter by configured projects |
| SRV-014 | Med | SMTP sends inside one transaction holding row locks; crash resends mail | `src/qauth/email.py:274` | Mark sending and commit per message |
| SRV-015 | Med | Sink cursor id > last_id skips events from late-committing transactions | `src/qauth/sinks.py:328` | Lag the cursor or order by commit |
| SRV-028 | Low | Logout delivery awaited serially, five seconds per client | `src/qauth/oidc_provider.py:552` | Remaining: logout notices are parallel but not backgrounded |

### Database

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| DB-001 | Med | Migration run takes no advisory lock; replicas race alembic at boot | `src/qauth/migrations/__init__.py:30` | Take pg_advisory_lock around upgrade |
| DB-002 | Med | auto_migrate defaults true on every replica | `server/src/qauth_server/settings.py:93` | Default false; run qauth migrate at deploy |
| DB-003 | Med | Maintenance never purges expired or revoked auth sessions | `src/qauth/maintenance.py:19` | Delete AuthSession past retention |
| DB-004 | Med | Maintenance skips EmailToken, Invitation and ApiToken expiry cleanup | `src/qauth/maintenance.py:19` | Delete expired tokens and old invitations |
| DB-005 | Med | Reports _sign_ins loads every audit row with JSON into memory | `src/qauth/reports.py:110` | Aggregate with GROUP BY in SQL |
| DB-006 | Med | Reports _apps and project member list have no LIMIT | `src/qauth/reports.py:211`, `src/qauth/projects.py:355` | Paginate or cap rows |
| DB-007 | Med | Engine has no pool size, overflow, recycle or timeouts | `server/src/qauth_server/app.py:25` | Add pool settings and connect timeout |
| DB-008 | Med | Redis client has no socket or connect timeout | `src/qauth/stores/factory.py:47` | Set socket_timeout and socket_connect_timeout |
| DB-009 | Med | ProjectMember lookup by client_id has no index | `src/qauth/models.py:404` | Add index on client_id |
| DB-010 | Med | ProjectMfa filtered by client_id without index | `src/qauth/models.py:409` | Add index on client_id |
| DB-022 | Med | No guarantee of one active signing key; two active rows possible | `src/qauth/models.py:234` | Add partial unique index WHERE active |
| DB-023 | Low | count(*) on audit, sessions and throttle tables per health scrape | `src/qauth/ops.py:78` | Remaining: live-session count is still an exact count |

### Client

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| CLI-007 | Low | Step-up SSO button has no error handling; redirects to server-given URL | `server/src/qauth_server/ui_assets/js/shell.js:226` | Remaining: same-origin cannot be required for IdP address |
| CLI-008 | Low | JWKS and introspect responses unbounded; fetch follows redirects | `clients/typescript/src/verifier.ts:63`, `clients/typescript/src/introspect.ts:29` | Remaining: body not capped when the server omits content-length |
| CLI-012 | Low | Login inputs lack spellcheck off and passkey conditional-UI autofill | `server/src/qauth_server/ui_assets/js/views/public.js:40` | Remaining: webauthn autofill token needs passkey sign-in |
| CLI-020 | Med | Verifier cacheSeconds unclamped; contract caps key cache at ten minutes | `clients/typescript/src/verifier.ts:38` | Clamp cacheSeconds to 600 |

### Dead code

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| DEAD-003 | Low | Introspection.enabled, Mfa.remaining_recovery_codes, Passkeys.has_credentials used only by tests or nothing | `src/qauth/introspection.py:25`, `src/qauth/mfa.py:303`, `src/qauth/passkeys.py:87` | Remaining: Introspection.enabled and Mfa.remaining_recovery_codes, kept for tests |

---

## Fixed

| ID | Lens | Finding |
|----|------|---------|
| SEC-020 | SEC | Back-channel logout matches idp_sid without scoping to provider |
| SEC-022 | SEC | Webhook accepts plain http and carries audit data |
| SEC-023 | SEC | Full webhook URL, possibly holding a token, written to audit details |
| SEC-024 | SEC | Webhook signature covers body only; no timestamp, so replayable |
| SEC-025 | SEC | SMTP security none permits cleartext login |
| SEC-026 | SEC | Pending outbox rows keep reset links indefinitely; sent rows 30 days |
| SEC-027 | SEC | SSO test route lacks step-up and audit; webhook test unaudited |
| SEC-029 | SEC | remove_member deletes roles and MFA with no audit row or role event |
| SEC-030 | SEC | OIDC userinfo tokens work 10 minutes after session or membership revocation |
| SEC-031 | SEC | Client X-Request-ID stored unsanitised in audit and logs |
| SEC-032 | SEC | Refresh slides indefinitely; no absolute session lifetime |
| SEC-033 | SEC | Replay inside grace window mints parallel refresh chain unseen by reuse detection |
| SEC-034 | SEC | Bootstrap setup_token guesses are not rate-limited |
| SEC-036 | SEC | Email change confirm leaves old reset and verify tokens valid |
| SEC-037 | SEC | Admin temporary password and reset link send no notice to user |
| SEC-038 | SEC | Admin reset on SSO-only account silently adds password login |
| SEC-040 | SEC | apitokens.revoke lacks forbid_impersonated, contrary to documented rule |
| SEC-041 | SEC | Every unknown kid forces key reload from database, unthrottled |
| SEC-042 | SEC | Python verifier does not require iat, contrary to TOKEN-CONTRACT |
| SEC-043 | SEC | Breach-check failure log can include request URL with 5-char hash prefix |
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
| SEC-085 | SEC | /me/export needs no step-up although delete_me does |
| SEC-087 | SEC | Step-up throttle checked before row lock; concurrent guesses pass |
| SEC-088 | SEC | Back-channel logout token has no exp or iat age limit |
| SEC-089 | SEC | Existing SSO identity skips allowed_domains recheck after tightening |
| SEC-091 | SEC | Password change keeps API tokens while reset revokes them |
| SEC-092 | SEC | Password-change throttle checked before row lock; parallel guesses pass |
| SEC-093 | SEC | Login lock checks precede argon2; parallel burst exceeds attempt limit |
| SEC-094 | SEC | Reset on unverified pre-registered account keeps attacker's MFA and passkeys |
| SEC-096 | SEC | MFA ticket survives password reset for its 300 second life |
| SEC-097 | SEC | Email normalisation lacks NFKC; lookalike addresses make distinct accounts |
| SEC-098 | SEC | Email regex accepts commas and angle brackets |
| SEC-100 | SEC | delete_role force strips every holder across scopes unchecked |
| SEC-101 | SEC | SMTP host change keeps stored password; test sends it to new host |
| SEC-103 | SEC | Project invites reach 1000 uses, creating unapproved instance accounts |
| SEC-104 | SEC | Project MFA reset sends no alert and keeps old session proofs |
| SEC-105 | SEC | verify-email needs no step-up; user.manage marks any address verified |
| SEC-106 | SEC | ProjectMember.added_by keeps erased user id |
| SEC-107 | SEC | Unknown-kid back-channel POST forces IdP JWKS refetch every request |
| SEC-108 | SEC | Project invitation routes list or revoke instance invitations tagged project |
| SEC-109 | SEC | /health tells anonymous callers Redis is degraded |
| REPO-004 | REPO | No SECURITY.md, CODEOWNERS or dependabot.yml |
| REPO-006 | REPO | Release image tagged latest on every server tag |
| REPO-008 | REPO | dockerignore omits .env*, e2e, examples, audit; inflates build context |
| REPO-009 | REPO | Compose db and redis lack cap_drop and no-new-privileges |
| REPO-010 | REPO | gitignore covers .env only, not .env.* variants |
| REPO-011 | REPO | UPGRADING says 0001 is still edited; changelog keeps 0.1.0 under Unreleased |
| REPO-012 | REPO | PROJECTS.md names settings permission; code requires qauth.user.manage |
| REPO-016 | REPO | No timeout-minutes or concurrency on any workflow |
| REPO-020 | REPO | gitignore lacks load results, client build and playwright report |
| REPO-021 | REPO | test-services.sh comment says Postgres 14, script runs 19 |
| REPO-022 | REPO | ERRORS.md omits holders sent with role_in_use |
| REPO-023 | REPO | CONFIGURATION.md claims all settings are QauthConfig fields |
| REPO-024 | REPO | README quickstart uses DATABASE_URL; later block uses QAUTH_DATABASE_URL |
| SRV-001 | SRV | Admin router has no router-level auth dependency; each route repeats guard |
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
| DB-024 | DB | Pending outbox rows never purged when email is unconfigured |
| CLI-001 | CLI | CSV export uses raw fetch: step-up dialog and 401 refresh never trigger |
| CLI-003 | CLI | Reset and verify tokens stay in address bar and history |
| CLI-004 | CLI | safeNext lets tab-prefixed path through; pushState throws, breaking navigation |
| CLI-005 | CLI | Admin run() shows raw error code instead of explain() |
| CLI-006 | CLI | Failed refresh leaves stale state.me and does not redirect to login |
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
| 3 | 2026-11-23 | 160 fixed (Low findings), 5 accepted, 3 dropped, 12 partly fixed; High and Med untouched |
| 2 | 2026-11-23 | 116 new, 0 fixed, 3 dropped, 2 accepted; wording and anchors corrected |
| 1 | 2026-11-23 | first pass: 131 new, 0 fixed, 0 dropped |
