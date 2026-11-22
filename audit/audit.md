# Qauth — Audit

**rev** 2 · **date** 2026-11-23
**method** static analysis · whole-tree read by 10 reviewers (pass 2 re-verified pass 1) · stdlib AST dead-code scan · no secret read · ruff, pytest, vitest, tsc, npm audit and live DB checks not run (tools absent, no throwaway Postgres)
**scope** whole repo except `node_modules/`, `.claude/`, generated files

| Lens | Open | Crit | High | Fixed | Accepted |
|------|-----:|-----:|-----:|------:|---------:|
| Security & secrets | 108 | 0 | 2 | 0 | 1 |
| Repository | 24 | 0 | 0 | 0 | 0 |
| Server | 34 | 0 | 0 | 0 | 0 |
| Database | 24 | 0 | 0 | 0 | 1 |
| Client | 38 | 0 | 0 | 0 | 0 |
| Dead code | 15 | 0 | 0 | 0 | 0 |
| **Total** | 243 | 0 | 2 | 0 | 2 |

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
| SEC-020 | Low | Back-channel logout matches idp_sid without scoping to provider | `src/qauth/sso.py:745` | Scope the idp_sid match to the provider |
| SEC-021 | Low | Host resolved separately from connect; DNS rebinding bypasses SSRF check | `src/qauth/sinks.py:78`, `src/qauth/oidc_provider.py:580` | Pin resolved IP in the HTTP transport |
| SEC-022 | Low | Webhook accepts plain http and carries audit data | `src/qauth/sinks.py:88` | Require https unless allow_private |
| SEC-023 | Low | Full webhook URL, possibly holding a token, written to audit details | `src/qauth/sinks.py:244` | Record host only |
| SEC-024 | Low | Webhook signature covers body only; no timestamp, so replayable | `src/qauth/sinks.py:110` | Sign timestamp and delivery id with body |
| SEC-025 | Low | SMTP security none permits cleartext login | `src/qauth/email.py:31` | Refuse authenticated SMTP without TLS |
| SEC-026 | Low | Pending outbox rows keep reset links indefinitely; sent rows 30 days | `src/qauth/email.py:331` | Blank body on send; expire pending rows |
| SEC-027 | Low | SSO test route lacks step-up and audit; webhook test unaudited | `src/qauth/fastapi/admin.py:633`, `src/qauth/fastapi/admin.py:769` | Add step-up to SSO test; audit both |
| SEC-028 | Low | Project add-member answers user_not_found, revealing which emails exist | `src/qauth/fastapi/admin.py:432` | Return one generic answer |
| SEC-029 | Low | remove_member deletes roles and MFA with no audit row or role event | `src/qauth/projects.py:324` | Audit removal and emit ROLE_CHANGED |
| SEC-030 | Low | OIDC userinfo tokens work 10 minutes after session or membership revocation | `src/qauth/oidc_provider.py:514` | Check session and membership in userinfo |
| SEC-031 | Low | Client X-Request-ID stored unsanitised in audit and logs | `src/qauth/fastapi/net.py:50` | Accept only hex or uuid pattern |
| SEC-032 | Low | Refresh slides indefinitely; no absolute session lifetime | `src/qauth/sessions.py:342` | Add absolute max-age to AuthSession |
| SEC-033 | Low | Replay inside grace window mints parallel refresh chain unseen by reuse detection | `src/qauth/sessions.py:391` | Revoke older unused successors on grace replay |
| SEC-034 | Low | Bootstrap setup_token guesses are not rate-limited | `src/qauth/accounts.py:78` | Throttle per address before comparing |
| SEC-035 | Low | email_taken answers enumerate accounts to signed-in and anonymous callers | `src/qauth/recovery.py:320`, `src/qauth/signup.py:141` | Reply identically; send already-registered mail |
| SEC-036 | Low | Email change confirm leaves old reset and verify tokens valid | `src/qauth/recovery.py:343` | Retire user's other unused EmailTokens on confirm |
| SEC-037 | Low | Admin temporary password and reset link send no notice to user | `src/qauth/credentials.py:140`, `src/qauth/recovery.py:211` | Call recovery.alert in both |
| SEC-038 | Low | Admin reset on SSO-only account silently adds password login | `src/qauth/credentials.py:157` | Refuse when password_hash is None |
| SEC-039 | Low | Three resets per hour per email lets strangers lock out the owner | `src/qauth/recovery.py:184` | Skip quota for ineligible or unauthenticated callers |
| SEC-040 | Low | apitokens.revoke lacks forbid_impersonated, contrary to documented rule | `src/qauth/apitokens.py:230` | Call forbid_impersonated in revoke |
| SEC-041 | Low | Every unknown kid forces key reload from database, unthrottled | `src/qauth/keys.py:157` | Rate-limit forced reloads to one per 5s |
| SEC-042 | Low | Python verifier does not require iat, contrary to TOKEN-CONTRACT | `src/qauth/keys.py:172` | Add iat to required claims |
| SEC-043 | Low | Breach-check failure log can include request URL with 5-char hash prefix | `src/qauth/breach.py:53` | Log only exception class |
| SEC-044 | Low | Common-password list is a placeholder; no Unicode normalisation of passwords | `src/qauth/passwords.py:26` | Load real list; NFKC-normalise passwords |
| SEC-045 | Low | Address marked known and pair throttle reset before MFA; lifts lockout | `src/qauth/sessions.py:137`, `src/qauth/sessions.py:151` | Move both to complete_login after MFA |
| SEC-046 | Low | Each unauthenticated bad callback or token request commits an audit row | `src/qauth/sso.py:468`, `src/qauth/oidc_provider.py:366` | Throttle per IP before writing |
| SEC-047 | Low | Recovery-code regeneration audited as MFA_ENROLLED; no distinct event | `src/qauth/mfa.py:327` | Add RECOVERY_CODES_REGENERATED event |
| SEC-048 | Low | Project activity omits role assign and remove rows (scope_id is project) | `src/qauth/fastapi/admin.py:606` | Also query scope_type project and scope_id |
| SEC-049 | Low | Custom-role permission cut lags 30s on other processes despite docstring | `src/qauth/authz.py:52` | Reload on each check or fix docstring |
| SEC-050 | Low | /_ui/qr renders any otpauth URI for any session, unthrottled | `server/src/qauth_server/ui.py:117` | Rate-limit route |
| SEC-051 | Low | /openapi.json public although docs and redoc are disabled | `server/src/qauth_server/app.py:52` | Set openapi_url=None |
| SEC-053 | Low | Security-headers middleware does not wrap Starlette 500 responses | `server/src/qauth_server/app.py:53` | Use outer pure-ASGI header wrapper |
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
| SEC-068 | Low | Failed Redis reset leaves counter; user stays locked after recovery | `src/qauth/stores/redis_store.py:226` | Retry reset or rely on TTL expiry |
| SEC-069 | Low | IPv6 clients keyed per full address; a /64 gives unlimited keys | `src/qauth/fastapi/net.py:43` | Mask IPv6 to /64 before keying |
| SEC-070 | Low | redact checks key names only; pattern misses otp, sig, jti | `src/qauth/audit.py:148` | Scrub values and widen key pattern |
| SEC-071 | Low | Memory throttle and ephemeral stores never evict stale keys | `src/qauth/stores/memory.py:26` | Add TTL sweep or bounded LRU |
| SEC-072 | Low | Idle throttle purge deletes hourly reset counters mid-window | `src/qauth/maintenance.py:29` | Derive idle from largest window used |
| SEC-073 | Low | Export omits memberships and invitations; audit page capped | `src/qauth/privacy.py:61` | Export every user-linked table; paginate audit |
| SEC-074 | Low | Export lists audit rows only where user is actor | `src/qauth/privacy.py:59` | Include rows targeting the user |
| SEC-075 | Low | SSO-only users cannot self-erase; password check always fails | `src/qauth/privacy.py:150` | Allow re-auth by SSO or step-up |
| SEC-076 | Low | Webhook failure text with full URL stored in sink state | `src/qauth/sinks.py:340` | Record exception class and status only |
| SEC-077 | Low | Erasure leaves email in AuditLog.identifier for failed sign-ins | `src/qauth/privacy.py:217` | Blank identifier for matching email |
| SEC-078 | Low | Access log records full URLs, including reset and SSO tokens | `server/src/qauth_server/__main__.py:21` | Set access_log False or strip queries |
| SEC-079 | Low | Refresh, step-up and error responses lack Cache-Control no-store | `src/qauth/fastapi/kit.py:457`, `src/qauth/fastapi/kit.py:65` | Add no-store headers via middleware |
| SEC-080 | Low | Default 422 response echoes submitted input, possibly passwords | `src/qauth/fastapi/kit.py:52` | Add handler returning codes only |
| SEC-081 | Low | secret_key accepts 16 chars; other secrets have no minimum | `src/qauth/config.py:103` | Require 32 or more characters |
| SEC-082 | Low | public_url unvalidated; http links possible with secure cookies | `src/qauth/config.py:102` | Require https origin when email enabled |
| SEC-083 | Low | Missing client address shares one rate-limit key for all callers | `src/qauth/fastapi/net.py:32` | Reject empty peer; warn at startup |
| SEC-084 | Low | Unauthenticated /config probes project client_ids and returns names | `src/qauth/fastapi/kit.py:332` | Return generic config for unknown client_id |
| SEC-085 | Low | /me/export needs no step-up although delete_me does | `src/qauth/fastapi/kit.py:768` | Require step-up on export |
| SEC-086 | Low | Failed refresh in parallel-tab race clears cookies and signs user out | `src/qauth/fastapi/kit.py:450` | Clear cookies only on confirmed reuse |
| SEC-087 | Low | Step-up throttle checked before row lock; concurrent guesses pass | `src/qauth/stepup.py:66` | Re-check throttle after taking row lock |
| SEC-088 | Low | Back-channel logout token has no exp or iat age limit | `src/qauth/sso.py:719` | Reject iat older than five minutes |
| SEC-089 | Low | Existing SSO identity skips allowed_domains recheck after tightening | `src/qauth/sso.py:604` | Apply _domain_ok on identity login |
| SEC-090 | Low | Invite signup accepts IdP email that is not verified | `src/qauth/sso.py:634` | Require email_verified on invite path |
| SEC-091 | Low | Password change keeps API tokens while reset revokes them | `src/qauth/credentials.py:113` | Revoke API tokens on password change |
| SEC-092 | Low | Password-change throttle checked before row lock; parallel guesses pass | `src/qauth/credentials.py:84` | Check throttle after taking row lock |
| SEC-093 | Low | Login lock checks precede argon2; parallel burst exceeds attempt limit | `src/qauth/sessions.py:93` | Recheck locks after verification |
| SEC-094 | Low | Reset on unverified pre-registered account keeps attacker's MFA and passkeys | `src/qauth/recovery.py:255` | Clear factors when account is unverified |
| SEC-095 | Low | forgot_password timing differs for registered emails | `src/qauth/recovery.py:191` | Equalise paths; queue work after response |
| SEC-096 | Low | MFA ticket survives password reset for its 300 second life | `src/qauth/mfa.py:263` | Bind ticket to session_version |
| SEC-097 | Low | Email normalisation lacks NFKC; lookalike addresses make distinct accounts | `src/qauth/accounts.py:42` | NFKC-normalise or restrict to IDNA |
| SEC-098 | Low | Email regex accepts commas and angle brackets | `src/qauth/accounts.py:37` | Reject comma, semicolon, angle brackets |
| SEC-099 | Low | Verified-email gate silently off when SMTP is later disabled | `src/qauth/sessions.py:129` | Fail closed when require_verified is set |
| SEC-100 | Low | delete_role force strips every holder across scopes unchecked | `src/qauth/authz.py:205` | Require may-hold and step-up before force |
| SEC-101 | Low | SMTP host change keeps stored password; test sends it to new host | `src/qauth/email.py:158` | Clear password when host or user changes |
| SEC-102 | Low | Project admin can disable project MFA the instance default requires | `src/qauth/projects.py:177` | Add instance MFA floor projects cannot lower |
| SEC-103 | Low | Project invites reach 1000 uses, creating unapproved instance accounts | `src/qauth/fastapi/admin.py:563` | Cap project invite uses; honour closed signup |
| SEC-104 | Low | Project MFA reset sends no alert and keeps old session proofs | `src/qauth/project_mfa.py:298` | Notify user; drop project proofs |
| SEC-105 | Low | verify-email needs no step-up; user.manage marks any address verified | `src/qauth/fastapi/admin.py:254` | Require step-up; refuse admin-held accounts |
| SEC-106 | Low | ProjectMember.added_by keeps erased user id | `src/qauth/models.py:406` | Null on erasure or add FK SET NULL |
| SEC-107 | Low | Unknown-kid back-channel POST forces IdP JWKS refetch every request | `src/qauth/sso.py:306` | Throttle forced refetch to one per 5s |
| SEC-108 | Low | Project invitation routes list or revoke instance invitations tagged project | `src/qauth/fastapi/admin.py:582` | Also filter scope_type and scope_id |
| SEC-109 | Low | /health tells anonymous callers Redis is degraded | `src/qauth/fastapi/kit.py:352` | Return only ok or 503 |

### Repository

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| REPO-001 | Med | CI has no dependency audit, secret scan, SAST or image scan | `.github/workflows/ci.yml:35` | Add pip-audit, npm audit, gitleaks, trivy jobs |
| REPO-002 | Med | Release publish action pinned to mutable branch ref; other actions to tags | `.github/workflows/release.yml:35` | Pin all actions to full commit SHAs |
| REPO-003 | Low | No coverage measurement or threshold in CI | `.github/workflows/ci.yml:36` | Add pytest-cov with fail-under |
| REPO-004 | Low | No SECURITY.md, CODEOWNERS or dependabot.yml | `.github:1` | Add all three files |
| REPO-005 | Low | Base images pinned by tag, not digest | `server/Dockerfile:3`, `docker-compose.yml:28` | Pin images by digest |
| REPO-006 | Low | Release image tagged latest on every server tag | `.github/workflows/release.yml:62` | Tag latest only for stable releases |
| REPO-007 | Low | Dockerfile.dev runs as root | `Dockerfile.dev:9` | Add non-root USER |
| REPO-008 | Low | dockerignore omits .env*, e2e, examples, audit; inflates build context | `.dockerignore:1` | Exclude .env*, e2e, examples, audit |
| REPO-009 | Low | Compose db and redis lack cap_drop and no-new-privileges | `docker-compose.yml:28` | Add security_opt and cap_drop |
| REPO-010 | Low | gitignore covers .env only, not .env.* variants | `.gitignore:8` | Add .env.* with !.env.example |
| REPO-011 | Low | UPGRADING says 0001 is still edited; changelog keeps 0.1.0 under Unreleased | `docs/UPGRADING.md:8` | Cut 0.1.0 or reword both |
| REPO-012 | Low | PROJECTS.md names settings permission; code requires qauth.user.manage | `docs/PROJECTS.md:57`, `src/qauth/fastapi/admin.py:293` | Align doc with code |
| REPO-013 | Low | THREAT-MODEL T5 and T8 contradicted by code; T22 overstates rebinding defence | `docs/THREAT-MODEL.md:45`, `docs/THREAT-MODEL.md:48` | Update threat model after fixing related findings |
| REPO-014 | Med | workflow_dispatch with dry_run false publishes from any branch, skipping tag check | `.github/workflows/release.yml:17` | Require tag ref for publish steps |
| REPO-015 | Med | npm publish uses long-lived NPM_TOKEN without protected environment | `.github/workflows/release.yml:82` | Add environment; use trusted publishing |
| REPO-016 | Low | No timeout-minutes or concurrency on any workflow | `.github/workflows/ci.yml:12` | Add timeout-minutes and concurrency groups |
| REPO-017 | Low | e2e installs Playwright with npm install and no lockfile | `scripts/e2e-ui.sh:22` | Commit lockfile; use npm ci |
| REPO-018 | Low | Image installs dependencies by floor versions, no hashes | `server/Dockerfile:16` | Install from hashed constraints file |
| REPO-019 | Med | Compose passes seven env vars; UI tells operators to set others | `docker-compose.yml:14` | Add env_file or pass optional variables |
| REPO-020 | Low | gitignore lacks load results, client build and playwright report | `.gitignore:10` | Add those paths |
| REPO-021 | Low | test-services.sh comment says Postgres 14, script runs 19 | `scripts/test-services.sh:3` | Fix the comment |
| REPO-022 | Low | ERRORS.md omits holders sent with role_in_use | `docs/ERRORS.md:10` | Document holders field |
| REPO-023 | Low | CONFIGURATION.md claims all settings are QauthConfig fields | `docs/CONFIGURATION.md:4` | Add AuthKit arguments heading |
| REPO-024 | Low | README quickstart uses DATABASE_URL; later block uses QAUTH_DATABASE_URL | `README.md:25` | Use one name |

### Server

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| SRV-001 | Low | Admin router has no router-level auth dependency; each route repeats guard | `src/qauth/fastapi/admin.py:70` | Add dependencies=[Depends(...)] on router |
| SRV-002 | Low | Routes return bare dict[str, Any]; no response_model filtering | `src/qauth/fastapi/admin.py:231`, `src/qauth/fastapi/kit.py:846` | Declare typed response models |
| SRV-003 | Low | Sync argon2 verify and QR rendering run on the event loop | `src/qauth/privacy.py:150`, `server/src/qauth_server/ui.py:122` | Wrap in asyncio.to_thread |
| SRV-004 | Low | List items and dict bodies lack length caps | `src/qauth/fastapi/schemas.py:434`, `src/qauth/fastapi/schemas.py:456` | Add per-item max lengths |
| SRV-005 | Low | Audit fields beyond ip and user agent overflow column limits, aborting the action | `src/qauth/audit.py:206`, `src/qauth/models.py:222` | Truncate all audit fields in AuditWriter.write |
| SRV-006 | Low | NUL byte in /_ui/ path makes resolve() raise, giving a 500 | `server/src/qauth_server/ui.py:109` | Reject paths containing NUL |
| SRV-007 | Low | SSO callback URI hardcodes /auth though prefix is configurable | `src/qauth/sso.py:359` | Use configured kit prefix |
| SRV-008 | Low | Project sso_providers not validated against existing provider slugs | `src/qauth/projects.py:186` | Validate slugs on save |
| SRV-009 | Low | kit.register serves invited and open signup in one function | `src/qauth/fastapi/kit.py:388` | Split into two functions |
| SRV-010 | Low | Inline __import__("datetime") instead of normal import | `src/qauth/mfa.py:402` | Import timedelta at top |
| SRV-011 | Low | Impersonation stop commits revoke before audit row; not atomic | `src/qauth/impersonation.py:122` | Revoke and audit in one commit |
| SRV-012 | Low | start_session revoke commits mid-flow despite caller-commits contract | `src/qauth/sessions.py:298` | Use non-committing revoke helper |
| SRV-013 | Med | Outbox rows without mailer block head of queue | `src/qauth/email.py:309` | Bump next_attempt_at or filter by configured projects |
| SRV-014 | Med | SMTP sends inside one transaction holding row locks; crash resends mail | `src/qauth/email.py:274` | Mark sending and commit per message |
| SRV-015 | Med | Sink cursor id > last_id skips events from late-committing transactions | `src/qauth/sinks.py:328` | Lag the cursor or order by commit |
| SRV-016 | Low | Concurrent SinkState creation raises unhandled IntegrityError | `src/qauth/sinks.py:321` | Use upsert or savepoint |
| SRV-017 | Low | Event handler awaited inline with no timeout | `src/qauth/events.py:50` | Wrap in wait_for or schedule task |
| SRV-018 | Low | Long IdP jti overflows String(200) ephemeral key, giving 500 | `src/qauth/models.py:161` | Hash jti before building key |
| SRV-019 | Low | purge-audit accepts zero or negative days with no confirmation | `src/qauth/cli.py:209` | Require days >= 1 and --yes |
| SRV-020 | Low | rotate-keys retire options act without confirmation | `src/qauth/cli.py:196` | Require --yes; warn about live tokens |
| SRV-021 | Low | CLI maintenance duplicates run_maintenance; fixes diverge | `src/qauth/cli.py:156` | Call run_maintenance from the CLI |
| SRV-022 | Low | Numeric settings have no bounds; zero or negative accepted | `src/qauth/config.py:35` | Validate ranges in __post_init__ |
| SRV-023 | Low | Invalid trusted_proxies CIDR raises raw traceback; /0 accepted | `src/qauth/fastapi/kit.py:99` | Validate in settings; warn on /0 |
| SRV-024 | Low | Oversize non-ASCII otpauth URI overflows QR capacity, giving 500 | `server/src/qauth_server/ui.py:122` | Cap UTF-8 byte length; return 422 |
| SRV-025 | Low | /projects runs two RBAC queries per project | `src/qauth/fastapi/kit.py:846` | Batch assignments and permission checks |
| SRV-026 | Low | OIDC token route sends non-OidcError AuthErrors in wrong envelope | `src/qauth/fastapi/kit.py:641` | Map every AuthError to OAuth error JSON |
| SRV-027 | Low | Bad QAUTH_LOG_LEVEL raises traceback at startup | `server/src/qauth_server/app.py:24` | Validate log_level in Settings |
| SRV-028 | Low | Logout delivery awaited serially, five seconds per client | `src/qauth/oidc_provider.py:552` | Send concurrently in background tasks |
| SRV-029 | Low | Unbounded nonce and state embedded in code JWT and URL | `src/qauth/oidc_provider.py:335` | Cap nonce and state at 255 characters |
| SRV-030 | Low | update_client skips redirect URI cap enforced on create | `src/qauth/oidc_provider.py:175` | Enforce ten-URI cap on update |
| SRV-031 | Low | IdP discovery, JWKS and token responses read without size cap | `src/qauth/sso.py:282` | Stream with a 256KB limit |
| SRV-032 | Low | Non-ASCII digits pass isdigit then raise TypeError, giving 500 | `src/qauth/project_mfa.py:76` | Match ASCII with [0-9]{6} |
| SRV-033 | Low | Project people list hides role-only admins from project admins | `src/qauth/projects.py:356` | List role holders too |
| SRV-034 | Low | Security-headers test never exercises 500 or CSRF failure paths | `server/tests/test_server.py:57` | Add 500-path and CSRF tests |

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
| DB-011 | Low | OidcGrant joined and deleted by client_id without index | `src/qauth/models.py:383` | Add index on client_id |
| DB-012 | Low | Member, MFA and grant client_id columns are not foreign keys | `src/qauth/models.py:404` | Add FK to oidc_clients with CASCADE |
| DB-013 | Low | InvitationRedemption.invitation_id FK has no explicit ondelete | `src/qauth/models.py:129` | Set ondelete CASCADE; add migration |
| DB-014 | Low | InvitationRedemption.user_id has no FK or index | `src/qauth/models.py:130` | Add FK with CASCADE and index |
| DB-015 | Low | AuditLog filtered by actor_id and target_id without indexes | `src/qauth/audit.py:236` | Add (actor_id,id) and (target_id,id) indexes |
| DB-016 | Low | Audit reports filter event and occurred_at with separate indexes | `src/qauth/models.py:213` | Add composite (event, occurred_at) index |
| DB-017 | Low | JSON, not JSONB, used for details, policy and redirect_uris | `src/qauth/models.py:226` | Use JSONB variant on Postgres |
| DB-018 | Low | Maintenance and audit purge delete in single unbatched statements | `src/qauth/maintenance.py:27`, `src/qauth/audit.py:281` | Delete in bounded batches |
| DB-019 | Low | No partial index for active sessions per user | `src/qauth/sessions.py:289` | Add partial index WHERE revoked_at IS NULL |
| DB-020 | Low | PasswordHistory rows never pruned | `src/qauth/credentials.py:60` | Delete rows beyond password_history |
| DB-021 | Low | User list uses offset pagination | `src/qauth/accounts.py:520` | Use keyset pagination |
| DB-022 | Med | No guarantee of one active signing key; two active rows possible | `src/qauth/models.py:234` | Add partial unique index WHERE active |
| DB-023 | Low | count(*) on audit, sessions and throttle tables per health scrape | `src/qauth/ops.py:78` | Cache counts or use estimates |
| DB-024 | Low | Pending outbox rows never purged when email is unconfigured | `src/qauth/email.py:331` | Expire stale pending rows |

### Client

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| CLI-001 | Med | CSV export uses raw fetch: step-up dialog and 401 refresh never trigger | `server/src/qauth_server/ui_assets/js/views/admin.js:123` | Use api() with raw option |
| CLI-003 | Low | Reset and verify tokens stay in address bar and history | `server/src/qauth_server/ui_assets/js/views/public.js:118` | history.replaceState to strip token |
| CLI-004 | Low | safeNext lets tab-prefixed path through; pushState throws, breaking navigation | `server/src/qauth_server/ui_assets/js/views/public.js:8` | Reject control characters in next |
| CLI-005 | Low | Admin run() shows raw error code instead of explain() | `server/src/qauth_server/ui_assets/js/views/admin.js:20` | Use explain() for ApiError |
| CLI-006 | Low | Failed refresh leaves stale state.me and does not redirect to login | `server/src/qauth_server/ui_assets/js/api.js:46` | Clear me and navigate to login |
| CLI-007 | Low | Step-up SSO button has no error handling; redirects to server-given URL | `server/src/qauth_server/ui_assets/js/shell.js:226` | Wrap in try/catch; require same-origin URL |
| CLI-008 | Low | JWKS and introspect responses unbounded; fetch follows redirects | `clients/typescript/src/verifier.ts:63`, `clients/typescript/src/introspect.ts:29` | Cap body size; set redirect error |
| CLI-009 | Low | Introspect sends secret to any URL without https check | `clients/typescript/src/introspect.ts:29` | Require https except localhost |
| CLI-011 | Low | No aria-invalid or aria-describedby on any field | `server/src/qauth_server/ui_assets/js/dom.js:31` | Add validation bridge to dom helpers |
| CLI-012 | Low | Login inputs lack spellcheck off and passkey conditional-UI autofill | `server/src/qauth_server/ui_assets/js/views/public.js:40` | Add spellcheck=false and username webauthn token |
| CLI-013 | Low | role=menu without arrow-key handling is an invalid ARIA menu | `server/src/qauth_server/ui_assets/js/shell.js:87` | Drop menu roles or add arrow keys |
| CLI-014 | Low | Step-up Esc path leaves dialog in DOM; next dialog duplicates ids | `server/src/qauth_server/ui_assets/js/shell.js:231` | Remove dialog on close |
| CLI-015 | Low | Destructive project and provider deletes fire without confirmation | `server/src/qauth_server/ui_assets/js/views/project.js:155` | Confirm via native dialog first |
| CLI-016 | Low | Base font fixed at 15px, ignoring OS text scale | `server/src/qauth_server/ui_assets/app.css:35` | Use rem-based font size |
| CLI-017 | Low | e2e uses waitForTimeout(300) between deletes | `e2e/tests/ui.spec.ts:483` | Wait for row count instead |
| CLI-018 | Low | e2e lacks step-up dialog, CSV export, hostile next and 401 refresh tests | `e2e/tests/ui.spec.ts:24` | Add four specs |
| CLI-019 | Low | axe runs once on last project page, serious and critical only | `e2e/tests/ui.spec.ts:472` | Loop axe over project pages; include moderate |
| CLI-020 | Med | Verifier cacheSeconds unclamped; contract caps key cache at ten minutes | `clients/typescript/src/verifier.ts:38` | Clamp cacheSeconds to 600 |
| CLI-021 | Low | Wrong authenticator code shows email and password mismatch message | `server/src/qauth_server/ui_assets/js/strings.js:5` | Add MFA and step-up specific message |
| CLI-022 | Low | Eight ERRORS.md codes the UI can hit have no string | `server/src/qauth_server/ui_assets/js/strings.js:5` | Add strings for the eight codes |
| CLI-023 | Low | Account panels not awaited; failing fetch leaves blank page | `server/src/qauth_server/ui_assets/js/views/account.js:27` | Wrap in run() and show explain() |
| CLI-024 | Low | Reload after mutation is a floating promise with no error message | `server/src/qauth_server/ui_assets/js/views/admin.js:50` | await load() inside action |
| CLI-025 | Low | Hardcoded /auth/ paths ignore configurable prefix | `server/src/qauth_server/ui_assets/js/views/project.js:147`, `server/src/qauth_server/ui_assets/js/views/public.js:45` | Build URLs from prefix meta tag |
| CLI-026 | Low | Step-up form has no in-flight guard; double submit burns throttle | `server/src/qauth_server/ui_assets/js/shell.js:203` | Disable buttons while request runs |
| CLI-027 | Low | switcher adds a document click listener on every render | `server/src/qauth_server/ui_assets/js/shell.js:104` | Register once at module level |
| CLI-028 | Low | WebAuthn cancel shows raw DOMException text | `server/src/qauth_server/ui_assets/js/webauthn.js:16` | Map DOMException names to messages |
| CLI-029 | Low | Password hint hardcodes 10 characters though minimum is configurable | `server/src/qauth_server/ui_assets/js/views/public.js:99` | Expose minimum in /config |
| CLI-030 | Low | Account activity prints raw event codes | `server/src/qauth_server/ui_assets/js/views/account.js:267` | Use eventName |
| CLI-031 | Low | New API token has no live region, copy button or focus move | `server/src/qauth_server/ui_assets/js/views/account.js:253` | Add role status, copy button, focus |
| CLI-032 | Low | Copy link has no await and gives no feedback | `server/src/qauth_server/ui_assets/js/views/admin.js:94` | Reuse copyButton from admin_settings.js |
| CLI-033 | Low | Project people list failure is swallowed silently | `server/src/qauth_server/ui_assets/js/views/admin_project.js:136` | Show the error in output |
| CLI-034 | Low | radiogroup has no accessible name | `server/src/qauth_server/ui_assets/js/views/admin_project.js:13` | Add aria-label or fieldset legend |
| CLI-035 | Low | Empty th cells in action columns | `server/src/qauth_server/ui_assets/js/views/admin.js:86` | Use visually hidden Actions text |
| CLI-036 | Low | Input border contrast 1.7:1 fails WCAG 1.4.11 | `server/src/qauth_server/ui_assets/app.css:12` | Darken --border-strong to 3:1 |
| CLI-037 | Low | Placeholder at opacity .8 is 3.97:1, below 4.5:1 | `server/src/qauth_server/ui_assets/app.css:110` | Remove opacity or darken muted |
| CLI-038 | Low | Hero list text at opacity .92 on gradient about 4.05:1 | `server/src/qauth_server/ui_assets/app.css:366` | Drop opacity or darken gradient |
| CLI-039 | Low | Forged-kid refetch outage gives KeySetError instead of 401; burns refetch slot | `clients/typescript/src/verifier.ts:114` | Catch refetch error; return unknown-key result |
| CLI-040 | Low | Verifier tests miss absent iat, cache above 600, stale set | `clients/typescript/test/verifier.test.ts:109` | Add three conformance tests |

### Dead code

| ID | Sev | Finding | Where | Fix |
|----|-----|---------|-------|-----|
| DEAD-001 | Low | PAGE_PREFIXES constant never referenced | `server/src/qauth_server/ui.py:30` | Delete constant |
| DEAD-002 | Low | UrlOut schema never referenced | `src/qauth/fastapi/schemas.py:423` | Delete class |
| DEAD-003 | Low | Introspection.enabled, Mfa.remaining_recovery_codes, Passkeys.has_credentials used only by tests or nothing | `src/qauth/introspection.py:25`, `src/qauth/mfa.py:303`, `src/qauth/passkeys.py:87` | Delete or wire into routes |
| DEAD-004 | Low | Accounts.assert_not_restricted and Invitations.redemptions used only by tests | `src/qauth/accounts.py:361`, `src/qauth/accounts.py:629` | Delete or wire into routes |
| DEAD-005 | Low | AuditWriter.query since/until parameters used only by tests | `src/qauth/audit.py:226` | Drop parameters or expose them |
| DEAD-006 | Low | _is_secure(request) parameter unused | `src/qauth/fastapi/kit.py:222` | Drop the parameter |
| DEAD-007 | Low | Unused icon import in project.js | `server/src/qauth_server/ui_assets/js/views/project.js:5` | Remove from import |
| DEAD-008 | Low | rows array filled, never read | `server/src/qauth_server/ui_assets/js/views/account.js:262` | Remove rows and push |
| DEAD-009 | Low | emailBox called with unused second argument; stray null child in security() | `server/src/qauth_server/ui_assets/js/views/account.js:81` | Drop argument and null |
| DEAD-010 | Low | ul.tabs CSS rules have no user | `server/src/qauth_server/ui_assets/app.css:83` | Delete tabs rules |
| DEAD-011 | Low | clear exported from dom.js but used only inside it | `server/src/qauth_server/ui_assets/js/dom.js:22` | Drop the export |
| DEAD-013 | Low | design/qr/generate.py duplicates QR drawing in qrstyle.py | `design/qr/generate.py:12` | Import qrstyle or delete script |
| DEAD-014 | Low | p.back CSS rule has no user | `server/src/qauth_server/ui_assets/app.css:229` | Delete rule |
| DEAD-015 | Low | TYPES maps .ico but no .ico asset exists | `server/src/qauth_server/ui.py:37` | Remove entry |
| DEAD-016 | Low | models docstring cites nonexistent qauth.create_all | `src/qauth/models.py:3` | Fix docstring |

---

## Fixed

| ID | Lens | Finding |
|----|------|---------|

---

## Accepted

| ID | Lens | Finding | Why |
|----|------|---------|-----|
| SEC-052 | SEC | Server default bind is 0.0.0.0 | Container needs 0.0.0.0; compose binds 127.0.0.1 |
| DB-025 | DB | Initial migration 0001 edited in place across nine commits | Pre-release, documented in UPGRADING.md; freeze at first tag |

---

## Dropped

| ID | Finding | Reason |
|----|---------|--------|
| CLI-002 | JWKS refetch failure throws although stale key set is usable | Contract forbids serving key sets older than 10 minutes; throwing is correct |
| CLI-010 | jwtVerify does not pin header typ | Contract says header typ is unused; payload typ is checked |
| DEAD-012 | strings.js error keys not raised by any server module | Every strings.js key has a server source and an ERRORS.md row |

---

## Changelog

| Rev | Date | Change |
|-----|------|--------|
| 2 | 2026-11-23 | 116 new, 0 fixed, 3 dropped, 2 accepted; wording and anchors corrected |
| 1 | 2026-11-23 | first pass: 131 new, 0 fixed, 0 dropped |
