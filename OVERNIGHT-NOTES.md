# Overnight notes (branch overnight/ui-polish-and-low-audit)

## Step 1 - frontend
- Dropdowns: closed state gets one look everywhere; the open list uses `appearance: base-select` where supported (Chrome), native list elsewhere. No JS change.
- Fixed: radio-card spacing (specificity clash), `a.chip` look, report meter alignment, lone-button min-width in filter rows, checkbox left margin, SSO step cards top alignment, empty-box spacing.
- modern-web-guidance could not run (`npx` not installed); applied platform knowledge instead.
- Checked with Playwright screenshots (desktop 1280, mobile 390, light/dark for dropdown). server/tests/test_ui.py passes.

## Step 2 - low audit findings
Six workers (security x2, server, database, client, repository, dead code) fixed the Low rows of audit/audit.md rev 2.
Per-ID results (fixed / partly / skipped with reason) are in the lens sections below.
audit/audit.md and the seven HTML pages are at rev 4: every Low finding is fixed except CLI-012 (accepted: no passkey sign-in exists). High and Med untouched.

## Final verification (parent)
- Python: `bash scripts/test.sh` -> 628 passed, 12 skipped, ruff clean. Workers also ran scripts/test-services.sh (real Postgres + Redis, 0002 migration): 1094 passed.
- TypeScript client (node:22 container): tsc + 44 tests pass (6 interop tests had failed after CLI-008; fixed in 6e913b8 by tolerating a fetch stand-in without headers).
- Browser e2e (Playwright, real server + Postgres): 20/20 pass. Fixed the new axe loop in e2e (a `networkidle` wait never settled; now waits for aria-current and has a 120 s test timeout).
- Not done: modern-web-guidance CLI (npx missing); items skipped by workers need product decisions (SEC-028, 039, 084, 086, 095, 099, 102; DB-017, 021; REPO-003, 005, 007, 013, 017, 018; DEAD-003/004/005/013 partly).
- Nothing pushed; everything is on branch overnight/ui-polish-and-low-audit.

### Lens: security, SEC-020 to SEC-050
- SEC-020 fixed (6803cbc): back-channel logout only ends sessions started by that provider (`auth_method == sso:<slug>`).
- SEC-021 fixed (6803cbc): webhook and OIDC back-channel logout connect to the address they just checked (URL rewritten to the IP, Host and TLS name kept). Not applied when the caller injects its own HTTP client (tests, custom transports). IdP discovery and SMTP still resolve twice.
- SEC-022 fixed (6803cbc): webhook URL must be https unless `allow_private_webhooks`.
- SEC-023 fixed (6803cbc): audit row records the host only.
- SEC-024 fixed (6803cbc): additive, not breaking: `X-Qauth-Signature` unchanged; new `X-Qauth-Timestamp` and `X-Qauth-Signature-Timed` (HMAC of `<timestamp>.<delivery>.<body>`). Documented in docs/INTEGRATION.md.
- SEC-025 fixed (44a9f57): SMTP login with security `none` is refused when saving settings and when sending.
- SEC-026 fixed (44a9f57): outbox body blanked when sent or failed; pending rows older than two days are failed and blanked by `purge`.
- SEC-027 fixed (44a9f57): SSO provider test now needs step-up (SettingsWriter) and both tests write audit rows (`sso.provider_tested`, `audit.sink_tested`).
- SEC-028 skipped: a generic answer is not possible while the endpoint returns the member list (success is visible), so it needs a product decision (for example turning it into an invitation flow).
- SEC-029 fixed (44a9f57): removing a member writes role.removed rows and an audit row even when only roles or the authenticator existed, and emits ROLE_CHANGED.
- SEC-030 fixed (a571320): access tokens from the token endpoint carry `sid`; userinfo checks the session, client and members-only membership. Older tokens without `sid` still work for their remaining 10 minutes.
- SEC-031 fixed (b1ef19e): X-Request-ID is kept only if hex or uuid (8 to 64 chars), else replaced.
- SEC-032 fixed (c5521ef): new `session_max_age` (default 90 days, `None` disables); checked from `created_at` in refresh and authenticate. Behaviour change: sessions older than 90 days end.
- SEC-033 fixed (c5521ef): a grace replay marks the earlier unused successors as used, so reuse detection watches them.
- SEC-034 fixed (e58ac60): bootstrap tries throttled per address (login_attempts per login_window) before comparing the setup token.
- SEC-035 partly fixed (b1ef19e): email-change request answers the same for a taken address and tells the owner of that address. Open sign-up still answers `email_taken`: that is a documented trade-off (docs/REGISTRATION.md) and replying identically would change the API.
- SEC-036 fixed (b1ef19e): confirming an email change retires all the person's other unused email tokens.
- SEC-037 fixed (50c5dcb): admin temporary password and admin reset link queue a notice to the person.
- SEC-038 fixed (50c5dcb): both admin reset paths refuse accounts with no password (`409 no_password_account`, in docs/ERRORS.md and UI strings).
- SEC-039 skipped: the per-email quota is a trade-off between mail-bombing the owner and strangers burning the quota; the audit's fix does not remove it. Needs a product decision. The owner can still sign in with the password.
- SEC-040 fixed (e58ac60): `apitokens.revoke` calls `forbid_impersonated`.
- SEC-041 fixed (e58ac60): forced key reload on unknown kid at most once per 5 s.
- SEC-042 fixed (e58ac60): `iat` required, and refused when more than 30 s in the future (as docs/TOKEN-CONTRACT.md says).
- SEC-043 fixed (e58ac60): breach-check failure logs the exception class only.
- SEC-044 partly fixed (af6d185): passwords are NFKC-normalised for rules, hashing and verifying (verify still accepts hashes made over the raw text). The real common-password list is not added: no list is available offline and the optional breached-password check covers it.
- SEC-045 fixed (b1ef19e): pair throttle reset and "known address" now happen in `sign_in_succeeded`, called after MFA (or directly when MFA is off).
- SEC-046 fixed (af6d185): `Qauth.unauthenticated_failure` gives each address a budget of `login_attempts * 6` audit rows per window for SSO callback and OIDC token failures, then one marker row, then none.
- SEC-047 fixed (af6d185): new event `mfa.recovery_codes_regenerated` (also in the user's history and UI labels).
- SEC-048 fixed (9a66d10): `audit.query(project=...)` includes role rows scoped to the project; project activity uses it.
- SEC-049 fixed (9a66d10): the real gap was that permission checks never re-read roles; `can` and `effective_patterns` now sync (interval 10 s). Docstring updated.
- SEC-050 fixed (32cf6d1): /_ui/qr limited to 20 per person per minute (429).
- Also (not in my range): SEC-076's sink-state error text is already done by `failure_text` in sinks.py (6803cbc), and the SEC-070 style redaction is untouched.

### Lens: security, SEC-051 onward
- SEC-051 fixed (ed933ef): `openapi_url=None`; docs/INTEGRATION.md says to use `app.openapi()`.
- SEC-053 fixed (ed933ef): the security-headers wrapper now sits outside Starlette's error middleware (`build_middleware_stack`), so 500 answers carry the headers (test added).
- SEC-068 fixed (d620ad8): a reset Redis missed is remembered (up to 10 000 keys) and retried when Redis answers; otherwise the key's own expiry applies.
- SEC-069 fixed (70ed2a8): `RequestContext.ip_key` keys IPv6 by /64 (IPv4-mapped as IPv4); every rate-limit key uses it. Known-address records for IPv6 are therefore per /64 (people on IPv6 see one "new address" notice after upgrading).
- SEC-070 fixed (d620ad8): keys `otp`, `jti`, `signature`, `nonce`, `sig` added; string values that look like a JWT or a bearer header are scrubbed.
- SEC-071 fixed (70ed2a8): memory throttle, ephemeral and revocation stores sweep stale keys (every 1000 writes).
- SEC-072 fixed (70ed2a8): idle purge uses at least the hourly reset window.
- SEC-073 fixed (218883f): export adds project memberships, project authenticators (flag only) and redeemed invitations; audit rows are read in pages with no cap.
- SEC-074 fixed (218883f): export includes audit rows where the person is the subject (other people's address and browser blanked).
- SEC-075 fixed (218883f): an account with no password erases itself after a fresh step-up (IdP re-sign-in); `password` is optional in the request.
- SEC-076 verified (6803cbc): `failure_text` records the exception class and, for HTTP errors, only the status; test exists in tests/test_sinks.py.
- SEC-077 fixed (218883f): erasure removes the keyed `identifier_hash` of the person's address from audit details (the audit has no plain `identifier` column; only a keyed hash was stored).
- SEC-078 fixed (ed933ef): uvicorn `access_log=False`.
- SEC-079 fixed (4068f40): the router already set no-store on normal answers; now also on `AuthError` answers, the 422 answer and refresh (which returns its own response).
- SEC-080 fixed (4068f40): 422 returns `{"error": {"code": "invalid_request", "fields": [...]}}` without input values. Behaviour change for clients that read FastAPI's `detail` list.
- SEC-081 fixed (8100773): `secret_key` and `introspection_secret` need 32+ characters (setup_token left alone: it is throttled and one-time).
- SEC-082 fixed (8100773): `public_url` must be an https origin without credentials, query or fragment; http only for localhost, 127.0.0.1, ::1. Stricter than "when email enabled" because the config cannot know that.
- SEC-083 fixed (70ed2a8) partly: a one-time warning is logged when a request has no client address. Not rejected: unix-socket deployments legitimately have none.
- SEC-084 skipped: client_id is a public OIDC identifier and the sign-in page shows the project name by design; a generic answer would break that page.
- SEC-085 fixed (4068f40): `/me/export` needs a step-up (the UI already wraps it in step-up).
- SEC-086 skipped: the refresh grace window already covers the parallel-tab race; past it, reuse revokes the session on purpose, so clearing cookies is correct there.
- SEC-087 fixed (c4cfce0): throttle read after taking the row locks in step-up.
- SEC-088 fixed (6bfadc2): back-channel logout token older than 5 minutes (+ leeway) refused.
- SEC-089 fixed (6bfadc2): `allowed_domains` is applied to known identities too (uses the token's email, else the stored one).
- SEC-090 fixed (8100773): an invitation bound to an email needs an email the IdP verified. Unbound invitations still accept an unverified email (the account is stored as unverified), because the project-login flow between our own instances relies on it.
- SEC-091 fixed (c4cfce0): password change ends API tokens (audit detail `api_tokens_revoked`). Behaviour change.
- SEC-092 fixed (c4cfce0): throttle read after taking the row lock in password change.
- SEC-093 fixed (c4cfce0): login looks at the locks again after the password hash.
- SEC-094 fixed (2b1f43d): a reset on an unverified account removes authenticator, recovery codes and keys and marks the address verified (the link reached it).
- SEC-095 skipped: equalising needs the mail and token work queued after the response (background-task architecture), not a small change.
- SEC-096 fixed (2b1f43d): MFA ticket carries `sv` (session version); a reset or sign-out-everywhere ends it.
- SEC-097 fixed (8100773): NFKC on stored and looked-up emails (`canonical_email`), used by login, reset and lookups. Cyrillic and similar homoglyphs are not NFKC-equivalent and still differ.
- SEC-098 fixed (8100773): comma, semicolon and angle brackets refused in addresses.
- SEC-099 skipped: failing closed would lock out unverified admins whenever SMTP is off; needs a product decision.
- SEC-100 fixed (cfc53ee): forced role delete needs step-up (route) and the caller must hold what the role gives at every scope it is removed from.
- SEC-101 fixed (cadbcee): stored SMTP password cleared when host, port or login change and no new password is given.
- SEC-102 skipped: the instance MFA setting is documented and tested as a default a project may opt out of (tests/test_projects.py); a floor is a product decision.
- SEC-103 fixed (271e62d): project invitations capped at 50 uses and refused while sign-up is closed.
- SEC-104 fixed (b32429d): project MFA reset alerts the person and removes that project's proof from their sessions.
- SEC-105 fixed (cfc53ee): verify-email needs a step-up; admin accounts are already refused to non-admin managers by `target_of`.
- SEC-106 fixed (218883f): `added_by` set to null on erasure (code only; no migration).
- SEC-107 fixed (6bfadc2): forced IdP key-set re-read at most once per 5 s.
- SEC-108 fixed (271e62d): project invitation list and revoke also require scope type and id to be the project.
- SEC-109 fixed (4068f40): `/auth/health` shows `ok` or 503; `degraded` only on the admin health endpoint.

## Lens SRV (server and API structure)

All in 94f60ff unless noted.
- SRV-001 fixed: admin router has a router-level `Depends(kit._current)` (signed in is the floor); per-route permission guards stay.
- SRV-002 fixed partly: `/projects` returns a typed `ProjectOut`. The admin user export stays a free-form dict (it is a documented export document with no fixed shape).
- SRV-003 fixed: argon2 verify/hash on login, step-up, password change, reset-flow, MFA disable and self-erase, and QR drawing, run in `asyncio.to_thread`. `AccountService._new_user` hashing (sync helper) left as is.
- SRV-004 fixed: `Body` caps list items at 2048 characters and free-form objects at 32768 characters in total.
- SRV-005 fixed: every audit column is truncated in `AuditWriter.write`.
- SRV-006 fixed: NUL (and resolve errors) in `/_ui/` paths give 404.
- SRV-007 fixed: `q.auth_prefix` (set by the kit) builds the SSO callback URI.
- SRV-008 fixed: project `sso_providers` must name existing providers (422 `invalid_project_policy`).
- SRV-009 fixed: `register` delegates to `register_open` and `register_invited`.
- SRV-010 fixed: normal `timedelta` import.
- SRV-011 fixed: impersonation stop marks, audits and commits once, then notifies.
- SRV-012 fixed: `start_session` no longer commits; it marks old sessions revoked and notifies the cache straight away (over-revoking early is the safe direction).
- SRV-016 fixed: SinkState creation in a savepoint; on IntegrityError the other worker's row is used.
- SRV-017 fixed: event handlers stopped after 10 s (logged).
- SRV-018 fixed: IdP `jti` is SHA-256 hashed in the ephemeral key.
- SRV-019 fixed: `purge-audit` needs days >= 1 and `--yes`. Behaviour change for scripts.
- SRV-020 fixed: `rotate-keys --retire-old` needs `--yes`.
- SRV-021 fixed: CLI `maintenance` calls `run_maintenance` (same output wording).
- SRV-022 fixed: range checks in `QauthConfig.__post_init__` (positive lifetimes and limits; zero allowed for grace and history style settings; optional ones None or >= 1).
- SRV-023 fixed: `trusted_proxies` validated in config (becomes a SettingsError in the server); a `/0` logs a warning, it is not refused.
- SRV-024 fixed: QR URI capped at 1000 UTF-8 bytes, overflow gives 422.
- SRV-025 fixed: `/projects` uses one assignment query and the new `Rbac.can_many`.
- SRV-026 fixed: any other `AuthError` on the OIDC token route answers in the OAuth error shape.
- SRV-027 fixed: `QAUTH_LOG_LEVEL` validated (critical, error, warning, info, debug) in `Settings`.
- SRV-028 fixed partly: logout notices go out concurrently with `asyncio.gather` (cost is one timeout, not one per client). Not moved to background tasks, because the session revoke handler is awaited and tests rely on the audit rows being written.
- SRV-029 fixed: `state` or `nonce` over 255 characters is answered with `invalid_request` on the registered redirect.
- SRV-030 fixed: ten-address cap enforced on update.
- SRV-031 fixed: IdP discovery, JWKS and token responses are streamed with a 256 KB limit.
- SRV-032 fixed: authenticator codes match `[0-9]{6}` in `mfa.py` and `project_mfa.py`.
- SRV-033 fixed: project people list includes role-only holders (`member: false`, empty `since`).
- SRV-034 fixed: tests for a 500 and a CSRF refusal carrying the security headers.

Tests: full suite 622 passed, 12 skipped; ruff check clean. TypeScript client tests not run (no change to the client).

## Lens DB (database)

New migration `0002_integrity_and_indexes` (0001 untouched). It removes rows that would break a new key, adds Postgres keys as NOT VALID then validates, and rebuilds the tables in batch mode on SQLite.
- DB-011 fixed (c5d58fb): index on `qauth_oidc_grants.client_id`.
- DB-012 fixed (c5d58fb): `client_id` on grants, project members and project MFA now references `qauth_oidc_clients.client_id` ON DELETE CASCADE (plus an index on each). Deleting a project also revokes its open invitations, since redeeming one would need the project row.
- DB-013 fixed (c5d58fb): redemption `invitation_id` FK is ON DELETE CASCADE.
- DB-014 fixed (c5d58fb): redemption `user_id` FK (CASCADE) and index. Redemption rows of already-erased people are removed by the migration.
- DB-015 fixed (c5d58fb): indexes `(actor_id, id)` and `(target_id, id)` on the audit log.
- DB-016 fixed (c5d58fb): composite `(event, occurred_at)` index; it replaces the single-column event index (dropped).
- DB-017 skipped: JSON to JSONB rewrites every row of the audit table under an exclusive lock, and no query uses JSON operators in SQL (reads happen in Python).
- DB-018 fixed (c5d58fb): new `batching.delete_batched`; audit purge, refresh tokens, known addresses, throttle, ephemeral keys and sent mail are deleted 5000 rows at a time, committing per slice.
- DB-019 fixed (c5d58fb): partial index `ix_qauth_sessions_active` on `user_id WHERE revoked_at IS NULL`.
- DB-020 fixed (c5d58fb): password history is pruned to `password_history` rows on each change.
- DB-021 skipped: `/admin/users` documents `offset` and `total`; keyset paging would break that API.
- DB-023 fixed partly (c5d58fb): audit and throttle row counts are cached for 30 s per process; live-session count stays exact.
- DB-024 skipped: already fixed (`PENDING_TTL` expiry in `Outbox.purge`).

## Lens CLI (TypeScript client and web UI)

(Superseded: the parent later ran tsc, the 44 client tests and the 20 e2e specs; all pass.) TypeScript client tests and `tsc` could NOT be run (no node, no `node_modules`, no network; the node image has no `jose` or `typescript`). The e2e specs were not run either. UI scripts were syntax-checked with `node --check`; the Python suite passes (628 passed, 12 skipped).
- CLI-003 fixed: reset and verify links strip the token from the address bar and history after reading it.
- CLI-004 fixed: `safeNext` refuses control characters.
- CLI-005 fixed: admin `run()` uses `explain()` for API errors.
- CLI-006 fixed: a failed refresh clears the person and goes to sign-in (`setSessionLostHandler` in api.js).
- CLI-007 fixed partly: try/catch with an error message and only http(s) addresses accepted. Same-origin cannot be required: the address is the identity provider's, on another site.
- CLI-008 fixed partly: `redirect: "error"` and a `content-length` cap (256 KB key set, 64 KB introspection). The injected `FetchLike` has no body stream, so a server that lies about or omits the length is not capped.
- CLI-009 fixed: `https` required except localhost; `allowInsecureHttp` option opts out (existing tests used `http://x`, changed to https).
- CLI-011 fixed: `invalid` and `input` listeners set and clear `aria-invalid`; `field()` ties hints with `aria-describedby`.
- CLI-012 fixed partly: spellcheck off for email, user name and code fields. The `webauthn` autofill token was not added: passkey sign-in (conditional UI) is not implemented, the token alone does nothing.
- CLI-013 fixed: menu roles dropped (disclosure pattern with `aria-expanded`); e2e uses links.
- CLI-014 fixed: Esc removes the step-up dialog; focus returns to the opener.
- CLI-015 fixed: native confirm dialog (`confirmDialog`, Cancel focused first) before deleting a project (two places) or a single sign-on provider. e2e updated.
- CLI-016 fixed: base font is `.9375rem`.
- CLI-017 fixed: e2e waits for the delete button count instead of a timeout.
- CLI-018 fixed (not run): four specs (hostile next, 401 refresh and lost session, step-up dialog with Esc, CSV export), placed before two-step enrollment so no recovery codes are used.
- CLI-019 fixed (not run): axe loops over every project page and now counts moderate problems too; may reveal moderate findings on first run.
- CLI-021 fixed: `explain(err, "mfa")` says the code did not match, used for second-step forms and the step-up dialog.
- CLI-022 fixed: strings for invalid_code, mfa_enrollment_required, must_change_password, cannot_grant_more_than_you_hold, cannot_manage_admin, cannot_modify_self, role_exists, too_many_keys, last_sign_in_method, no_sso_provider.
- CLI-023 fixed: account panels run inside a try/catch that shows the error.
- CLI-024 fixed: reloads inside actions are awaited (admin, project, sessions, tokens).
- CLI-025 fixed: `prefix` exported from api.js and used for SSO login links, `next` checks and the connection addresses. A test forbids hardcoded `/auth/` in the scripts.
- CLI-026 fixed: step-up buttons are off while a request runs.
- CLI-027 fixed: one module-level click listener for the switcher.
- CLI-028 fixed: `webauthn.KeyError` with wording by DOMException name.
- CLI-029 fixed: `GET /auth/config` gains `password_min_length` (additive); hints and the rule text use it.
- CLI-030 fixed: account activity uses `eventName`.
- CLI-031 fixed: new token box has `role=status`, a copy button and takes focus.
- CLI-032 fixed: shared `copyButton` moved to dom.js, used by both invitation screens.
- CLI-033 fixed: people list failure is shown.
- CLI-034 fixed: radiogroups have an `aria-label`.
- CLI-035 fixed: action columns have a visually hidden "Actions" heading (`.vh`).
- CLI-036 fixed: `--border-strong` is `#80899f` / `#68738a` (at least 3:1 on page and card).
- CLI-037 fixed: placeholder opacity removed (the muted colour itself passes).
- CLI-038 fixed: hero list opacity removed (white on the gradient's lightest stop is 4.47:1, text sits on darker parts).
- CLI-039 fixed: a failed refetch for an unknown `kid` returns the unknown-key result (401). The refetch slot stays spent on purpose, so an outage plus a flood cannot hammer qauth.
- CLI-040 fixed (not run): tests for absent `iat`, `cacheSeconds` above 600 (now clamped to 600 in code), and no stale key set; plus one for the forged-kid outage.
- Also fixed, outside the lens list: CLI-001 (CSV export now goes through `api()`, so it renews tokens and asks for a step-up), needed by the new CSV spec.

## Repository lens (REPO)
- REPO-003 skipped: a fail-under threshold needs a measured baseline and a new dev dependency (pytest-cov); cannot be measured offline.
- REPO-004 fixed: `SECURITY.md` (private reporting via GitHub, no email invented) and `.github/dependabot.yml`. CODEOWNERS not added: needs real owner handles (decision for the maintainers).
- REPO-005 skipped: digests cannot be verified offline; pinning a guessed digest would break builds.
- REPO-006 fixed: `latest` is tagged only when the server tag has no pre-release suffix (release.yml, bash logic tested locally).
- REPO-007 skipped: Dockerfile.dev is bind-mounted over `/app` by `scripts/test.sh`; a non-root user would hit host file ownership problems (dev-only image).
- REPO-008 fixed: `.dockerignore` adds .env*, e2e, examples, audit, design, .claude, load results (server image still builds).
- REPO-009 fixed: db and redis get `cap_drop: ALL`, a minimal `cap_add` and `no-new-privileges`; verified by running postgres:19 and redis:8 with exactly those caps (redis needs SETPCAP too).
- REPO-010 fixed: `.env.*` ignored, `!.env.example` kept.
- REPO-011 fixed: UPGRADING reworded (0001 and 0002 may still change, 0.1.0 listed under Unreleased); changelog left as is.
- REPO-012 fixed: PROJECTS.md and a comment in admin.py say `qauth.user.manage`.
- REPO-013 skipped: the audit gives no detail of which claims in T5/T8/T22 are wrong; needs a manual review against the related fixes.
- REPO-016 fixed: `timeout-minutes` on every job, `concurrency` on all workflows (release never cancels in flight). YAML parses; not run on GitHub.
- REPO-017 skipped: a lockfile needs network access to generate; `npm install` stays.
- REPO-018 skipped: hashed constraints need network (pip-compile) to generate.
- REPO-020 fixed: gitignore adds `scripts/load/results/`, client `dist` and `build-test`, `e2e/playwright-report/`.
- REPO-021 fixed: comment says Postgres 19 and Redis 8.
- REPO-022 fixed: ERRORS.md documents `holders`.
- REPO-023 fixed: CONFIGURATION.md intro points to the existing *AuthKit options* section.
- REPO-024 fixed: README uses `QAUTH_DATABASE_URL`.

## Dead-code lens

- DEAD-001 fixed (a70b5dc): PAGE_PREFIXES removed.
- DEAD-002 fixed (a70b5dc): UrlOut removed.
- DEAD-003 fixed in part (a70b5dc): Passkeys.has_credentials removed (no users). Introspection.enabled and Mfa.remaining_recovery_codes skipped: tests assert public behaviour through them.
- DEAD-004 skipped: assert_not_restricted and Invitations.redemptions are public service API covered by behaviour tests.
- DEAD-005 skipped: since/until are covered by audit tests and the admin route passes filters through.
- DEAD-006 fixed (a70b5dc): _is_secure takes no request.
- DEAD-007 fixed (a70b5dc): unused icon import removed.
- DEAD-008 fixed (a70b5dc): rows array removed.
- DEAD-009 fixed (a70b5dc): emailBox second argument and stray null removed.
- DEAD-010 fixed (a70b5dc): ul.tabs rules removed.
- DEAD-011 fixed (a70b5dc): clear no longer exported.
- DEAD-013 skipped: design/qr/generate.py is a standalone design-exploration script that draws all QR options; not wired to the app.
- DEAD-014 fixed (a70b5dc): p.back rule removed.
- DEAD-015 fixed (a70b5dc): .ico entry removed.
- DEAD-016 fixed (a70b5dc): docstring no longer cites qauth.create_all.

## Lens: remaining lows (code)

Decisions were taken without the user (asleep); each is listed with the default chosen.

- SEC-021 fixed: IdP discovery, JWKS and token requests (`SsoService._json_request`) now check the host with `ensure_public_host` and connect to the checked IP (Host and TLS name kept) when the default client factory is in use; a replaced `client_factory` (tests, custom transports) is left alone. SMTP resolves once (`SmtpMailer._addresses`) and dials that address, with `_host` kept for the TLS check. Side effect: the per-request host check now also applies to `jwks_uri` and `token_endpoint` hosts, not only the issuer.
- SEC-028 fixed: add-member answers 201 with the member list whether or not the email has an account (nothing is added for an unknown one). The UI already reloads the list; its message reads "Done. If that email belongs to an account, the person is now listed." docs/ERRORS.md and docs/PROJECTS.md updated.
- SEC-035 fixed: with email set up, open sign-up for a taken address answers like a new account (201, a stand-in user not stored) and queues an "someone tried to register" notice to the owner; without email it keeps `email_taken` (documented in REGISTRATION.md and ERRORS.md). Invitation sign-up (holder of a secret) still answers `email_taken`.
- SEC-039 fixed: `forgot-p:` counter per (email, caller address) at 3 an hour; `forgot-a:` per-email ceiling at 10 an hour that only counts requests inside a pair quota, so a stranger from one address can neither exceed 3 nor push the ceiling beyond 3. Test replaced by a stranger-versus-owner test and a ceiling test.
- SEC-044 fixed: `src/qauth/data/common_passwords.txt` (about 23,000 lower-cased entries: top passwords, keyboard walks, digit runs, names/words with common suffixes and years, leet variants; generated from memory, no network) loaded once by `passwords.py`. NFKC kept. The `min_length` test now uses a different short string because "abcde" is a common password.
- SEC-083 fixed: new setting `allow_unknown_client_address` (env `QAUTH_ALLOW_UNKNOWN_CLIENT_ADDRESS`, default false). A request with no client address answers `400 client_address_unknown` unless on. No test fixtures needed changes (httpx's ASGI transport supplies an address). Documented in CONFIGURATION.md (unix-socket note) and ERRORS.md.
- SEC-090 fixed: any invitation redeemed through an IdP needs `email_verified`. The central QAuth already emits the user's own `email_verified` flag in ID tokens and userinfo, so no change was needed there; the two loop tests now mark the central user verified (as an admin would with "mark verified"). Operators of a central instance must mark admin-created accounts verified, or the shop cannot onboard them by invitation.
- SEC-095 fixed: `Recovery.forgot_password_check` (awaited: availability and rate limits only) and `forgot_password_send` (lookup, token, mail, audit) which the route runs through `BackgroundTasks` with its own session; `forgot_password` still does both for library callers. Test: the awaited part does the same statements for registered and unknown addresses, performs no account lookup, and writes no token or mail.
- SEC-099 fixed: login keeps the verified-email gate on when email is unavailable, except for `is_admin` accounts; `Email.disable()` of the instance mailer is refused with `409 verified_email_required` while `require_verified_email` or the sign-up rule is on. Re-saving SMTP settings (which switches email off until the test succeeds) is not refused, the login fallback covers it. Tests updated; docs updated.
- SRV-002 fixed (in part by design): typed response models for admin user export and `/auth/me/export`, signup get/put, project view/patch, members, user projects, project invitation create, SSO test and the project authenticator status. Left as free-form on purpose: the OIDC discovery and JWKS documents and introspection (protocol documents with variable shape), and the admin reports and health aggregates (nested counters that change with the features). Wire shape kept; `email_settings` now always lists its keys (null when unset).
- SRV-028 fixed: back-channel logout notices run in an `asyncio` task after the revocation commit (kept in `OidcProvider._notices`, errors logged and a failed delivery is audited as before); `wait_for_logout_notices()` for tests and shutdown. Two tests wait for it.
- DB-023 fixed: audit, throttle and live-session counts share the 30 s per-process cache; audit and throttle use `pg_class.reltuples` on Postgres from 100,000 rows, exact count otherwise. Not run against Postgres by me beyond the service tests (see below).
- CLI-007 fixed: `begin_step_up` refuses (SsoFailed) an authorization URL whose origin differs from the provider issuer's origin; the client keeps its scheme check and error handling. Test added. Login (not step-up) is unchanged, IdPs with a separate authorization host still work there.
- CLI-008 fixed: `FetchLike` gains an optional `body` stream; `readJson` (src/body.ts) reads at most the cap and refuses more with or without content-length; stand-ins without `body` still use `json()`. 45 tests pass in node:22 (one added).
- CLI-012 impossible: `autocomplete="username webauthn"` only makes sense with passkey sign-in at the login form, which does not exist (passkeys are a second step here). Nothing implemented; parent to mark accepted.
- DEAD-003 fixed: `Introspection.enabled` and `Mfa.remaining_recovery_codes` removed; the tests assert the 404 answer and count unused `RecoveryCode` rows directly.

## Lens: remaining lows (repo)
- REPO-005 fixed: python, postgres, redis, grafana/k6 and the Playwright image are written as `tag@sha256:<index digest>` in server/Dockerfile, Dockerfile.dev, docker-compose.yml, scripts/load/docker-compose.yml, scripts/test-services.sh, scripts/smoke-docker.sh, scripts/e2e-ui.sh and CI service images. The server image builds and scripts/smoke-docker.sh passes. The k6 tag is still `latest` (kept so dependabot bumps the digest).
- REPO-018 fixed: server/requirements.in (runtime deps of the library extras plus the server) compiled with pip-tools `--generate-hashes` on python 3.15 into server/requirements.txt; server/Dockerfile installs it with `--require-hashes`, then both local wheels with `--no-deps`. Regeneration command is in the Dockerfile comment. The build-stage `pip install build` is not locked (that stage is discarded).
- REPO-017 fixed: e2e/package-lock.json generated in node:22; scripts/e2e-ui.sh uses `npm ci` (CI runs that script). `bash scripts/e2e-ui.sh`: 20 of 20 passed.
- REPO-007 fixed: Dockerfile.dev has a non-root `dev` user (uid 1000); scripts/test.sh and scripts/test-services.sh run with `--user $(id -u):$(id -g) -e HOME=/tmp`.
- REPO-003 fixed: pytest-cov added to the dev extra. Measured 96% total (637 passed, no Postgres/Redis services); `fail_under = 90` in pyproject.toml, enforced by `pytest --cov` in .github/workflows/ci.yml. scripts/test.sh stays fast; coverage is opt-in with `COVERAGE=1`.
- REPO-013 fixed: docs/THREAT-MODEL.md T5, T8 and T22 rewritten from the code. T5: admins bypass the no-escalation rule, token rights are live-owner then token-scope, a narrow admin token's grant check uses the owner's full rights (SEC-059 not closed), library tokens may be non-expiring. T8: rows commit with the action; failure paths commit their own rows; not every read is audited. T22: one resolve and connect-to-checked-address now covers webhooks, IdP fetches, back-channel logout and SMTP; limits listed (injected clients, allow_private_*, first address only).

## Medium: security batch 1

- SEC-002 verified (+ tightened): `_json_request` already checks the host of every discovery-derived URL (token, JWKS) with `ensure_public_host` (SEC-021) and connects to the checked address; a refusal is now a ValueError so the callback fails with an audited `token_exchange_failed`/`provider_unavailable` instead of a raw 422. A replaced `client_factory` (tests) is still not checked. Test added.
- SEC-003 fixed: project SMTP settings must use port 25/465/587/2525 and not be a private/localhost literal at save time; `SmtpMailer(require_public=True)` refuses private resolved addresses at every connection (covers DNS rebinding and the test button); `smtp_test_failed` reason is the exception class only for projects. New setting `allow_private_smtp` (default false). Instance SMTP unchanged (operator-trusted). Tests added.
- SEC-004 fixed: introspection accepts a project's client id and secret (Basic); the answer is limited to members of that project and to its project-scoped roles. The instance-wide secret is kept for compatibility (trusted backends) and documented as such in TOKEN-CONTRACT.md. Test added.
- SEC-005 fixed: the state cookie carries the session id; step-up marks exactly that session (must belong to the user and not be revoked). Test added.
- SEC-006 fixed: `auth_time` is required for step-up (`step_up_not_fresh` otherwise); the fake IdP now emits it. Test added.
- SEC-007 fixed: member remove and project-MFA reset go through `member_target` (no self, no instance admin unless instance admin, no one whose project roles exceed the caller's). Test added.
- SEC-008 fixed: `reports/export?kind=people` also needs `qauth.user.manage`. Test added.
- SEC-009 fixed: new event `data.exported` (kind user_data, report:<kind>, audit) written for admin and self user-data export, report CSV and audit export; UI label added. Test added.
- SEC-010 fixed: erasure deletes outbox rows to the address, revokes and pseudonymises invitations made out to it, deletes redemption rows. Test added.
- SEC-011 fixed: HTTP `/auth/mfa/enroll` and `/auth/mfa/confirm` need a fresh step-up (library methods unchanged); UI wraps both in the step-up dialog; e2e two-step test confirms the password if asked. Project-authenticator enroll (`/projects/{id}/mfa/*`) not changed (not in the finding).

## Medium: security batch 2

- SEC-012 fixed: `POST /auth/api-tokens` needs a fresh step-up (UI wraps it in the step-up dialog); new setting `api_token_max_days` (default 365) caps expiry and `expires_in_days: null` is refused while it is set (`None` restores the old up-to-3650-days behaviour). Tests: step-up refusal, cap, operator override. Many existing HTTP tests now step up first.
- SEC-013 fixed: recovery codes are 80 bits (`xxxxx-xxxxx-xxxxx-xxxxx`) stored as keyed HMAC (`Mfa._hash_recovery`); old 48-bit SHA-256 codes still redeem once (no migration, column fits). Test for both.
- SEC-014 fixed: `Credentials.check_current_password` (the `pwchange:` throttle, shared budget) used by `mfa.disable` and `request_email_change`. Tests: lockout refuses the right password too.
- SEC-015 fixed: `Sessions.authenticate` ends an impersonation session (`impersonator_inactive`) when the admin is disabled, no longer admin, or has no live non-impersonated session of their own. Test covers sign-out-everywhere, demotion, disable.
- SEC-016 fixed: unknown emails are counted on the same keyed pair/account keys, so lockout and Retry-After look the same. Test compares the two. Note: throttle rows now exist for attacker-chosen addresses (bounded by the per-address rate limit and cleaned by maintenance).
- SEC-017 fixed: `register` re-runs `_check_role`; a role that became unknown or administering is dropped (account created without it, warning logged) instead of failing sign-up. Test.
- SEC-018 fixed: `Accounts.lock_admins` locks all admin rows in id order before `disable_user`, `set_admin` and account erasure. Real Postgres race test (ran in test-services).
- SEC-019 fixed: `BodyLimit` ASGI middleware (installed by `AuthKit.install`, only for the auth prefix) plus `read_capped` for the two form routes; new setting `max_body_bytes` (1 MiB) answers `413 body_too_large`. A chunked body over the cap is counted while read (FastAPI may report that as 400). Test. Products that mount the router without `install` get the cap on the form routes only.
- SEC-055 fixed: new setting `allow_open_bootstrap` (default false); `Accounts.bootstrap` refuses with `setup_token_required` when no `setup_token`. CLI `create-admin` unaffected. Breaking for deployments with neither: documented in CONFIGURATION.md, ERRORS.md, CHANGELOG.md. Test fixtures default it on; server test_ui sets it.
- SEC-056 fixed: both invitation create routes return `token: null` when the invitation was emailed (UI shows "was emailed"); the redeemer of an emailed link still gets a verified address, which is now only reachable from the mailbox. Library `invitations.create` still returns the token (the caller decides). Test.

## Medium: batch 3 (rev 5)

- SEC-057 fixed: with email configured, open sign-up grants its role only after the mailbox is verified (`Signup.grant_pending_role`, on verify-email or reset link); without email it is granted at once. Role re-checked, granted once.
- SEC-058 fixed: `credential_target` guard on reset-mfa, temporary-password, reset-link; non-admin managers cannot act on anyone holding more permissions at any scope.
- SEC-059 fixed: `Rbac._may_grant` also requires the API token's own scopes to cover every pattern of the granted role.
- SEC-060 / SEC-061 fixed: role mutations and invitation `make_admin` need a fresh step-up (UI wrapped); API tokens cannot change roles over HTTP.
- SEC-062 fixed for HTTP routes: `Actor.impersonator_id` and `Actor.of(principal)`; audit rows carry `details.impersonator_id`. Library paths building an Actor from a bare user id cannot see impersonation.
- SEC-063 fixed: self-erasure row uses the pseudonym and no email, IP or user agent.
- SEC-064 PARTLY: docs (DESIGN, THREAT-MODEL, audit.py docstrings) corrected; the separate maintenance DB role is not built, since the app role needs UPDATE/DELETE for erasure and retention. Stays open.
- SEC-065 fixed: with Redis, `claim` succeeds only if Redis and Postgres both agree (one extra write per claim).
- SEC-066 fixed: fallback throttle reads Postgres too while active and for `overlap` seconds after. A lock Redis set that this process never saw stays invisible during an outage.
- SEC-067 fixed: oversize audit details truncated per value; if still too big only `identifier_hash`, `impersonator_id`, `truncated` are kept.
- REPO-001 fixed: new `.github/workflows/security.yml` (pip-audit, npm audit, bandit, gitleaks, trivy). Not yet run; first CI run may surface existing findings.
- REPO-002 fixed: all actions in all workflows pinned to full SHAs (resolved from the GitHub API). gitleaks Docker image is pinned by tag only.
- REPO-014 fixed: publish only from a tag ref; each publish step checks its tag prefix.
- REPO-015 fixed in code: client job uses an `npm` environment and trusted publishing (OIDC), no NPM_TOKEN. TODO for the owner: register the workflow as trusted publisher on npmjs.com and create the `npm` environment.
- REPO-019 fixed: compose `env_file: .env` (`required: false`); needs Compose 2.24+.
- CLI-020 already fixed (`verifier.ts` clamps to 600 s); no change.
- SRV-013 fixed: mailer-less outbox rows pushed back 5 minutes. SRV-014: row marked `sending` and committed before SMTP; crash repeats at most one message after `outbox_send_timeout` (600 s). SRV-015: sinks send only events older than `sink_commit_lag_seconds` (default 10).
- DB-001 fixed: advisory lock around migrations. DB-002 fixed, BREAKING: `QAUTH_AUTO_MIGRATE` defaults to false (documented; compose, smoke, e2e, load scripts set true). DB-003/004: maintenance purges sessions, email tokens, API tokens, invitations. DB-005/006: SQL aggregation, caps and paging. DB-007/008: pool and Redis timeout settings. DB-009/010 already fixed (tests added). DB-022: migration 0003 deactivates extra active keys and adds a partial unique index.
- Outside the audit: `Reports.project()` still loads every matching audit row into memory.
- Verified: `scripts/test.sh` on the merged tree, 676 passed, 15 skipped, ruff clean. Docker smoke/e2e scripts and the new CI workflows were not run. audit/*.html pages not regenerated.

- SEC-064 fixed: optional `QAUTH_MAINTENANCE_DATABASE_URL` (library `q.audit.maintenance_factory`). With it, erasure's audit anonymising (`AuditWriter.anonymise`, run after the account commit; failure is logged, account stays erased) and `AuditWriter.purge` run on that second role, so the app role needs only INSERT and SELECT on `qauth_audit_log`. Unset = old behaviour. Grants in docs/SERVER.md. Test asserts the app session never UPDATEs or DELETEs audit rows. Not run against a real two-role Postgres.

## High (rev 5)
- SEC-001 fixed: SSO never links by email to an account that joined by open sign-up and has not verified its email (`account_email_unverified`). Once the mailbox is verified the link works.
- SEC-054 fixed: (a) adding, changing, deleting or testing an identity provider and the password-login switch need an instance admin plus step-up (`instance_admin_required`), not just settings.manage; (b) an admin is never linked by email (`admin_needs_linked_identity`); (c) new `POST /auth/sso/{slug}/link` / `sso.begin_link`: a signed-in, stepped-up user attaches a provider after re-authenticating at the IdP (auth_time within 120 s), so admins can still get SSO. Breaking for admins who relied on email linking. Project-level SSO settings (`sso_providers` in the project settings route) were not changed. UI has no "link" button yet (API only). Tests added in test_sso.py and test_sso_http.py.

---

# The todo run (items 1 to 13), branch `overnight/todo`

Everything is committed on `overnight/todo` (nothing pushed). The QBase side is on its branch `integration/qauth`. `task.md` has the checklist and one row per commit with the test result.

## What was done
1. Roles for apps and groups removed; an administrator flag on the membership instead (migration `0010`, breaking, in the changelog).
2. Domain ownership proof by DNS TXT (migration `0011`).
3. `qauth rotate-secret` with `QAUTH_SECRET_KEY_PREVIOUS`, a `--check` mode and a documented rollback.
4. One app of a group can ask for two-step / members-only on top of its group.
5. OpenID Connect: `offline_access` refresh tokens, RP-initiated logout, revocation (migration `0012`). QBase: signs people in through QAuth's REST API (`AUTH_PROVIDER=qauth`) and keeps its own roles; `tools/qauth-integration/run.sh` in QBase drives a real QAuth and a real QBase in Docker (35 checks: sign-in, two-step at QAuth, QBase roles, password change, a sign-in ended at QAuth, logout, OIDC with PKCE/refresh/revoke/logout, CORS).
6. Mail links that point to the app (migration `0013`).
7. Allowed origins per app, CORS (migration `0014`).
8. `docs/OWN-SCREENS.md` and a typed example, run against a real server.
9 to 13. One commit for the five UI items, because they rewrite the same screens (vocabulary, group page, settings tabs, scope label, side panel, defaults for new apps).

## Decisions I made without asking
- **Item 1:** the flag is stored on `qauth_project_members.is_admin`; at an app's scope it stands for the built-in `admin` role in the permission checks. `Rbac.assign` now refuses `Scope("project", …)`. A client that asks for the `roles` scope is not refused: the scope is ignored. Open sign-up (QAuth's own too) gives no role at all.
- **Item 2:** a list with domains but none verified accepts nobody (never "anyone"). QAuth's own pool is not subject to it. After upgrading, existing domain rules stop working until verified. DNS is asked with a small stdlib resolver (`qauth/dns.py`), not a new dependency.
- **Item 3:** the rotation re-encrypts in one transaction; recovery-code hashes and audit identifier hashes cannot be re-keyed, so they are looked up under both keys while the previous key is set (documented).
- **Item 5:** a refresh token is bound to the QAuth session it came from (it lives while that session does; using it counts as activity). Access tokens cannot be revoked individually (`unsupported_token_type`). A logout request needs `id_token_hint`. QBase uses the REST way because you asked for its own sign-in screens to stay; its OIDC redirect mode was not built (QAuth's OIDC side is covered by tests and the live check).
- **Item 6:** a template must stay on an origin the app registered. A group with several apps: the oldest app with a template is used when no `client_id` is known.
- **Item 7:** no credentials and no wildcard, ever; pages keep tokens themselves (needs `refresh_in_body`). The allowed set is cached ten seconds per process.
- **Items 9 to 13:** `PROJECTS.md` is renamed `APPS.md`. The instance default for two-step is now **copied** into new apps and groups; existing apps still on `inherit` keep following it. Internal names (URLs, API fields, `rlm`, JS identifiers like `projectView`) were left.

## Things to check when you are back
- **Migration `0010` is destructive** for roles other than administrators at an app's scope (dropped, as the todo says). Back up before upgrading a real instance. It was run against Postgres only on an empty database (the e2e server start); the data path is covered on SQLite by a test.
- The secret rotation and the domain re-check were tested on SQLite; the SQL is plain, but not run on Postgres with data.
- Item 6 was not exercised against QBase: QBase has no verify/reset pages of its own in QAuth mode (QAuth's own pages do that), so only QAuth's side is tested.
- `docs/` outside the user-facing ones (`DESIGN.md`, `PLAN.md`, `QPLAN-INTEGRATION.md`, `THREAT-MODEL.md`, `UPGRADING.md`) still say "product" for a program that embeds the library; I left those on purpose.
- Two old browser tests were stale before my work (a passkey button on the sign-in page, a renamed field) and are fixed.
- In QBase, drizzle's `meta/0032_snapshot.json` was not generated (the journal and the SQL are there; run `npm run db:generate` once to refresh the snapshot).
