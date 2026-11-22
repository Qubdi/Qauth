# Overnight notes (branch overnight/ui-polish-and-low-audit)

## Step 1 - frontend
- Dropdowns: closed state gets one look everywhere; the open list uses `appearance: base-select` where supported (Chrome), native list elsewhere. No JS change.
- Fixed: radio-card spacing (specificity clash), `a.chip` look, report meter alignment, lone-button min-width in filter rows, checkbox left margin, SSO step cards top alignment, empty-box spacing.
- modern-web-guidance could not run (`npx` not installed); applied platform knowledge instead.
- Checked with Playwright screenshots (desktop 1280, mobile 390, light/dark for dropdown). server/tests/test_ui.py passes.

## Step 2 - low audit findings
(see below)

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
