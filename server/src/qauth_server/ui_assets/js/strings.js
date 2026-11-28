// SPDX-License-Identifier: Apache-2.0
// The built-in UI is English only and is not set up for translation: this file holds the error messages and password rules,
// and the rest of the page text is written in the views. To show another language, build your own screens on the REST API (docs/SERVER.md).
/** Filled in from /config once it is loaded. */
export const policy = {
  minLength: 12,
  rules: null, // what GET /auth/config says (the app's own, with ?client_id=)
  hint() {
    const r = this.rules || {};
    const need = [r.capital !== false ? "a capital letter" : null, r.number !== false ? "a number" : null, r.symbol !== false ? "a symbol" : null].filter(Boolean);
    const list = need.length > 1 ? `${need.slice(0, -1).join(", ")} and ${need.at(-1)}` : need[0];
    return `At least ${this.minLength} characters${list ? `, with ${list}` : ""}.`;
  },
};
export const S = {
  errors: {
    invalid_code: "That code is not valid. Check it and try again.",
    mfa_enrollment_required: "Two-step verification is required. Set it up first.",
    must_change_password: "Choose a new password first.",
    cannot_grant_more_than_you_hold: "You cannot give more access than you have yourself.",
    cannot_manage_admin: "Only an administrator of the whole service can do that to an administrator.",
    pool_private: "That is about an app's own people, which QAuth's administrators cannot see.",
    realm_has_users: "That group or app still has people, and people never move between groups. This works only while it has none.",
    realm_has_apps: "That group still has apps. Move or delete them first.",
    realm_not_found: "That group no longer exists.",
    invalid_password_rules: "Those password rules are not allowed. The minimum length is 8 to 200, and the other numbers must be in range.",
    admin_only_in_instance: "Only QAuth's own people can be administrators of QAuth.",
    cannot_modify_self: "Use your own account pages for that, not the administration screen.",
    role_exists: "A role with that name already exists.",
    too_many_keys: "You already have ten security keys. Remove one first.",
    last_sign_in_method: "That would leave nobody able to sign in. Keep at least one way to sign in.",
    no_sso_provider: "Add a single sign-on provider before turning off password sign-in.",
    sso_not_verified: "Sign in to this app once through one of its single sign-on providers first, so you know it works before passwords are turned off.",
    invalid_retention: "Keep a log for between 30 and 3650 days.",
    invalid_lifecycle_uri: "That address is not allowed. Use an https address that is reachable from the internet.",
    password_login_disabled: "This app's people sign in with single sign-on only.",
    invalid_credentials: "That email and password do not match, or sign-in is temporarily locked. Try again in a moment.",
    invalid_token: "Your session has ended. Please sign in again.",
    token_expired: "Your session has ended. Please sign in again.",
    mfa_required: "Enter the code from your authenticator app, or a recovery code.",
    step_up_required: "Please confirm your password first.",
    invalid_project_policy: "That choice is not valid. If you chose specific providers, tick at least one.",
    unknown_project: "That app is not registered here.",
    smtp_not_tested: "Send a test message with this app's mail server first. It is only used once a test succeeds.",
    weak_password: "That password is not strong enough.",
    password_unchanged: "Choose a password you have not used just now.",
    invitation_invalid: "This invitation is not valid. It may have expired or already been used.",
    sso_failed: "Single sign-on did not work. Try again, or use another way to sign in.",
    sso_not_invited: "You signed in at your company, but you have no account here yet. Ask for an invitation.",
    link_invalid: "This link is not valid any more. Request a new one.",
    not_available: "This is not available here.",
    forbidden: "You are not allowed to do that.",
    rate_limited: "Too many attempts. Wait a little and try again.",
    email_taken: "An account with that email already exists.",
    no_password_account: "This person signs in through their company login and has no password to reset.",
    invalid_email: "That does not look like an email address.",
    last_admin: "You cannot remove the last administrator.",
    aal2_required: "This needs both steps. Confirm with your authenticator code or security key.",
    domain_not_verified: "That record was not found. Publish the TXT record shown and try again in a few minutes.",
    dns_unavailable: "The domain could not be looked up just now. Try again in a moment.",
    invalid_domain: "That is not a valid domain name.",
    email_domain_not_allowed: "Sign-up is limited to certain email domains, and yours is not one of them.",
    signup_disabled: "Creating an account is not open here. You need an invitation.",
    invalid_signup_settings: "Those registration settings are not allowed.",
    email_not_set_up: "Set up email first. Nobody could verify an address without it.",
    invalid_report_period: "Choose a period of 1 to 90 days.",
    email_not_verified: "Verify your email address first. Check your inbox.",
    network: "The network did not answer. Check your connection and try again.",
    setup_token_invalid: "That setup token is not right. Copy it again from the server's settings.",
    setup_token_required: "Enter the setup token from the server's settings.",
    invalid_origin: "That address is not allowed as an origin. Use the scheme, host and optional port only, such as https://app.example.com.",
    smtp_test_failed: "The test message could not be sent. Check the mail server details and try again.",
    auto_create_needs_domains: "Creating accounts automatically needs at least one verified domain.",
    too_many_rows: "That file has too many rows. Split it and upload it in parts.",
    csrf_failed: "Something went wrong. Reload the page and try again.",
  },
  // PRIV-305: the links under the sign-in and sign-up forms (set with QAUTH_PRIVACY_URL / QAUTH_TERMS_URL)
  legal: { privacy: "Privacy policy", terms: "Terms of use", signUpNotice: "By creating an account you agree to the" },
  profile: { name: "Your name" },
  // shown when a code was refused during a second step: the account is not in doubt, the code is
  mfaErrors: { invalid_credentials: "That code did not match, or too many wrong tries. Check it and try again in a moment." },
  webauthn: {
    NotAllowedError: "The security key request was cancelled or timed out. Try again.",
    InvalidStateError: "This security key is already registered, or cannot be used here.",
    NotSupportedError: "This browser or key cannot do that.",
    SecurityError: "The browser refused to use a security key on this address.",
    default: "The security key did not work. Try again.",
  },
  rules: {
    min_length: () => `at least ${policy.minLength} characters`, too_long: "shorter than 1024 characters",
    uppercase: "a capital letter", number: "a number", symbol: "a symbol, such as ! or #",
    contains_email_name: "not containing your email name", too_common: "not a very common password",
    all_same_char: "not one repeated character", breached: "not found in known data breaches",
    recently_used: "different from your recent passwords",
  },
};
/** `context` "mfa" is for a second-step code, where "invalid_credentials" means a wrong code. */
export function explain(err, context) {
  const rule = (r) => (typeof S.rules[r] === "function" ? S.rules[r]() : S.rules[r] || r);
  const known = (context === "mfa" && S.mfaErrors[err.code]) || S.errors[err.code];
  if (err.code === "weak_password" && err.extra.rules) return `Password must be: ${err.extra.rules.map(rule).join(", ")}.`;
  if (err.retryAfter) return `${known || S.errors.rate_limited} (try again in ${err.retryAfter} seconds)`;
  return known || "Something went wrong. Please try again.";
}
