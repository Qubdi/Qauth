// SPDX-License-Identifier: Apache-2.0
// All visible wording lives here, so a translation is one file.
export const S = {
  errors: {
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
    email_domain_not_allowed: "Sign-up is limited to certain email domains, and yours is not one of them.",
    signup_disabled: "Creating an account is not open here. You need an invitation.",
    invalid_signup_settings: "Those registration settings are not allowed. A role that can administer cannot be given to people who sign themselves up.",
    email_not_set_up: "Set up email first. Nobody could verify an address without it.",
    invalid_report_period: "Choose a period of 1 to 90 days.",
    email_not_verified: "Verify your email address first. Check your inbox.",
    csrf_failed: "Something went wrong. Reload the page and try again.",
  },
  rules: {
    min_length: "at least 10 characters", too_long: "shorter than 1024 characters",
    contains_email_name: "not containing your email name", too_common: "not a very common password",
    all_same_char: "not one repeated character", breached: "not found in known data breaches",
    recently_used: "different from your recent passwords",
  },
};
export function explain(err) {
  if (err.code === "weak_password" && err.extra.rules) return `Password must be: ${err.extra.rules.map((r) => S.rules[r] || r).join(", ")}.`;
  if (err.retryAfter) return `${S.errors[err.code] || S.errors.rate_limited} (try again in ${err.retryAfter} seconds)`;
  return S.errors[err.code] || "Something went wrong. Please try again.";
}
