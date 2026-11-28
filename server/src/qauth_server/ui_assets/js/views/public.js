// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, icon, passwordInput } from "../dom.js";
import { api, ApiError, prefix, setToken } from "../api.js";
import { S, explain, policy } from "../strings.js";
import { action, loadConfig, loadMe, navigate, state } from "../shell.js";
import * as webauthn from "../webauthn.js";

// Only a path on this site: no "//host", no backslash, and no control characters (a tab or newline
// in front of the slashes is dropped by the browser's URL parser, and makes pushState throw).
const safeNext = (value) => (value && value.startsWith("/") && !value.startsWith("//") && !value.includes("\\") && !/[\u0000-\u001f\u007f]/.test(value) ? value : "/account");

// PRIV-305: the operator's privacy policy and terms, when set. Only an http(s) address becomes a link.
function legalLinks() {
  const link = (url, text) => (typeof url === "string" && /^https?:\/\//i.test(url) ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text) : null);
  const items = [link(state.config?.privacy_url, S.legal.privacy), link(state.config?.terms_url, S.legal.terms)].filter(Boolean);
  if (!items.length) return null;
  return h("p", { class: "legal hint" }, items.flatMap((a, i) => (i ? [" \u00b7 ", a] : [a])));
}

async function signedIn(result, next) {
  setToken(result.access_token);
  try { await loadMe({ strict: true }); } catch (err) { setToken(null); throw err; }  // not a silent bounce to the form
  if (result.must_change_password) return navigate("/account/security?notice=password", { replace: true });
  if (result.mfa_enrollment_required) return navigate("/account/two-step?notice=mfa", { replace: true });
  const dest = safeNext(next);
  // an address served by the API (the OpenID Connect authorize step) needs a real page load
  if (dest.startsWith(`${prefix}/`)) { location.assign(dest); return null; }
  return navigate(dest, { replace: true });
}

export async function loginView({ query }) {
  // an app sent the person here: they sign in among that app's people, not QAuth's own
  const clientId = query.get("client_id") || undefined;
  await loadConfig(clientId, { reuse: true });
  if (state.me && !clientId) return navigate("/account", { replace: true });
  const box = h("div", {});
  const body = h("div", {});
  if (state.config.setup && !clientId) return setupView(box, body);
  const sso = state.config.sso_providers || [];
  if (query.get("error")) mount(box, message("error", explain({ code: query.get("error"), extra: {} })));
  if (query.get("notice") === "registered") mount(box, message("ok", "Your account is ready. Sign in."));
  if (query.get("notice") === "verify") mount(box, message("ok", "Your account is ready. We sent a link to your email. Open it to verify your address, then sign in."));
  if (query.get("notice") === "reset") mount(box, message("ok", "Your password was changed. Sign in with it."));
  const next = query.get("next");

  function passwordForm() {
    return h("form", { class: "signin-form", onsubmit: action(box, async () => {
      stopAutofill(); // a typed sign-in replaces the pending passkey offer
      let r;
      try { r = await api("/login", { method: "POST", auth: false, body: { email: $v("email"), password: $v("password"), client_id: clientId } }); }
      catch (err) { startAutofill(); throw err; } // a failed attempt must not end the passkey offer
      if (r.status === "mfa_required") return mfaStep(r);
      return signedIn(r, next);
    }) },
      field("email", "Email", { type: "email", autocomplete: state.config.passkeys && webauthn.supported() ? "username webauthn" : "username", required: true }),
      passwordField(),
      state.config.password_reset ? h("p", { class: "forgot" }, h("a", { href: clientId ? `/forgot-password?client_id=${encodeURIComponent(clientId)}` : "/forgot-password", "data-link": true }, "Forgot your password?")) : null,
      h("p", {}, h("button", { class: "primary", type: "submit" }, "Sign in")));
  }
  // a passkey signs in on its own: the browser lists the ones it holds for this site, nobody types an email
  function passkeyButton() {
    if (!state.config.passkeys || !webauthn.supported()) return null;
    return h("p", {}, h("button", { type: "button", class: "primary", onclick: action(box, async () => {
      stopAutofill(); // only one passkey request can be open at a time
      try {
        const { options, state: st } = await api("/passkey/options", { method: "POST", auth: false, body: { client_id: clientId } });
        const credential = await webauthn.get(options);
        try {
          return await signedIn(await api("/passkey/login", { method: "POST", auth: false, body: { state: st, credential, client_id: clientId } }), next);
        } catch (err) {
          if (err?.status === 401) webauthn.signalUnknown(credential.id); // the key is not registered here
          throw err;
        }
      } catch (err) { startAutofill(); throw err; } // cancelled or failed: offer the passkeys in autofill again
    }) }, "Sign in with a passkey"));
  }
  // Passkeys in the browser's autofill: the email field offers the ones it holds for this site, so
  // a person who knows the way finds a passkey without a button. The wait ends when a typed sign-in
  // or the button takes over, and is renewed before the challenge expires (5 minutes).
  let autofill = null;
  function stopAutofill() { if (autofill) { autofill.stopped = true; autofill.abort(); autofill = null; } }
  async function startAutofill() {
    if (!state.config.passkeys || !(await webauthn.conditionalAvailable())) return;
    let email = null;
    for (let tries = 0; tries < 30 && !(email = document.getElementById("email")); tries++) await new Promise((r) => setTimeout(r, 100)); // the page is put on screen just after this
    if (!email) return;
    email.setAttribute("autocomplete", "username webauthn");
    while (document.getElementById("email") === email) {
      const ctl = autofill = new AbortController();
      const timer = setTimeout(() => ctl.abort(), 240000);
      try {
        const { options, state: st } = await api("/passkey/options", { method: "POST", auth: false, body: { client_id: clientId } });
        const credential = await webauthn.get(options, { conditional: true, signal: ctl.signal });
        clearTimeout(timer);
        autofill = null;
        const done = await api("/passkey/login", { method: "POST", auth: false, body: { state: st, credential, client_id: clientId } });
        return await signedIn(done, next);
      } catch (err) {
        clearTimeout(timer);
        if (ctl.stopped) return; // replaced by a typed sign-in or the button
        if (ctl.signal.aborted) continue; // renewed
        if (err instanceof ApiError) mount(box, message("error", explain(err)));
        return;
      }
    }
  }
  function passwordStep() {
    const passwordsOff = state.config.password_login === false;
    const ssoButtons = sso.map((p) => h("p", {}, h("a", { class: "button", href: `${prefix}/sso/${p.slug}/login?next=${encodeURIComponent(safeNext(next))}` }, `Sign in with ${p.label}`)));
    mount(body,
      passkeyButton(),
      state.config.passkeys && webauthn.supported() && (!passwordsOff || state.config.password_break_glass) ? h("div", { class: "divider" }, h("span", {}, "or")) : null,
      // passwords are off here: single sign-on leads, and the app's administrators (who keep a
      // password as a way back in if the provider breaks) find it under a fold
      passwordsOff ? ssoButtons : null,
      passwordsOff && state.config.password_break_glass ? h("details", { class: "fold" }, h("summary", {}, "Administrator sign-in with a password"), passwordForm()) : null,
      passwordsOff ? null : passwordForm(),
      !passwordsOff && sso.length ? h("div", { class: "divider" }, h("span", {}, "or")) : null,
      passwordsOff ? null : ssoButtons,
      state.config.signup_mode === "open" ? h("p", { class: "alt" }, "New here? ", h("a", { href: clientId ? `/register?client_id=${encodeURIComponent(clientId)}` : "/register", "data-link": true }, "Create an account")) : null,
      legalLinks());
  }
  function passwordField() {
    const input = h("input", { id: "password", name: "password", type: "password", autocomplete: "current-password", required: true });
    const toggle = h("button", { type: "button", class: "reveal", "aria-pressed": "false", "aria-label": "Show password", onclick: () => {
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      toggle.setAttribute("aria-pressed", String(show));
      toggle.replaceChildren(icon(show ? "eye-off" : "eye"));
    } }, icon("eye"));
    return h("div", {}, h("label", { for: "password" }, "Password"), h("div", { class: "pw" }, input, toggle));
  }
  function $v(id) { return document.getElementById(id).value; }

  function mfaStep(r) {
    const methods = r.methods || [];
    mount(body,
      h("form", { onsubmit: action(box, async () => {
        const done = await api("/mfa/verify", { method: "POST", auth: false, body: { ticket: r.mfa_ticket, code: $v("code").trim() } });
        return signedIn(done, next);
      }, { ctx: "mfa" }) },
        h("p", {}, methods.includes("email") ? "You are signing in from somewhere new. Enter the 6-digit code we emailed you." : methods.includes("totp") ? "Enter the 6-digit code from your authenticator app, or a recovery code." : "Enter one of your recovery codes."),
        field("code", "Code", { autocomplete: "one-time-code", inputmode: methods.includes("email") && !methods.includes("totp") ? "numeric" : "text", required: true }),
        h("p", { class: "row" },
          h("button", { class: "primary", type: "submit" }, "Verify"),
          methods.includes("webauthn") && webauthn.supported() ? h("button", { type: "button", onclick: action(box, async () => {
            const cred = await webauthn.get(r.webauthn_options);
            const done = await api("/mfa/verify", { method: "POST", auth: false, body: { ticket: r.mfa_ticket, webauthn: cred } });
            return signedIn(done, next);
          }, { ctx: "mfa" }) }, "Use a security key") : null)));
    document.getElementById("code").focus();
  }

  passwordStep();
  startAutofill();
  return { title: "Sign in", lead: "Welcome back. Enter your details to continue.", hero: true, nodes: [box, body] };
}

/** First run: nobody has an account yet, so the sign-in page offers to create the administrator. */
function setupView(box, body) {
  const v = (id) => document.getElementById(id).value;
  mount(body, h("form", { onsubmit: action(box, async () => {
    await api("/bootstrap", { method: "POST", auth: false, body: { email: v("email"), password: v("password"), display_name: v("name"), setup_token: state.config.setup_token_required ? v("token").trim() : undefined } });
    await loadConfig();
    return navigate("/login?notice=registered", { replace: true });
  }) },
    state.config.setup_token_required ? field("token", "Setup token", { autocomplete: "off", required: true }, "The setup token from the server settings.") : null,
    field("email", "Email", { type: "email", autocomplete: "username", required: true }),
    field("name", "Your name", { autocomplete: "name" }),
    passwordInput("password", "Password", "new-password", policy.hint()),
    h("p", {}, h("button", { class: "primary", type: "submit" }, "Create administrator"))));
  return { title: "Set up", lead: "Nobody has an account yet. Create the first administrator.", hero: true, nodes: [box, body] };
}

export async function registerView({ query }) {
  // an app's own people can be let in to sign up too: the page then knows which app it is for
  const app = query.get("client_id") || "";
  await loadConfig(app || undefined, { reuse: true });
  const invite = query.get("invite") || "";
  if (invite) stripToken(); // the token is in memory now; keep it out of the address bar and history
  const box = h("div", {});
  const open = state.config.signup_mode === "open";
  if (state.me && !invite) return navigate("/account", { replace: true });
  if (!invite && !open) return { title: "Create your account", narrow: true, nodes: [h("p", {}, state.config.signup_mode === "closed" ? "Creating accounts is closed here. Ask the person who runs this service." : "You need an invitation link to create an account. Ask the person who runs this service.")] };
  const form = h("form", { onsubmit: action(box, async () => {
    const v = (id) => document.getElementById(id).value;
    const made = await api("/register", { method: "POST", auth: false, body: { token: invite || undefined, client_id: !invite && app ? app : undefined, email: v("email"), password: v("password"), display_name: v("name") } });
    // someone invited to an app, or signing up to it, signs in among that app's people
    const to = made.client_id ? `&client_id=${encodeURIComponent(made.client_id)}` : "";
    return navigate(`/login?notice=${!invite && state.config.email ? "verify" : "registered"}${to}`, { replace: true });
  }) },
    field("email", "Email", { type: "email", autocomplete: "username", required: true }),
    field("name", "Your name", { autocomplete: "name" }),
    passwordInput("password", "Password", "new-password", policy.hint()),
    h("p", {}, h("button", { class: "primary", type: "submit" }, "Create account")),
    legalLinks());
  return { title: "Create your account", lead: invite ? "You were invited. Choose how you will sign in." : "It takes a minute.", narrow: true, nodes: [box, form] };
}

export async function forgotView({ query }) {
  const clientId = query.get("client_id") || undefined;
  await loadConfig(clientId, { reuse: true });
  const box = h("div", {});
  if (state.config.password_reset === false) return { title: "Forgot password", narrow: true, nodes: [h("p", {}, "Email is not set up here. Ask an administrator to reset your password.")] };
  const form = h("form", { onsubmit: action(box, async () => {
    await api("/forgot-password", { method: "POST", auth: false, body: { email: document.getElementById("email").value, client_id: clientId } });
    mount(box, message("ok", "If there is an account for that address, a link to choose a new password is on its way."));
  }) }, field("email", "Email", { type: "email", autocomplete: "username", required: true }),
  h("p", {}, h("button", { class: "primary", type: "submit" }, "Send the link")));
  return { title: "Forgot password", narrow: true, nodes: [box, form] };
}

export async function resetView({ query }) {
  const token = query.get("token") || "";
  stripToken();
  const box = h("div", {});
  const form = h("form", { onsubmit: action(box, async () => {
    const v = (id) => document.getElementById(id).value;
    await api("/reset-password", { method: "POST", auth: false, body: { token, new_password: v("password") } });
    return navigate("/login?notice=reset", { replace: true });
  }) },
  passwordInput("password", "New password", "new-password", policy.hint()),
  h("p", {}, h("button", { class: "primary", type: "submit" }, "Change password")));
  return { title: "Choose a new password", narrow: true, nodes: [box, token ? form : h("p", {}, "This link is incomplete. Request a new one.")] };
}

/** A link from an email carries a one-time token: keep it out of the address bar and the history. */
function stripToken() { history.replaceState(history.state, "", location.pathname); }

async function confirmLink(path, query, title, okText) {
  const box = h("div", {}, h("p", {}, "Checking the link…"));
  const token = query.get("token");
  stripToken();
  (async () => {
    try { await api(path, { method: "POST", auth: false, body: { token } }); mount(box, message("ok", okText)); }
    catch (err) { mount(box, message("error", err instanceof ApiError ? explain(err) : "That did not work.")); }
  })();
  return { title, narrow: true, nodes: [box, h("p", {}, h("a", { href: "/login", "data-link": true }, "Go to sign in"))] };
}
export const verifyEmailView = ({ query }) => confirmLink("/verify-email", query, "Verify your email", "Your email address is verified.");
export const confirmChangeView = ({ query }) => confirmLink("/confirm-email-change", query, "Confirm your new email", "Your email address was changed.");
