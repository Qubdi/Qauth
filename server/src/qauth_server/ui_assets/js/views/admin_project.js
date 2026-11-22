// SPDX-License-Identifier: Apache-2.0
// One app's own choices. Each of two-step verification, single sign-on and email either follows
// the instance setting (the default) or is decided for this app alone.
import { h, mount, field, message, pill } from "../dom.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { action, state, withStepUp } from "../shell.js";

const v = (id) => document.getElementById(id)?.value ?? "";

/** A group of radio buttons; `current` is the saved value. Returns the element and a reader. */
export function choices(name, current, options) {
  const box = h("div", { class: "choices", role: "radiogroup" }, options.map(([value, title, text, extra]) =>
    h("label", { class: "choice" },
      h("input", { type: "radio", name, value, checked: value === current }),
      h("span", {}, h("strong", {}, title), text ? h("span", { class: "hint" }, text) : null, extra || null))));
  return { box, value: () => box.querySelector("input:checked")?.value };
}

export async function projectView(body, box, clientId, notice) {
  const out = h("div", {});
  mount(body, out);
  const redraw = (text) => projectView(body, box, clientId, text);
  let p;
  try { p = await api(`/admin/projects/${clientId}`); } catch (err) {
    mount(body, message("error", err instanceof ApiError ? explain(err) : "Could not load this app."));
    return;
  }
  const providers = await api("/admin/sso-providers").catch(() => []);
  // ---- two-step verification ----
  const defaultWord = p.mfa_default === "required" ? "required" : "not required";
  const mfa = choices("mfa", p.mfa, [
    ["inherit", "Follow the instance setting", `Currently ${defaultWord} for apps that have not chosen.`],
    ["required", "Required for this app", "People must have two-step verification set up before they can open it."],
    ["off", "Not required for this app", "People can open it without two-step verification."]]);
  const mfaCard = h("div", { class: "card" },
    h("h2", {}, "Two-step verification (2FA)"),
    h("p", { class: "hint" }, "Now: ", pill(p.mfa_required ? "required" : "not required", p.mfa_required ? "ok" : ""), " for this app."),
    mfa.box,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { mfa: mfa.value() } }));
      await redraw("Two-step verification choice saved.");
    }) }, "Save")));

  // ---- single sign-on ----
  const pickBox = h("div", { class: "pick" }, providers.length
    ? providers.map((s) => h("label", {}, h("input", { type: "checkbox", value: s.slug, checked: p.sso.providers.includes(s.slug) }), ` ${s.label}`, s.enabled ? null : h("span", { class: "hint" }, " (off)")))
    : h("p", { class: "hint" }, "No providers are set up yet. Add one under Single sign-on."));
  const sso = choices("sso", p.sso.mode, [
    ["inherit", "Follow the instance", "Every provider that is turned on can sign people in to this app."],
    ["selected", "Only these providers", "Choose which ones below.", pickBox],
    ["none", "No single sign-on", "People sign in with their password only."]]);
  const ssoCard = h("div", { class: "card" },
    h("h2", {}, "Single sign-on"),
    h("p", { class: "hint" }, "People can sign in to this app with: ", p.sso_effective.length ? p.sso_effective.join(", ") : "no single sign-on provider"),
    sso.box,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      const chosen = [...pickBox.querySelectorAll("input:checked")].map((i) => i.value);
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { sso: { mode: sso.value(), providers: chosen } } }));
      await redraw("Single sign-on choice saved.");
    }) }, "Save")));

  // ---- email ----
  const own = p.email_settings || {};
  const smtp = h("form", { class: "subform", onsubmit: action(out, async () => {
    await withStepUp(() => api(`/admin/projects/${clientId}/email`, { method: "PUT", body: { host: v("pe-host"), port: Number(v("pe-port")), sender: v("pe-from"), username: v("pe-user"), password: v("pe-pass") || null, security: v("pe-sec") } }));
    await redraw("Saved. Send a test message to turn it on.");
  }) },
    h("h3", {}, "This app's own mail server"),
    h("div", { class: "grid-2" }, field("pe-host", "Mail server", { value: own.host || "", placeholder: "smtp.example.com", required: true }),
      field("pe-port", "Port", { type: "number", value: own.port || 587, required: true })),
    h("div", { class: "grid-2" }, field("pe-from", "Send from", { type: "email", value: own.sender || "", required: true }),
      h("div", {}, h("label", { for: "pe-sec" }, "Connection"), h("select", { id: "pe-sec" },
        [["starttls", "STARTTLS (usually port 587)"], ["ssl", "SSL/TLS (usually port 465)"], ["none", "None (testing only)"]].map(([val, text]) => h("option", { value: val, selected: (own.security || "starttls") === val }, text))))),
    h("div", { class: "grid-2" }, field("pe-user", "Username", { value: own.username || "", autocomplete: "off" }),
      field("pe-pass", "Password", { type: "password", autocomplete: "new-password" }, own.password_set ? "A password is saved. Leave blank to keep it." : "")),
    h("p", { class: "row" }, h("button", { type: "submit" }, "Save mail server"),
      own.host ? pill(own.enabled ? "tested and ready" : "not tested yet", own.enabled ? "ok" : "warn") : null),
    own.host ? h("div", { class: "grid-2" },
      field("pe-test", "Send a test message to", { type: "email", placeholder: "you@example.com" }),
      h("div", { class: "end-self" }, h("button", { type: "button", onclick: action(out, async () => {
        const to = v("pe-test").trim();
        if (!to) throw new Error("Type the address to send the test message to.");
        await withStepUp(() => api(`/admin/projects/${clientId}/email/test`, { method: "POST", body: { to } }));
        await redraw("The test message was delivered. This mail server is ready.");
      }) }, "Send a test message"))) : null);
  const email = choices("email", p.email, [
    ["inherit", "Follow the instance", state.config?.email ? "Uses the instance's mail server." : "The instance has no email set up, so this app sends none."],
    ["own", "This app's own mail server", "Invitations for this app are sent from its own address."],
    ["off", "No email for this app", "Invitations are only shown as a link to copy."]]);
  const emailCard = h("div", { class: "card" },
    h("h2", {}, "Email"),
    email.box, smtp,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { email: email.value() } }));
      await redraw("Email choice saved.");
    }) }, "Save email choice")));

  if (notice) mount(out, message("ok", notice));
  mount(body, out,
    h("p", { class: "back" }, h("a", { href: "/admin/settings/shared-login", "data-link": true }, "← All apps")),
    h("div", { class: "card tone" }, h("p", {}, h("strong", {}, p.name), " ", h("span", { class: "hint mono" }, p.client_id)),
      h("p", { class: "hint" }, "Nothing here is global unless you leave it on “Follow the instance”. A choice made here applies to this app only.")),
    mfaCard, ssoCard, emailCard);
}

/** The instance-wide default that apps follow until they choose. */
export async function defaultsCard(out, redraw) {
  const d = await api("/admin/app-defaults");
  const mfa = choices("dflt-mfa", d.mfa, [
    ["off", "Not required", "Apps accept people without two-step verification unless an app asks for it."],
    ["required", "Required", "Apps ask for it unless an app has chosen otherwise."]]);
  return h("div", { class: "card" },
    h("h2", {}, "Defaults for all apps"),
    h("p", { class: "hint" }, "Two-step verification. Any app can choose differently on its own page."),
    mfa.box,
    h("p", {}, h("button", { type: "button", onclick: action(out, async () => {
      await withStepUp(() => api("/admin/app-defaults", { method: "PUT", body: { mfa: mfa.value() } }));
      mount(out, message("ok", "Default saved.")); redraw();
    }) }, "Save default")));
}
