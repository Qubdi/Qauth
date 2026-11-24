// SPDX-License-Identifier: Apache-2.0
// One app's own choices. Each of two-step verification, single sign-on and email either follows
// the instance setting (the default) or is decided for this app alone.
import { h, mount, field, message, pill } from "../dom.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { action, state, withStepUp } from "../shell.js";

const v = (id) => document.getElementById(id)?.value ?? "";

/** A group of radio buttons; `current` is the saved value. Returns the element and a reader. */
const GROUP_NAMES = { mfa: "Two-step verification", sso: "Single sign-on", email: "Email", access: "Who can open this project", "dflt-mfa": "Default two-step verification", "signup-mode": "Who can create an account" };
export function choices(name, current, options) {
  const box = h("div", { class: "choices", role: "radiogroup", "aria-label": GROUP_NAMES[name] || name }, options.map(([value, title, text, extra]) =>
    h("label", { class: "choice" },
      h("input", { type: "radio", name, value, checked: value === current }),
      h("span", {}, h("strong", {}, title), text ? h("span", { class: "hint" }, text) : null, extra || null))));
  return { box, value: () => box.querySelector("input:checked")?.value };
}

/** One project's people ("people") or its sign-in settings ("settings"). */
export async function projectView(body, box, clientId, notice, part = "settings") {
  const out = h("div", {});
  mount(body, out);
  const redraw = (text) => projectView(body, box, clientId, text, part);
  let p;
  try { p = await api(`/admin/projects/${clientId}`); } catch (err) {
    mount(body, message("error", err instanceof ApiError ? explain(err) : "Could not load this app."));
    return;
  }
  const providers = await api("/admin/sso-providers").catch(() => p.providers.map((x) => ({ ...x, enabled: true })));
  // ---- two-step verification ----
  const defaultWord = p.mfa_default === "required" ? "required" : "not required";
  const mfa = choices("mfa", p.mfa, [
    ["inherit", "Follow the instance setting", `Currently ${defaultWord} for apps that have not chosen.`],
    ["required", "Required for this app", "People set up an authenticator for this app and enter its code when they sign in to it."],
    ["off", "Not required for this app", "People can open it without two-step verification."]]);
  const mfaCard = h("div", { class: "card" },
    h("h2", {}, "Two-step verification (2FA)"),
    h("p", { class: "hint" }, "Each person sets up an authenticator for this project only, with its own QR code."),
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

  // ---- password rules ----
  // A project only adds to the instance rules; everything it leaves blank or unticked follows them.
  const pw = p.password, base = p.password_instance, now = p.password_effective;
  const num = (id) => (v(id).trim() === "" ? null : Number(v(id)));
  const tick = (id, label, text, checked, locked) => h("label", { class: "choice" },
    h("input", { type: "checkbox", id, checked: checked || locked, disabled: locked }),
    h("span", {}, h("strong", {}, label), h("span", { class: "hint" }, locked ? "Already required for everyone on this instance." : text)));
  const rulesWord = (r) => [`at least ${r.min_length} characters`, r.capital ? "a capital letter" : null, r.number ? "a number" : null, r.symbol ? "a symbol" : null, r.common ? "not a common password" : null].filter(Boolean).join(", ");
  const passwordCard = h("div", { class: "card" },
    h("h2", {}, "Password rules"),
    h("p", { class: "hint" }, "Add to the instance rules for people in this project. A person's password has to meet the strictest rules of every project they belong to."),
    h("p", { class: "hint" }, "Instance rules: ", rulesWord(base), "."),
    h("p", { class: "hint" }, "For this project: ", rulesWord(now), now.max_age_days ? `; changed every ${now.max_age_days} days` : "", now.history ? `; last ${now.history} passwords can't be reused` : "", "."),
    h("div", { class: "grid-2" },
      field("pw-min", "Minimum length", { type: "number", min: 8, max: 200, value: pw.min_length ?? "", placeholder: `${base.min_length} (instance)` }, "Leave blank to follow the instance. It can only be raised."),
      field("pw-age", "Change every (days)", { type: "number", min: 1, max: 3650, value: pw.max_age_days ?? "", placeholder: base.max_age_days ? `${base.max_age_days} (instance)` : "never" }, "People must choose a new password after this long.")),
    field("pw-history", "Remember old passwords", { type: "number", min: 0, max: 24, value: pw.history || "", placeholder: base.history ? `${base.history} (instance)` : "0" }, "How many earlier passwords cannot be used again."),
    h("div", { class: "choices" },
      tick("pw-capital", "A capital letter", "Every password needs one.", pw.capital, base.capital && !pw.capital),
      tick("pw-number", "A number", "Every password needs one.", pw.number, base.number && !pw.number),
      tick("pw-symbol", "A symbol", "Such as ! or #.", pw.symbol, base.symbol && !pw.symbol),
      tick("pw-common", "Not a common password", "Refuse passwords on the list of commonly used ones.", pw.common, base.common && !pw.common)),
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      const on = (id) => { const e = document.getElementById(id); return e.disabled ? false : e.checked; };
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { password: {
        min_length: num("pw-min"), max_age_days: num("pw-age"), history: num("pw-history") || 0,
        capital: on("pw-capital"), number: on("pw-number"), symbol: on("pw-symbol"), common: on("pw-common") } } }));
      await redraw("Password rules saved.");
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

  // ---- who can open it ----
  const access = choices("access", p.access, [
    ["members", "Only people I add", "Nobody can open this project unless they were added to it (or invited to it). Belonging to another project gives no access here."],
    ["everyone", "Everyone on this instance", "Any signed-in person can open it. Roles and two-step still apply."]]);
  const peopleBox = h("div", {});
  const drawPeople = async () => {
    const rows = await api(`/admin/projects/${clientId}/members`);
    const roles = p.roles;
    mount(peopleBox,
      rows.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Person", "Role here", "Two-step", ""].map((t) => h("th", {}, t)))),
        h("tbody", {}, rows.map((m) => h("tr", {},
          h("td", {}, h("strong", {}, m.display_name || m.email), h("br", {}), m.email),
          h("td", {}, m.roles.length ? m.roles.map((r) => h("span", { class: "badge" }, r)) : h("span", { class: "hint" }, "none")),
          h("td", {}, m.two_step ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge off" }, "off")),
          h("td", {}, h("div", { class: "row" },
            m.two_step ? h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`/admin/projects/${clientId}/members/${m.user_id}/mfa`, { method: "DELETE" })); mount(out, message("ok", "Their authenticator for this project was cleared. They can set up a new one.")); drawPeople(); }) }, "Reset two-step") : null,
            h("button", { type: "button", class: "danger", onclick: action(out, async () => { await withStepUp(() => api(`/admin/projects/${clientId}/members/${m.user_id}`, { method: "DELETE" })); drawPeople(); }) }, "Remove")))))))) : h("p", { class: "empty" }, "Nobody belongs to this project yet."),
      h("form", { class: "subform", onsubmit: action(out, async () => {
        await withStepUp(() => api(`/admin/projects/${clientId}/members`, { method: "POST", body: { email: v("mem-email").trim(), role: v("mem-role") || null } }));
        await drawPeople();
        mount(out, message("ok", "Done. If that email belongs to an account, the person is now listed."));
      }) }, h("h3", {}, "Add a person"),
      h("div", { class: "grid-2" }, field("mem-email", "Their email (they need an account here)", { type: "email", required: true }),
        h("div", {}, h("label", { for: "mem-role" }, "Role in this project"), h("select", { id: "mem-role" }, h("option", { value: "" }, "No role"), roles.map((r) => h("option", { value: r }, r))))),
      h("p", { class: "hint" }, "The role applies in this project only. The same person can be an administrator here and an ordinary member of another project."),
      h("p", {}, h("button", { type: "submit" }, "Add to this project"))));
  };
  const peopleCard = h("div", { class: "card" }, h("h2", {}, "People"),
    h("p", { class: "hint" }, "Who may open this project."),
    access.box,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { access: access.value() } }));
      await redraw("Access saved.");
    }) }, "Save access")),
    peopleBox);
  if (part === "people") drawPeople().catch((err) => mount(out, message("error", err instanceof ApiError ? explain(err) : "Could not load the people list.")));

  if (notice) mount(out, message("ok", notice));
  if (part === "people") { mount(body, out, peopleCard); return; }
  mount(body, out,
    h("div", { class: "card tone" }, h("p", { class: "hint" }, "Nothing here is global unless you leave it on “Follow the instance”. A choice made here applies to this project only.")),
    mfaCard, ssoCard, passwordCard, emailCard);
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
