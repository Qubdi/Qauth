// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, fmt } from "../dom.js";
import { riskCard } from "./risk.js";
import { choices, defaultsCard } from "./admin_project.js";
import { ssoProviders } from "./sso_providers.js";
import { api, ApiError, prefix } from "../api.js";
import { explain } from "../strings.js";
import { action, confirmDialog, loadConfig, loadGroups, state, withStepUp } from "../shell.js";

const SECTIONS = [["sign-up", "Registration"], ["password-rules", "Password rules"], ["email", "Email"], ["sso", "Single sign-on"], ["shared-login", "Apps"], ["groups", "Groups"], ["defaults", "Defaults for new apps"], ["audit-webhook", "Log delivery"], ["keys", "Signing keys"], ["sign-in", "Password sign-in"], ["health", "Health"]];
export const settingsTitle = (slug) => (SECTIONS.find(([s2]) => s2 === (slug || "email")) || SECTIONS[0])[1];
const v = (id) => document.getElementById(id).value;
const lines = (id) => v(id).split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

export async function settingsView(body, box, section) {
  section = section || "email";
  const out = h("div", {});
  const content = h("div", {});
  mount(body, out, content);
  const draw = { "sign-up": signUp, "password-rules": passwordRules, email, sso, "shared-login": sharedLogin, groups: groupsPage, defaults: defaultsPage, "audit-webhook": webhook, keys: (c) => mount(c, keysCard("/admin/keys")), "sign-in": signIn, health }[section] || email;
  try { await draw(content, out); } catch (err) { mount(out, message("error", err instanceof ApiError ? explain(err) : "Could not load this page.")); }
}

async function passwordRules(c, out) {
  const s = await api("/admin/password-rules");
  const r = s.rules, d = s.defaults;
  const redraw = (text) => passwordRules(c, out).then(() => { if (text) mount(out, message("ok", text)); });
  const num = (id) => (v(id).trim() === "" ? null : Number(v(id)));
  const tick = (id, label, text, checked) => h("label", { class: "choice" },
    h("input", { type: "checkbox", id, checked }),
    h("span", {}, h("strong", {}, label), h("span", { class: "hint" }, text)));
  mount(c, h("div", { class: "card" }, h("h2", {}, "Password rules for QAuth"),
    h("p", { class: "hint" }, "These rules apply to QAuth's own people (its administrators). Every new app or group starts from a copy of them; apps and groups that already exist keep their own, which you change on each app's page."),
    h("p", {}, s.customised ? h("span", { class: "badge warn" }, "Changed here") : h("span", { class: "badge" }, "From the server settings (.env)"),
      s.customised ? " These replace the values in the server settings until you reset them." : " Save changes to override them from here."),
    h("form", { onsubmit: action(out, async () => {
      const on = (id) => document.getElementById(id).checked;
      await withStepUp(() => api("/admin/password-rules", { method: "PUT", body: {
        min_length: Number(v("pr-min")), max_age_days: num("pr-age"), history: num("pr-history") || 0,
        capital: on("pr-capital"), number: on("pr-number"), symbol: on("pr-symbol"), common: on("pr-common") } }));
      await redraw("Password rules saved. They apply the next time someone sets a password.");
    }) },
      h("div", { class: "grid-2" },
        field("pr-min", "Minimum length", { type: "number", min: 8, max: 200, value: r.min_length, required: true }, `Server setting: ${d.min_length}.`),
        field("pr-age", "Change every", { type: "number", min: 1, max: 3650, value: r.max_age_days ?? "", placeholder: "never", unit: "days" }, "Leave blank for never.")),
      field("pr-history", "Remember old passwords", { type: "number", min: 0, max: 24, value: r.history || 0 }, "How many earlier passwords cannot be used again. 0 means only the current one."),
      h("div", { class: "choices" },
        tick("pr-capital", "A capital letter", "Every password needs one.", r.capital),
        tick("pr-number", "A number", "Every password needs one.", r.number),
        tick("pr-symbol", "A symbol", "Such as ! or #.", r.symbol),
        tick("pr-common", "Not a common password", "Refuse passwords on the list of commonly used ones.", r.common)),
      h("p", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Save"),
        s.customised ? h("button", { type: "button", onclick: action(out, async () => {
          if (!(await confirmDialog("Use the server settings again?", "The rules you saved here are dropped. QAuth goes back to the values in .env.", "Reset"))) return;
          await withStepUp(() => api("/admin/password-rules", { method: "DELETE" }));
          await redraw("Back to the server settings.");
        }) }, "Reset to the server settings") : null))));
}

async function email(c, out) {
  const s = await api("/admin/email");
  const redraw = () => email(c, out);
  mount(c, h("div", { class: "card" }, h("h2", {}, "Email"),
    h("p", {}, s.enabled ? h("span", { class: "badge" }, `On (tested ${fmt(s.tested_at)})`) : h("span", { class: "badge" }, "Off"),
      " Email turns on only after a real test message is delivered with the saved settings."),
    h("form", { onsubmit: action(out, async () => {
      await withStepUp(() => api("/admin/email", { method: "PUT", body: { host: v("smtp-host"), port: Number(v("smtp-port")), sender: v("smtp-from"), username: v("smtp-user"), password: v("smtp-pass") || null, security: v("smtp-sec") } }));
      mount(out, message("ok", "Saved. Send a test message to turn email on.")); await redraw();
    }) },
      field("smtp-host", "Mail server", { value: s.host || "", required: true, placeholder: "smtp.example.com" }),
      field("smtp-port", "Port", { type: "number", value: String(s.port || 587), required: true }),
      h("div", {}, h("label", { for: "smtp-sec" }, "Connection"), h("select", { id: "smtp-sec" }, [["starttls", "STARTTLS", "Usually port 587", "STARTTLS (usually port 587)"], ["ssl", "SSL/TLS", "Usually port 465", "SSL/TLS (usually port 465)"], ["none", "None", "Testing only", "None (testing only)"]].map(([val, title, desc, plain]) => h("option", { value: val, "data-title": title, "data-desc": desc, selected: (s.security || "starttls") === val }, plain)))),
      field("smtp-from", "Send from", { type: "email", value: s.sender || "", required: true, placeholder: "no-reply@example.com" }),
      field("smtp-user", "Username (if the server needs one)", { value: s.username || "", autocomplete: "off" }),
      field("smtp-pass", "Password", { type: "password", autocomplete: "new-password" }, s.password_set ? "A password is saved. Leave blank to keep it." : "No password saved."),
      h("p", {}, h("button", { class: "primary", type: "submit" }, "Save settings"))),
    s.host ? h("form", { onsubmit: action(out, async () => {
      await withStepUp(() => api("/admin/email/test", { method: "POST", body: { to: v("smtp-to") } }));
      await loadConfig(); mount(out, message("ok", "Delivered. Email is on.")); await redraw();
    }) }, h("h2", {}, "Send a test message"), field("smtp-to", "To", { type: "email", required: true }),
    h("p", { class: "row" }, h("button", { type: "submit" }, "Send test message"),
      s.enabled ? h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog("Turn email off?", "No mail will be sent until it is set up again.", "Turn off"))) return; await withStepUp(() => api("/admin/email", { method: "DELETE" })); await loadConfig(); await redraw(); }) }, "Turn email off") : null)) : null));
}

const sso = (c, out) => ssoProviders(c, out, "/admin/sso-providers", { instance: true });

/** A group's key settings, as small badges on the Groups list. */
function groupBadges(g) {
  const b = g.settings || {};
  return [
    b.sso ? h("span", { class: "badge ok" }, "single sign-on on") : null,
    b.sign_up === "open" ? h("span", { class: "badge warn" }, "sign-up open") : null,
    b.two_step ? h("span", { class: "badge ok" }, "two-step required") : null,
    b.sso_only ? h("span", { class: "badge" }, "single sign-on only") : null,
  ];
}

/** The defaults a new app (or group) starts from. They are copied when it is made: changing them later
 * does not change apps that already exist. */
async function defaultsPage(c, out) {
  const redraw = () => defaultsPage(c, out);
  mount(c, await defaultsCard(out, redraw),
    h("div", { class: "card" }, h("h2", {}, "Password rules"),
      h("p", { class: "hint" }, "A new app or group starts with a copy of QAuth's own password rules. Change what it starts from under ", h("a", { href: "/admin/settings/password-rules", "data-link": true }, "Password rules"), ". Apps that already exist keep theirs.")));
}

async function groupsPage(c, out) {
  if (!state.config?.oidc_provider) {
    mount(c, h("div", { class: "card" }, h("h2", {}, "Groups"), h("p", {}, "Groups are for apps that sign in through QAuth. That is off. To turn it on set ", h("code", {}, "QAUTH_OIDC_PROVIDER_ENABLED=true"), " and restart."))); return;
  }
  const realms = await api("/admin/realms").catch(() => []);
  const groups = realms.filter((r) => r.kind === "group");
  const redraw = () => groupsPage(c, out);
  mount(c, h("div", { class: "card" }, h("h2", {}, "Groups"),
    h("p", { class: "hint" }, "Apps in a group share their people and one sign-in. An app outside any group has its own people, who cannot be seen or used by any other app. People never move between groups: an app can join or leave a group only while it has no people."),
    groups.length ? h("ul", { class: "app-list", role: "list" }, groups.map((g) => h("li", { class: "app-item" },
      h("div", { class: "app-main" }, h("strong", {}, g.name), h("div", { class: "hint" }, `${g.users} ${g.users === 1 ? "person" : "people"} · `, g.apps.length ? g.apps.map((a) => a.name).join(", ") : "no apps yet"),
        h("div", { class: "chips" }, groupBadges(g))),
      h("div", { class: "row app-actions" },
        g.apps.length ? h("a", { class: "button", href: `/p/${g.apps[0].client_id}/group`, "data-link": true }, "Open") : h("span", { class: "hint" }, "Add an app to set it up"),
        h("form", { class: "row", onsubmit: action(out, async (e) => { await withStepUp(() => api(`/admin/realms/${g.id}`, { method: "PATCH", body: { name: e.target.elements.name.value.trim() } })); await redraw(); }) },
          h("input", { name: "name", value: g.name, required: true, maxlength: 120, "aria-label": `Name of ${g.name}` }),
          h("button", { type: "submit" }, "Rename")),
        h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog(`Delete ${g.name}?`, "Only a group with no apps and no people can be deleted.", "Delete group"))) return; await withStepUp(() => api(`/admin/realms/${g.id}`, { method: "DELETE" })); await loadGroups(); await redraw(); }) }, "Delete"))))) : h("p", { class: "empty" }, "No groups. Every app has its own people."),
    h("form", { class: "row end", onsubmit: action(out, async () => { await withStepUp(() => api("/admin/realms", { method: "POST", body: { name: v("rg-name") } })); await loadGroups(); await redraw(); }) },
      field("rg-name", "New group", { required: true, maxlength: 120, placeholder: "For example: Company suite" }),
      h("p", {}, h("button", { type: "submit" }, "Create group")))),
    h("p", { class: "hint" }, "Add an app to a group, or give it its own people, when you ", h("a", { href: "/admin/settings/shared-login", "data-link": true }, "add the app"), ". An app moves between a group and its own people on its page, under Connection."));
}

async function sharedLogin(c, out) {
  if (!state.config?.oidc_provider) {
    mount(c, h("div", { class: "card" }, h("h2", {}, "Shared login"), h("p", {}, "This lets other apps sign people in through this one. It is off. To turn it on set ", h("code", {}, "QAUTH_OIDC_PROVIDER_ENABLED=true"), " and restart."))); return;
  }
  const list = await api("/admin/oidc-clients");
  const realms = await api("/admin/realms").catch(() => []);
  const groups = realms.filter((r) => r.kind === "group");
  const poolOf = (k) => { const r = realms.find((x) => x.id === k.realm_id); return !r ? "" : r.kind === "group" ? `Group: ${r.name}` : "Its own people"; };
  const redraw = () => sharedLogin(c, out);
  const secretBox = (title, c2) => mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, `${title} Copy the secret now. It is shown only once.`)), h("p", { class: "secret mono" }, c2.client_secret || "(this client has no secret: it relies on PKCE)"), h("p", { class: "mono" }, `Client ID: ${c2.client_id}`)));
  mount(c, h("div", { class: "card tone" }, h("h2", {}, "Apps and their people"),
    h("p", {}, "An ", h("strong", {}, "app"), " is anything that signs people in through QAuth. Each app either has its ", h("strong", {}, "own people"), ", whom no other app can see, or is in a ", h("strong", {}, "group"), " that shares its people and one sign-in with the group's other apps. Whatever one app asks of its people (two-step, single sign-on, password rules) it asks for itself, or for its whole group."),
    h("p", { class: "hint" }, "New apps start from the ", h("a", { href: "/admin/settings/defaults", "data-link": true }, "defaults for new apps"), ".")),
    h("div", { class: "card" }, h("h2", {}, "Apps that sign in here"),
    h("p", { class: "hint" }, "Discovery address for the app: ", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/.well-known/openid-configuration`)),
    list.length ? h("ul", { class: "app-list", role: "list" }, list.map((k) => h("li", { class: "app-item" },
      h("div", { class: "app-main" },
        h("strong", {}, k.name), " ", k.enabled ? null : h("span", { class: "badge off" }, "off"),
        h("div", { class: "hint" }, poolOf(k)),
        h("div", { class: "hint mono" }, k.client_id),
        h("div", { class: "hint mono" }, k.redirect_uris.join(", "))),
      h("div", { class: "row app-actions" },
        h("a", { class: "button", href: `/p/${k.client_id}`, "data-link": true }, "Open"),
        k.public ? null : h("button", { type: "button", onclick: action(out, async () => { const r = await withStepUp(() => api(`/admin/oidc-clients/${k.client_id}`, { method: "PATCH", body: { rotate_secret: true } })); secretBox("New secret.", r); }) }, "New secret"),
        h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`/admin/oidc-clients/${k.client_id}`, { method: "PATCH", body: { enabled: !k.enabled } })); await redraw(); }) }, k.enabled ? "Turn off" : "Turn on"),
        h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog(`Delete ${k.name}?`, "Its people, settings and sign-in connection are removed. This cannot be undone.", "Delete app"))) return; await withStepUp(() => api(`/admin/oidc-clients/${k.client_id}`, { method: "DELETE" })); await redraw(); }) }, "Delete"))))) : h("p", { class: "empty" }, "None yet. Add an app below."),
    h("form", { onsubmit: action(out, async () => {
      const scopes = ["openid", ...["profile", "email", "offline_access"].filter((s2) => document.getElementById(`sc-${s2}`).checked)];
      const r = await withStepUp(() => api("/admin/oidc-clients", { method: "POST", body: { name: v("oc-name"), redirect_uris: lines("oc-uris"), post_logout_redirect_uris: lines("oc-logout-to"), scopes, public: document.getElementById("oc-public").checked, backchannel_logout_uri: v("oc-logout") || null, lifecycle_uri: v("oc-events") || null, realm_id: document.getElementById("oc-realm")?.value || null } }));
      secretBox("App added.", r); await redraw();
    }) }, h("h2", {}, "Add an app"),
    field("oc-name", "Name", { required: true }),
    h("div", {}, h("label", { for: "oc-uris" }, "Redirect addresses (one per line)"), h("textarea", { id: "oc-uris", rows: "3", required: true, class: "mono" }), h("p", { class: "hint" }, "Exact addresses, https (or http://localhost for development).")),
    h("fieldset", {}, h("legend", {}, "What it may learn"), ["profile", "email", "offline_access"].map((s2) => h("label", {}, h("input", { type: "checkbox", id: `sc-${s2}`, checked: s2 !== "offline_access" }), ` ${s2 === "offline_access" ? "stay signed in (refresh tokens)" : s2} `)), h("p", { class: "hint" }, "Who the person is, and never what they may do: each app keeps its own roles, keyed on the person's id (sub).")),
    groups.length ? h("div", {}, h("label", { for: "oc-realm" }, "Its people"), h("select", { id: "oc-realm" },
      h("option", { value: "" }, "Its own people (recommended)"),
      groups.map((g) => h("option", { value: g.id }, `Shared with the group “${g.name}”`))),
      h("p", { class: "hint" }, "With its own people, nobody else can see or use its accounts. Choose a group to share one sign-in with that group's other apps. ", h("a", { href: "/admin/settings/groups", "data-link": true }, "Manage groups")))
      : h("p", { class: "hint" }, "The app starts with its own people, whom no other app can see. Share people with other apps? ", h("a", { href: "/admin/settings/groups", "data-link": true }, "Create a group"), " first, then choose it here."),
    field("oc-logout", "Logout notification address (optional)", { type: "url" }),
    h("div", {}, h("label", { for: "oc-logout-to" }, "Addresses to return to after it signs a person out (optional, one per line)"), h("textarea", { id: "oc-logout-to", rows: "2", class: "mono" })),
    field("oc-events", "People events address (optional)", { type: "url" }, "Where the app is told when a person is created, disabled or deleted."),
    h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "oc-public" }), " This app cannot keep a secret (mobile or browser app)")),
    h("p", {}, h("button", { class: "primary", type: "submit" }, "Add app")))));
}

/** The signing keys of one app or group, its automatic rotation and a "rotate now" button. `base` is the
 * keys address: "/admin/keys" for QAuth's own, `/admin/projects/<id>/keys` for an app. */
export function keysCard(base) {
  const card = h("div", { class: "card" });
  const out = h("div", {});
  const draw = async () => {
    const k = await api(base);
    const active = k.keys.find((x) => x.active);
    const days = [30, 90, 180, 365];
    const current = k.rotate_every_days;
    mount(card, h("h2", {}, "Signing keys"),
      h("p", { class: "hint" }, "Sign-in tokens are signed with the newest key. Rotating makes a new one; the old one stays published for a while so tokens already issued keep working, then it is retired."),
      out,
      h("p", {}, active ? `Signing now with a key made ${fmt(active.created_at)}.` : "No key yet."),
      h("p", { class: "hint" }, k.rotate_every_days ? `Rotates by itself every ${k.rotate_every_days} days. Next: ${fmt(k.next_rotation)}.` : "Rotated by hand only."),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Key", "Made", "State"].map((t) => h("th", {}, t)))),
        h("tbody", {}, k.keys.map((x) => h("tr", {}, h("td", { class: "mono" }, x.kid), h("td", {}, fmt(x.created_at)), h("td", {}, x.active ? h("span", { class: "badge ok" }, "signing") : h("span", { class: "badge" }, "still published"))))))),
      h("form", { class: "row end", onsubmit: action(out, async () => {
        const raw = v("kr-days");
        await withStepUp(() => api(`${base}/schedule`, { method: "PUT", body: { rotate_every_days: raw === "" ? null : Number(raw) } }));
        await draw(); mount(out, message("ok", "Saved."));
      }) },
        h("div", {}, h("label", { for: "kr-days" }, "Rotate by itself"), h("select", { id: "kr-days" },
          h("option", { value: "", selected: current == null }, "Never (by hand)"),
          (days.includes(current) || current == null ? days : [...days, current].sort((a, b) => a - b)).map((n) => h("option", { value: String(n), selected: n === current }, `Every ${n} days`)))),
        h("p", {}, h("button", { type: "submit" }, "Save")),
        h("p", {}, h("button", { type: "button", class: "danger", onclick: action(out, async () => {
          if (!(await confirmDialog("Rotate the signing key now?", "A new key signs from now on. The old key keeps working for a day or more, so signed-in people are not affected.", "Rotate now"))) return;
          await withStepUp(() => api(`${base}/rotate`, { method: "POST" }));
          await draw(); mount(out, message("ok", "A new signing key is in use."));
        }) }, "Rotate now"))));
  };
  mount(card, out);
  draw().catch((err) => mount(out, message("error", err instanceof ApiError ? explain(err) : "Could not load the keys.")));
  return card;
}

async function webhook(c, out) {
  const s = await api("/admin/audit-webhook");
  const redraw = () => webhook(c, out);
  mount(c, h("div", { class: "card" }, h("h2", {}, "Send the security log elsewhere"),
    h("p", { class: "hint" }, "Every event is sent in order to this address, signed so the receiver can check it came from here. A receiver should ignore an event id it has already seen."),
    h("p", {}, s.url ? `Sending to ${s.url}${s.enabled ? "" : " (paused)"}` : "Not set up."),
    h("form", { onsubmit: action(out, async () => {
      await withStepUp(() => api("/admin/audit-webhook", { method: "PUT", body: { url: v("wh-url"), secret: v("wh-secret") || null, enabled: document.getElementById("wh-on").checked } }));
      mount(out, message("ok", "Saved.")); await redraw();
    }) },
      field("wh-url", "Address", { type: "url", value: s.url || "", required: true, placeholder: "https://logs.example.com/qauth" }),
      field("wh-secret", "Signing secret", { type: "password", autocomplete: "off" }, s.secret_set ? "A secret is saved. Leave blank to keep it." : "Choose a long random string."),
      h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "wh-on", checked: s.url ? s.enabled : true }), " Send events")),
      h("p", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Save"),
        s.url ? h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api("/admin/audit-webhook/test", { method: "POST" })); mount(out, message("ok", "The receiver accepted a test event.")); }) }, "Send a test event") : null,
        s.url ? h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog("Remove log delivery?", "Events stop being sent to the receiver.", "Remove"))) return; await withStepUp(() => api("/admin/audit-webhook", { method: "DELETE" })); await redraw(); }) }, "Remove") : null))));
}

async function signUp(c, out) {
  const s = await api("/admin/signup");
  const redraw = () => signUp(c, out);
  const mode = choices("signup-mode", s.mode, [
    ["invite_only", "Invitation only", "Only people with an invitation link can create an account. This is the safest choice."],
    ["open", "Anyone can sign up", "Anyone who can reach the sign-in page can create an account with their email and a password."],
    ["closed", "Closed", "Nobody can sign up, not even with an invitation. Administrators create every account."]]);
  const hasEmail = !!state.config?.email;
  mount(c,
    h("div", { class: "card" }, h("h2", {}, "Who can create an account"),
      h("p", { class: "hint" }, "Now: ", h("span", { class: `badge ${s.mode === "open" ? "warn" : "ok"}` }, { invite_only: "invitation only", open: "open to anyone", closed: "closed" }[s.mode])),
      h("form", { onsubmit: action(out, async () => {
        const domains = v("su-domains").split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
        await withStepUp(() => api("/admin/signup", { method: "PUT", body: { mode: mode.value(), domains, require_verified: document.getElementById("su-verified").checked } }));
        await loadConfig();
        mount(out, message("ok", "Registration settings saved."));
        await redraw();
      }) },
        mode.box,
        h("div", { class: "subform" },
          h("h3", {}, "When sign-up is open"),
          h("p", { class: "hint" }, "These apply only to people who sign themselves up. They get no role."),
          h("label", { for: "su-domains" }, "Only these email domains (optional)"),
          h("textarea", { id: "su-domains", rows: "3", placeholder: "example.com\npartner.org" }, s.domains.join("\n")),
          h("p", { class: "hint" }, "One per line. Leave empty to accept any address."),
          h("label", { class: "check" }, h("input", { id: "su-verified", type: "checkbox", checked: s.require_verified, disabled: !hasEmail }), " Require a verified email before they can sign in"),
          hasEmail ? null : h("p", { class: "hint" }, "Set up email first. Nobody could verify an address without it.")),
        h("p", {}, h("button", { type: "submit", class: "primary" }, "Save")))),
    s.mode === "open" ? h("p", { class: "callout" }, "Open sign-up lets anyone on the internet create an account. Consider limiting the email domains, and requiring a verified email.") : null);
}

async function signIn(c, out) {
  await loadConfig();
  const on = state.config.password_login !== false;
  mount(c, h("div", { class: "card" }, h("h2", {}, "Password sign-in"),
    h("p", {}, on ? "People can sign in with a password." : "Password sign-in is off. People sign in with single sign-on only."),
    h("p", { class: "hint" }, on ? "You can turn it off once a single sign-on provider works. If that provider ever breaks, run `qauth enable-password-login` on the server to turn passwords back on."
      : "Turn it back on from here, or run `qauth enable-password-login` on the server."),
    h("button", { type: "button", class: on ? "danger" : "primary", onclick: action(out, async () => {
      await withStepUp(() => api("/admin/password-login", { method: "PUT", body: { enabled: !on } }));
      await loadConfig(); await signIn(c, out);
    }) }, on ? "Turn password sign-in off" : "Turn password sign-in on")),
    riskCard("/admin/risk"));
}

async function health(c, out) {
  const d = await api("/admin/health");
  const row = (k, val) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, String(val)));
  const text = h("pre", { class: "mono" });
  mount(c, h("div", { class: "card" }, h("h2", {}, "Health"),
    h("p", {}, "Status: ", h("strong", {}, d.status), d.status === "degraded" ? " (Redis is not answering; Postgres is carrying the load)" : ""),
    h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {},
      row("Accounts", `${d.users.active} active, ${d.users.disabled} disabled`), row("Signed-in devices", d.sessions_active),
      row("Email", d.email.enabled ? `on, ${JSON.stringify(d.email.outbox)} queued (oldest ${d.email.oldest_pending_seconds}s)` : "off"),
      row("Failed sign-ins, last hour", d.failed_sign_ins_last_hour), row("Lockouts, last hour", d.lockouts_last_hour),
      row("Signing key age", d.signing_key_age_days === null ? "none yet" : `${d.signing_key_age_days} days`),
      row("Log delivery behind", Object.keys(d.audit_sink_lag).length ? JSON.stringify(d.audit_sink_lag) : "no sinks"),
      row("Security log rows", d.audit_rows), row("Storage", `${d.backend}, Redis ${d.redis}`),
      row("Changes from other copies", d.changes === "local" ? "this copy only (no Redis)" : d.changes),
      row("Read replica", !d.replica || d.replica.state === "disabled" ? "none" : d.replica.lag_seconds === null ? d.replica.state : `${d.replica.state}, ${d.replica.lag_seconds} s behind (limit ${d.replica.max_lag_seconds} s)`)))),
    h("p", { class: "row" }, h("button", { type: "button", onclick: action(out, () => health(c, out)) }, "Refresh"),
      h("button", { type: "button", onclick: action(out, async () => { const r = await api("/admin/metrics", { raw: true }); text.textContent = await r.text(); }) }, "Show metrics")),
    text));
}
