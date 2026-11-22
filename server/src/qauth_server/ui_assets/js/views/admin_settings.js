// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, fmt } from "../dom.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { action, loadConfig, state, withStepUp } from "../shell.js";

const SECTIONS = [["email", "Email"], ["sso", "Single sign-on"], ["shared-login", "Shared login"], ["audit-webhook", "Log delivery"], ["sign-in", "Password sign-in"], ["health", "Health"]];
const v = (id) => document.getElementById(id).value;
const lines = (id) => v(id).split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
const prefix = document.querySelector('meta[name="qauth-prefix"]')?.content || "/auth";

export async function settingsView(body, box, section) {
  section = section || "email";
  const out = h("div", {});
  const nav = h("ul", { class: "tabs", role: "list", "aria-label": "Settings" }, SECTIONS.map(([slug, label]) =>
    h("li", {}, h("a", { href: `/admin/settings/${slug}`, "data-link": true, "aria-current": slug === section ? "page" : null }, label))));
  const content = h("div", {});
  mount(body, nav, out, content);
  const draw = { email, sso, "shared-login": sharedLogin, "audit-webhook": webhook, "sign-in": signIn, health }[section] || email;
  try { await draw(content, out); } catch (err) { mount(out, message("error", err instanceof ApiError ? explain(err) : "Could not load this page.")); }
}

async function email(c, out) {
  const s = await api("/admin/email");
  const redraw = () => email(c, out);
  mount(c, h("div", { class: "card" }, h("h2", {}, "Email"),
    h("p", {}, s.enabled ? h("span", { class: "badge" }, `On (tested ${fmt(s.tested_at)})`) : h("span", { class: "badge" }, "Off"),
      " Email turns on only after a real test message is delivered with the saved settings."),
    h("form", { onsubmit: action(out, async () => {
      await withStepUp(() => api("/admin/email", { method: "PUT", body: { host: v("smtp-host"), port: Number(v("smtp-port")), sender: v("smtp-from"), username: v("smtp-user"), password: v("smtp-pass") || null, security: v("smtp-sec") } }));
      mount(out, message("ok", "Saved. Send a test message to turn email on.")); redraw();
    }) },
      field("smtp-host", "Mail server", { value: s.host || "", required: true, placeholder: "smtp.example.com" }),
      field("smtp-port", "Port", { type: "number", value: String(s.port || 587), required: true }),
      h("div", {}, h("label", { for: "smtp-sec" }, "Connection"), h("select", { id: "smtp-sec" }, [["starttls", "STARTTLS (usually port 587)"], ["ssl", "SSL/TLS (usually port 465)"], ["none", "None (testing only)"]].map(([val, label]) => h("option", { value: val, selected: (s.security || "starttls") === val }, label)))),
      field("smtp-from", "Send from", { type: "email", value: s.sender || "", required: true, placeholder: "no-reply@example.com" }),
      field("smtp-user", "Username (if the server needs one)", { value: s.username || "", autocomplete: "off" }),
      field("smtp-pass", "Password", { type: "password", autocomplete: "new-password" }, s.password_set ? "A password is saved. Leave blank to keep it." : "No password saved."),
      h("p", {}, h("button", { class: "primary", type: "submit" }, "Save settings"))),
    s.host ? h("form", { onsubmit: action(out, async () => {
      await withStepUp(() => api("/admin/email/test", { method: "POST", body: { to: v("smtp-to") } }));
      await loadConfig(); mount(out, message("ok", "Delivered. Email is on.")); redraw();
    }) }, h("h2", {}, "Send a test message"), field("smtp-to", "To", { type: "email", required: true }),
    h("p", { class: "row" }, h("button", { type: "submit" }, "Send test message"),
      s.enabled ? h("button", { type: "button", class: "danger", onclick: action(out, async () => { await withStepUp(() => api("/admin/email", { method: "DELETE" })); await loadConfig(); redraw(); }) }, "Turn email off") : null)) : null));
}

async function sso(c, out) {
  const list = await api("/admin/sso-providers");
  const redraw = () => sso(c, out);
  mount(c, h("div", { class: "card" }, h("h2", {}, "Single sign-on providers"),
    h("p", { class: "hint" }, "Let people sign in with your company login (OpenID Connect). They still need an account or an invitation here."),
    list.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Provider"), h("th", {}, "Addresses to register there"), h("th", {}, ""))),
      h("tbody", {}, list.map((p) => h("tr", {},
        h("td", {}, h("strong", {}, p.label), " ", p.enabled ? null : h("span", { class: "badge" }, "off"), h("div", { class: "hint mono" }, p.issuer), p.allowed_domains.length ? h("div", { class: "hint" }, `Only ${p.allowed_domains.join(", ")}`) : null),
        h("td", { class: "mono" }, `${location.origin}${prefix}/sso/${p.slug}/callback`, h("br", {}), `${location.origin}${prefix}/sso/${p.slug}/backchannel-logout`),
        h("td", {}, h("div", { class: "row" },
          h("button", { type: "button", onclick: action(out, async () => { const r = await api(`/admin/sso-providers/${p.slug}/test`, { method: "POST" }); mount(out, message("ok", `Works: ${r.keys} signing key(s) found.`)); }) }, "Test"),
          h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`/admin/sso-providers/${p.slug}`, { method: "PATCH", body: { enabled: !p.enabled } })); await loadConfig(); redraw(); }) }, p.enabled ? "Turn off" : "Turn on"),
          h("button", { type: "button", class: "danger", onclick: action(out, async () => { await withStepUp(() => api(`/admin/sso-providers/${p.slug}`, { method: "DELETE" })); await loadConfig(); redraw(); }) }, "Delete")))))))) : h("p", {}, "None yet."),
    h("form", { onsubmit: action(out, async () => {
      await withStepUp(() => api("/admin/sso-providers", { method: "POST", body: { slug: v("p-slug"), label: v("p-label"), issuer: v("p-issuer"), client_id: v("p-id"), client_secret: v("p-secret"), allowed_domains: lines("p-domains") } }));
      await loadConfig(); mount(out, message("ok", "Added. Register the two addresses above at your provider.")); redraw();
    }) }, h("h2", {}, "Add a provider"),
    field("p-slug", "Short name", { required: true, pattern: "[a-z][a-z0-9-]{1,47}", placeholder: "company" }, "Part of the web addresses. Lower-case letters, digits, hyphens."),
    field("p-label", "Button text", { required: true, placeholder: "Company login" }),
    field("p-issuer", "Issuer address", { type: "url", required: true, placeholder: "https://login.example.com/realms/main" }),
    field("p-id", "Client ID", { required: true }), field("p-secret", "Client secret", { type: "password", required: true, autocomplete: "off" }),
    field("p-domains", "Only these email domains (optional, one per line)"),
    h("p", {}, h("button", { class: "primary", type: "submit" }, "Add provider")))));
}

async function sharedLogin(c, out) {
  if (!state.config?.oidc_provider) {
    mount(c, h("div", { class: "card" }, h("h2", {}, "Shared login"), h("p", {}, "This lets other products sign people in through this one. It is off. To turn it on set ", h("code", {}, "QAUTH_OIDC_PROVIDER_ENABLED=true"), " and restart."))); return;
  }
  const list = await api("/admin/oidc-clients");
  const redraw = () => sharedLogin(c, out);
  const secretBox = (title, c2) => mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, `${title} Copy the secret now. It is shown only once.`)), h("p", { class: "secret mono" }, c2.client_secret || "(this client has no secret: it relies on PKCE)"), h("p", { class: "mono" }, `Client ID: ${c2.client_id}`)));
  mount(c, h("div", { class: "card" }, h("h2", {}, "Products that sign in here"),
    h("p", { class: "hint" }, "Discovery address for the product: ", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/.well-known/openid-configuration`)),
    list.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Product"), h("th", {}, "Redirect addresses"), h("th", {}, ""))),
      h("tbody", {}, list.map((k) => h("tr", {}, h("td", {}, h("strong", {}, k.name), " ", k.enabled ? null : h("span", { class: "badge" }, "off"), h("div", { class: "hint mono" }, k.client_id)),
        h("td", { class: "mono" }, k.redirect_uris.join(", ")),
        h("td", {}, h("div", { class: "row" },
          k.public ? null : h("button", { type: "button", onclick: action(out, async () => { const r = await withStepUp(() => api(`/admin/oidc-clients/${k.client_id}`, { method: "PATCH", body: { rotate_secret: true } })); secretBox("New secret.", r); }) }, "New secret"),
          h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`/admin/oidc-clients/${k.client_id}`, { method: "PATCH", body: { enabled: !k.enabled } })); redraw(); }) }, k.enabled ? "Turn off" : "Turn on"),
          h("button", { type: "button", class: "danger", onclick: action(out, async () => { await withStepUp(() => api(`/admin/oidc-clients/${k.client_id}`, { method: "DELETE" })); redraw(); }) }, "Delete")))))))) : h("p", {}, "None yet."),
    h("form", { onsubmit: action(out, async () => {
      const scopes = ["openid", ...["profile", "email", "roles"].filter((s2) => document.getElementById(`sc-${s2}`).checked)];
      const r = await withStepUp(() => api("/admin/oidc-clients", { method: "POST", body: { name: v("oc-name"), redirect_uris: lines("oc-uris"), scopes, public: document.getElementById("oc-public").checked, backchannel_logout_uri: v("oc-logout") || null } }));
      secretBox("Product added.", r); redraw();
    }) }, h("h2", {}, "Add a product"),
    field("oc-name", "Name", { required: true }),
    h("div", {}, h("label", { for: "oc-uris" }, "Redirect addresses (one per line)"), h("textarea", { id: "oc-uris", rows: "3", required: true, class: "mono" }), h("p", { class: "hint" }, "Exact addresses, https (or http://localhost for development).")),
    h("fieldset", {}, h("legend", {}, "What it may learn"), ["profile", "email", "roles"].map((s2) => h("label", {}, h("input", { type: "checkbox", id: `sc-${s2}`, checked: s2 !== "roles" }), ` ${s2} `))),
    field("oc-logout", "Logout notification address (optional)", { type: "url" }),
    h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "oc-public" }), " This product cannot keep a secret (mobile or browser app)")),
    h("p", {}, h("button", { class: "primary", type: "submit" }, "Add product")))));
}

async function webhook(c, out) {
  const s = await api("/admin/audit-webhook");
  const redraw = () => webhook(c, out);
  mount(c, h("div", { class: "card" }, h("h2", {}, "Send the security log elsewhere"),
    h("p", { class: "hint" }, "Every event is sent in order to this address, signed so the receiver can check it came from here. A receiver should ignore an event id it has already seen."),
    h("p", {}, s.url ? `Sending to ${s.url}${s.enabled ? "" : " (paused)"}` : "Not set up."),
    h("form", { onsubmit: action(out, async () => {
      await withStepUp(() => api("/admin/audit-webhook", { method: "PUT", body: { url: v("wh-url"), secret: v("wh-secret") || null, enabled: document.getElementById("wh-on").checked } }));
      mount(out, message("ok", "Saved.")); redraw();
    }) },
      field("wh-url", "Address", { type: "url", value: s.url || "", required: true, placeholder: "https://logs.example.com/qauth" }),
      field("wh-secret", "Signing secret", { type: "password", autocomplete: "off" }, s.secret_set ? "A secret is saved. Leave blank to keep it." : "Choose a long random string."),
      h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "wh-on", checked: s.url ? s.enabled : true }), " Send events")),
      h("p", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Save"),
        s.url ? h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api("/admin/audit-webhook/test", { method: "POST" })); mount(out, message("ok", "The receiver accepted a test event.")); }) }, "Send a test event") : null,
        s.url ? h("button", { type: "button", class: "danger", onclick: action(out, async () => { await withStepUp(() => api("/admin/audit-webhook", { method: "DELETE" })); redraw(); }) }, "Remove") : null))));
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
      await loadConfig(); signIn(c, out);
    }) }, on ? "Turn password sign-in off" : "Turn password sign-in on")));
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
      row("Security log rows", d.audit_rows), row("Storage", `${d.backend}, Redis ${d.redis}`)))),
    h("p", { class: "row" }, h("button", { type: "button", onclick: () => health(c, out) }, "Refresh"),
      h("button", { type: "button", onclick: action(out, async () => { const r = await api("/admin/metrics", { raw: true }); text.textContent = await r.text(); }) }, "Show metrics")),
    text));
}
