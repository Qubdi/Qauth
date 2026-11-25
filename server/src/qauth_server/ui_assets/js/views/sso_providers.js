// SPDX-License-Identifier: Apache-2.0
// Single sign-on providers of one app or group of people: QAuth's own, or an app's or group's.
import { h, mount, field, message, icon, copyButton } from "../dom.js";
import { scimCard } from "./scim.js";
import { api, prefix } from "../api.js";
import { action, confirmDialog, loadConfig, withStepUp } from "../shell.js";

const v = (id) => document.getElementById(id).value;
const lines = (id) => v(id).split(/[\n,]/).map((x) => x.trim()).filter(Boolean);

const PRESETS = [
  { id: "google", name: "Google", slug: "google", label: "Google", issuer: "https://accounts.google.com",
    help: "In the Google Cloud console open APIs & Services, then Credentials, and create an OAuth client of type Web application. Paste the two addresses below as its redirect address." },
  { id: "microsoft", name: "Microsoft", slug: "microsoft", label: "Microsoft", issuer: "https://login.microsoftonline.com/<tenant-id>/v2.0",
    help: "In the Microsoft Entra admin center register an application, add a Web redirect address and create a client secret. Replace <tenant-id> in the issuer with your directory (tenant) ID." },
  { id: "okta", name: "Okta", slug: "okta", label: "Okta", issuer: "https://<your-domain>.okta.com",
    help: "In Okta create an OIDC Web Application, and put the addresses below in its sign-in redirect and logout settings." },
  { id: "auth0", name: "Auth0", slug: "auth0", label: "Auth0", issuer: "https://<tenant>.auth0.com/",
    help: "In Auth0 create a Regular Web Application and add the sign-in address to its Allowed Callback URLs." },
  { id: "keycloak", name: "Keycloak", slug: "keycloak", label: "Keycloak", issuer: "https://<host>/realms/<realm>",
    help: "In Keycloak create a client with Client authentication on, and add the addresses below as valid redirect and back-channel logout URLs." },
  { id: "other", name: "Other", slug: "", label: "", issuer: "",
    help: "Any provider that supports OpenID Connect works. The issuer address is the one that serves /.well-known/openid-configuration." },
];

const addrRow = (label, text) => h("div", { class: "addr" }, h("span", { class: "addr-label" }, label), h("code", {}, text), copyButton(text));

/** Connect, test, turn off and remove the single sign-on providers of one app or group. `base` is the list
 * address: "/admin/sso-providers" for QAuth's own people, `/admin/projects/<id>/sso-providers` for
 * an app's or group's. */
export async function ssoProviders(c, out, base, { instance = false } = {}) {
  const list = await api(base);
  const redraw = () => ssoProviders(c, out, base, { instance });
  const refresh = () => (instance ? loadConfig() : Promise.resolve());
  const cb = (slug) => `${location.origin}${prefix}/sso/${slug}/callback`;
  const bc = (slug) => `${location.origin}${prefix}/sso/${slug}/backchannel-logout`;
  const help = h("div", { class: "callout", hidden: true });
  const preview = h("div", { class: "addrs" });
  const drawPreview = () => {
    const slug = (document.getElementById("p-slug")?.value || "").trim() || "<short-name>";
    mount(preview, h("h3", {}, "Addresses to register at your provider"),
      addrRow("Sign-in return address", cb(slug)), addrRow("Sign-out notification address", bc(slug)));
  };
  const pick = (p) => {
    const set = (id, val) => { const el = document.getElementById(id); if (el) { el.value = val; } };
    set("p-slug", p.slug); set("p-label", p.label);
    const issuer = document.getElementById("p-issuer");
    if (issuer) { issuer.value = p.issuer.includes("<") ? "" : p.issuer; issuer.placeholder = p.issuer || "https://login.example.com/realms/main"; }
    mount(help, h("strong", {}, `${p.name}. `), p.help); help.hidden = false;
    drawPreview();
    document.getElementById(p.issuer.includes("<") || !p.issuer ? "p-issuer" : "p-id")?.focus();
  };

  const providers = list.length
    ? h("div", { class: "provider-list" }, list.map((p) => h("div", { class: "card provider" },
        h("div", { class: "provider-head" },
          h("span", { class: "provider-icon", "aria-hidden": "true" }, icon("link")),
          h("div", {}, h("h3", {}, p.label, " ", h("span", { class: p.enabled ? "badge ok" : "badge off" }, p.enabled ? "on" : "off")),
            h("p", { class: "hint mono" }, p.issuer), p.allowed_domains.length ? h("p", { class: "hint" }, `Only ${p.allowed_domains.join(", ")}`) : null,
              p.auto_create ? h("p", { class: "hint" }, h("span", { class: "badge ok" }, "creates accounts"), " People from these domains get an account the first time they sign in.") : null)),
        h("div", { class: "addrs" }, addrRow("Sign-in return address", cb(p.slug)), addrRow("Sign-out notification address", bc(p.slug))),
        h("div", { class: "row" },
          h("button", { type: "button", onclick: action(out, async () => { const r = await api(`${base}/${p.slug}/test`, { method: "POST" }); mount(out, message("ok", `Works: ${r.keys} signing key(s) found.`)); }) }, "Test connection"),
          h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`${base}/${p.slug}`, { method: "PATCH", body: { enabled: !p.enabled } })); await refresh(); redraw(); }) }, p.enabled ? "Turn off" : "Turn on"),
          p.auto_create || p.allowed_domains.length ? h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`${base}/${p.slug}`, { method: "PATCH", body: { auto_create: !p.auto_create } })); redraw(); }) }, p.auto_create ? "Stop creating accounts" : "Create accounts on first sign-in") : null,
          h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog(`Delete ${p.label || p.slug}?`, "People who sign in through it will have to use another way. This cannot be undone.", "Delete provider"))) return; await withStepUp(() => api(`${base}/${p.slug}`, { method: "DELETE" })); await refresh(); redraw(); }) }, "Delete")))))
    : h("div", { class: "empty" }, h("span", { class: "empty-icon", "aria-hidden": "true" }, icon("link")), h("p", {}, h("strong", {}, "None yet."), " Add your first provider below, and people can sign in with their company account."));

  const form = h("form", { class: "card", onsubmit: action(out, async () => {
    await withStepUp(() => api(base, { method: "POST", body: { slug: v("p-slug"), label: v("p-label"), issuer: v("p-issuer"), client_id: v("p-id"), client_secret: v("p-secret"), allowed_domains: lines("p-domains"), auto_create: document.getElementById("p-auto").checked } }));
    await refresh(); mount(out, message("ok", "Added. Register the two addresses shown on the provider card at your identity provider, then press Test connection.")); redraw();
  }) },
    h("h2", {}, "Add a provider"),
    h("p", { class: "hint" }, "Start from your provider, or choose Other for any OpenID Connect provider."),
    h("div", { class: "chips", role: "group", "aria-label": "Start from" }, PRESETS.map((p) => h("button", { type: "button", class: "chip", onclick: () => pick(p) }, p.name))),
    help,
    field("p-slug", "Short name", { required: true, pattern: "[a-z][a-z0-9-]{1,47}", placeholder: "company", oninput: drawPreview }, "Part of the web addresses. Lower-case letters, digits, hyphens."),
    field("p-label", "Button text", { required: true, placeholder: "Company login" }, "What people see on the sign-in page."),
    field("p-issuer", "Issuer address", { type: "url", required: true, placeholder: "https://login.example.com/realms/main" }),
    preview,
    h("div", { class: "grid-2" }, field("p-id", "Client ID", { required: true }), field("p-secret", "Client secret", { type: "password", required: true, autocomplete: "off" })),
    field("p-domains", "Only these email domains (optional, one per line)", {}, "Leave empty to allow anyone your provider vouches for."),
    h("p", {}, h("label", { class: "check" }, h("input", { type: "checkbox", id: "p-auto" }), " Create an account the first time someone from these domains signs in")),
    h("p", { class: "hint" }, "Needs the domains above, and an address your provider vouches for as verified. For an app or group the domains must be proved first. New people get no role; they join the apps of this group (or this app). Without this, people need an account or an invitation first."),
    h("p", {}, h("button", { class: "primary", type: "submit" }, "Add provider")));

  mount(c,
    h("ol", { class: "steps" },
      h("li", {}, h("strong", {}, "Choose your provider"), h("span", {}, "Google, Microsoft, Okta, or any OpenID Connect provider.")),
      h("li", {}, h("strong", {}, "Register two addresses there"), h("span", {}, "Copy them from the form. They tell the provider where to send people back.")),
      h("li", {}, h("strong", {}, "Paste the client ID and secret"), h("span", {}, "The provider gives you both once the app is registered.")),
      h("li", {}, h("strong", {}, "Test, then people can sign in"), h("span", {}, "People still need an account or an invitation here."))),
    h("h2", { class: "section" }, "Connected providers"), providers, form,
    h("h2", { class: "section" }, "Directory sync"), scimCard(base.replace(/\/sso-providers$/, "/scim-tokens")));
  drawPreview();
}
