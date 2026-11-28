// SPDX-License-Identifier: Apache-2.0
import { h, mount, $, announce, field, message, avatar, icon } from "./dom.js";
import { api, ApiError, refresh, setImpersonationEndedHandler, setSessionLostHandler, setToken } from "./api.js";
import { explain, policy } from "./strings.js";
import * as webauthn from "./webauthn.js";

export const state = { me: null, config: null, routes: [], projects: [], hasGroups: false };
let firstScreen = true;
const app = $("#app");
const brand = document.querySelector('meta[name="qauth-name"]')?.content || "QAuth";

export function route(pattern, handler) { state.routes.push({ pattern, handler }); }

// `reuse`: the screen that opens the page asks again for what main.js has just fetched; one answer
// serves it once (a later visit asks the server again, so changes elsewhere show up).
let spare = null;
export async function loadConfig(clientId, { reuse = false } = {}) {
  if (reuse && spare !== null && spare === (clientId || "") && state.config) { spare = null; return state.config; }
  spare = clientId || "";
  try { state.config = await api(clientId ? `/config?client_id=${encodeURIComponent(clientId)}` : "/config", { auth: false }); } catch { state.config = { sso_providers: [] }; }
  if (Number.isInteger(state.config.password_min_length)) policy.minLength = state.config.password_min_length;
  policy.rules = state.config.password_rules || null;
  if (policy.rules && Number.isInteger(policy.rules.min_length)) policy.minLength = policy.rules.min_length;
  return state.config;
}
/** `strict`: a failing /me is thrown, not read as "signed out" (right after a sign-in it is not). */
export async function loadMe({ strict = false } = {}) {
  try { state.me = await api("/me"); } catch (err) { state.me = null; if (strict) throw err; }
  // the hints on the password pages follow the rules of this person's own pool
  if (state.me?.password_rules) { policy.rules = state.me.password_rules; policy.minLength = state.me.password_rules.min_length; }
  await Promise.all([loadApps(), loadGroups()]);
  return state.me;
}
/** Whether any group exists (administrators only): groups stay out of sight until there is one. */
export async function loadGroups() {
  state.hasGroups = false;
  if (!state.me?.user.is_admin) return false;
  try { state.hasGroups = (await api("/admin/realms")).some((r) => r.kind === "group"); } catch { state.hasGroups = false; }
  return state.hasGroups;
}
/** The projects this person can open (all of them for an instance administrator). */
export async function loadApps() {
  state.projects = [];
  if (state.me) { try { state.projects = await api("/projects"); } catch { state.projects = []; } }
  return state.projects;
}
/** The project whose area is open (`/p/<id>/…`), or null at the QAuth level. */
export function currentApp() {
  const m = location.pathname.match(/^\/p\/([A-Za-z0-9_-]+)/);
  return m ? (state.projects.find((p) => p.client_id === m[1]) || { client_id: m[1], name: "App", unknown: true }) : null;
}

export function navigate(path, { replace = false } = {}) {
  if (replace) history.replaceState({}, "", path); else history.pushState({}, "", path);
  return render();
}

// A session that cannot be renewed any more (the refresh cookie is gone or revoked): forget the
// person and go to the sign-in page, instead of leaving a signed-in screen that fails on every click.
setSessionLostHandler(() => {
  if (!state.me) return;
  state.me = null; state.projects = [];
  navigate(`/login?next=${encodeURIComponent(location.pathname + location.search)}`, { replace: true });
});

// The support session ran out and the page now holds the administrator's own session: load who that is.
setImpersonationEndedHandler(async () => {
  await loadMe();
  navigate("/admin", { replace: true });
});

// Other tabs learn of a sign-out and drop what they show.
const channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("qauth-session") : null;
if (channel) channel.onmessage = (e) => {
  if (e.data !== "signed-out" || !state.me) return;
  setToken(null); state.me = null; state.projects = [];
  navigate("/login", { replace: true });
};

async function signOut() {
  // during a support sign-in, end that session first: logout alone would end the administrator's own cookie session
  if (state.me?.impersonator_id) { await stopImpersonating(); return; }
  try { await api("/logout", { method: "POST", auth: false }); }
  catch (err) {
    // never pretend to be signed out when the server did not agree
    mount($("#main"), h("h1", {}, "Could not sign out"), message("error", err instanceof ApiError ? explain(err) : "The network did not answer. Try again."));
    return;
  }
  setToken(null); state.me = null;
  channel?.postMessage("signed-out");
  navigate("/login");
}

async function stopImpersonating() {
  try { await api("/impersonation/stop", { method: "POST" }); } catch { /* it may already have ended */ }
  setToken(null); state.me = null;
  if (await refresh()) await loadMe();  // back to the administrator's own session
  navigate(state.me ? "/admin" : "/login");
}

// The signed-in area, in a few logical chapters. Each chapter is one entry in the side panel; the
// pages that belong together are tabs inside it. `admin: true` groups are drawn for administrators only.
const CHAPTERS = [
  { label: "Your account", items: [
    { name: "Overview", icon: "home", tabs: [["/account", "Overview"]] },
    { name: "Security", icon: "lock", tabs: [["/account/security", "Password and email"], ["/account/two-step", "Two-step (2FA)"], ["/account/sessions", "Devices"], ["/account/tokens", "API tokens"]] },
    { name: "Activity and data", icon: "activity", tabs: [["/account/history", "Activity"], ["/account/data", "Your data"]] }] },
  // QAuth itself: its own people and settings (the people who run it)
  { label: "QAuth", admin: true, items: [
    { name: "People", icon: "users", tabs: [["/admin", "Users"], ["/admin/invitations", "Invitations"], ["/admin/roles", "Roles"]] },
    { name: "Sign-in policy", icon: "shield", tabs: [["/admin/settings/sign-up", "Registration"], ["/admin/settings/password-rules", "Password rules"], ["/admin/settings/sign-in", "Password sign-in"], ["/admin/settings/sso", "Single sign-on"]] },
    { name: "Reports and logs", icon: "chart", tabs: [["/admin/reports", "Reports"], ["/admin/audit", "Security log"], ["/admin/settings/audit-webhook", "Log delivery"]] },
    { name: "System", icon: "sliders", tabs: [["/admin/settings/email", "Email"], ["/admin/settings/keys", "Signing keys"], ["/admin/settings/health", "Health"]] }] },
  // the apps that sign in through QAuth, and the groups of apps that share their people (shown once one exists)
  { label: "Apps and groups", admin: true, items: [
    { name: "Apps and groups", icon: "grid", tabs: [["/admin/settings/shared-login", "Apps"], ["/admin/settings/groups", "Groups", true], ["/admin/settings/defaults", "Defaults for new apps"]] }] },
];
const tabsOf = (c) => c.tabs.filter(([, , needsGroups]) => !needsGroups || state.hasGroups || /^\/admin\/settings\/groups/.test(location.pathname));
// pages that are not tabs themselves but belong to one: a person's page under Users, an app under Apps
const BELONGS_TO = { "/admin": /^\/admin\/users\//, "/admin/settings/shared-login": /^\/admin\/projects\// };
const onTab = (path, href) => path === href || (BELONGS_TO[href]?.test(path) ?? false);
const chapterAt = (path) => CHAPTERS.flatMap((g) => g.items).find((c) => c.tabs.some(([href]) => onTab(path, href)));
// the administrators a page is for: shown in its header, so nobody wonders who may use it
function scopeLabel() {
  const path = location.pathname.replace(/\/+$/, "") || "/";
  if (/^\/admin(\/|$)/.test(path)) return "QAuth administrators";
  const here = currentApp();
  if (!here || here.unknown || !/^\/p\/[^/]+\/(people|invitations|settings|group|activity|reports|connection)/.test(path)) return null;
  if (here.same_pool === false) return "QAuth administrators (setting this app up)";
  return /\/group$/.test(path) ? "This group's administrators" : "This app's administrators";
}

function projectSidebar(p) {
  const base = `/p/${p.client_id}`;
  const path = location.pathname.replace(/\/+$/, "") || "/";
  // QAuth's administrators set an app up but are not its people: no two-step, people or activity here
  const groups = [{ label: p.name, items: p.same_pool === false ? [[base, "Overview", "home"]] : [[base, "Overview", "home"], [`${base}/two-step`, "My two-step", "shield"]] }];
  if (p.can_manage) groups.push({ label: "Manage", items: [
    ...(p.same_pool === false ? [] : [[`${base}/people`, "People", "users"], [`${base}/invitations`, "Invitations", "invite"]]),
    [`${base}/settings`, "Settings", "sliders"],
    ...(p.in_group ? [[`${base}/group`, "Group", "grid"]] : []),
    ...(p.same_pool === false ? [] : [[`${base}/activity`, "Activity", "list"], [`${base}/reports`, "Reports", "chart"]]),
    [`${base}/connection`, "Connection", "link"]] });
  return h("nav", { class: "sidebar", "aria-label": `${p.name} sections` },
    h("a", { class: "back-link", href: "/account", "data-link": true }, icon("back"), h("span", {}, "Back to QAuth")),
    groups.map((g) => h("div", { class: "side-group" }, h("p", { class: "side-label" }, g.label),
      h("ul", { role: "list" }, g.items.map(([href, label, ic]) =>
        h("li", {}, h("a", { href, "data-link": true, "aria-current": path === href || (href.endsWith("/settings") && path.startsWith(`${href}/`)) ? "page" : null }, icon(ic), h("span", {}, label))))))));
}

function switcher() {
  const here = currentApp();
  const label = here ? here.name : brand;
  const menu = h("div", { class: "menu", hidden: true },
    h("a", { href: "/account", "data-link": true, "aria-current": here ? null : "true" }, h("span", { class: "mark", "aria-hidden": "true" }), h("span", {}, brand)),
    h("p", { class: "side-label" }, "Apps"),
    state.projects.length ? state.projects.map((p) => h("a", { href: `/p/${p.client_id}`, "data-link": true, "aria-current": here?.client_id === p.client_id ? "true" : null },
      h("span", { class: "dot", "aria-hidden": "true" }, (p.name || "?").slice(0, 1).toUpperCase()), h("span", {}, p.name)))
      : h("p", { class: "hint menu-empty" }, "You are not part of any app yet."),
    state.me.user.is_admin ? h("a", { class: "menu-more", href: "/admin/settings/shared-login", "data-link": true }, icon("grid"), h("span", {}, "All apps")) : null);
  const button = h("button", { type: "button", class: "switch", "aria-expanded": "false" },
    h("span", { class: "mark", "aria-hidden": "true" }), h("span", { class: "switch-name" }, label), icon("chevron"));
  const close = (focus) => { menu.hidden = true; button.setAttribute("aria-expanded", "false"); if (focus) button.focus(); };
  button.addEventListener("click", () => {
    const open = menu.hidden;
    menu.hidden = !open; button.setAttribute("aria-expanded", String(open));
    if (open) menu.querySelector("a")?.focus();
  });
  const wrap = h("div", { class: "switcher" }, button, menu);
  wrap.addEventListener("keydown", (e) => { if (e.key === "Escape") close(true); });
  openSwitcher = { wrap, close };
  return wrap;
}
// One listener for every redraw of the top bar: a click elsewhere closes the open switcher.
let openSwitcher = null;
document.addEventListener("click", (e) => { if (openSwitcher?.wrap.isConnected && !openSwitcher.wrap.contains(e.target)) openSwitcher.close(false); });

function sidebar() {
  const here_ = currentApp();
  if (here_ && !here_.unknown) return projectSidebar(here_);
  const path = location.pathname.replace(/\/+$/, "") || "/";
  const current = chapterAt(path);
  return h("nav", { class: "sidebar", "aria-label": "Sections" },
    CHAPTERS.filter((g) => !g.admin || state.me.user.is_admin).map((g) =>
      h("div", { class: "side-group" }, h("p", { class: "side-label" }, g.label),
        h("ul", { role: "list" }, g.items.map((c) =>
          h("li", {}, h("a", { href: tabsOf(c)[0][0], "data-link": true, "aria-current": c === current ? "page" : null }, icon(c.icon), h("span", {}, c.name))))))));
}

/** The tabs of the current chapter, when it has more than one page. */
function chapterTabs() {
  const here_ = currentApp();
  if (here_ && !here_.unknown) return null;
  const path = location.pathname.replace(/\/+$/, "") || "/";
  const chapter = chapterAt(path);
  if (!chapter || tabsOf(chapter).length < 2) return null;
  return h("nav", { class: "tabs", "aria-label": `${chapter.name} pages` },
    h("ul", { role: "list" }, tabsOf(chapter).map(([href, label]) =>
      h("li", {}, h("a", { href, "data-link": true, "aria-current": onTab(path, href) ? "page" : null }, label)))));
}

function layout(view) {
  const signedIn = !!state.me;
  const nav = h("nav", { "aria-label": "Main" },
    h("div", { class: "row" },
      signedIn ? avatar(state.me.user.display_name || state.me.user.email, "sm") : null,
      signedIn ? h("button", { type: "button", onclick: signOut }, "Sign out") : h("a", { href: "/login", "data-link": true }, "Sign in")));
  document.title = view.docTitle ? `${view.docTitle} \u00b7 ${brand}` : view.title ? `${view.title} \u00b7 ${brand}` : brand;
  const banner = state.me?.impersonator_id
    ? h("div", { class: "msg error", role: "status" }, `You are signed in as ${state.me.user.email} for support. `,
        h("button", { type: "button", onclick: stopImpersonating }, "Stop and go back to your own account"))
    : null;
  if (view.hero) {  // the sign-in page: a brand panel beside the form
    const panel = h("aside", { class: "hero-panel" },
      h("span", { class: "brand" }, h("span", { class: "mark", "aria-hidden": "true" }), brand),
      h("div", { class: "hero-copy" },
        h("p", { class: "hero-title" }, "Sign in once. Stay in control."),
        h("ul", { role: "list" }, ["Two-step verification and security keys", "Single sign-on with your company account", "Every sign-in is recorded and reviewable"].map((t) =>
          h("li", {}, icon("check"), h("span", {}, t))))));
    const form = h("main", { id: "main", tabindex: "-1", class: "hero-main" },
      h("div", { class: "hero-box" }, h("header", { class: "page-head" }, h("h1", { id: "page-title", tabindex: "-1" }, view.title), view.lead ? h("p", { class: "lead" }, view.lead) : null),
        h("div", { class: "auth-card" }, view.nodes)));
    document.title = `${view.title} \u00b7 ${brand}`;
    mount(app, h("a", { class: "skip", href: "#page-title" }, "Skip to content"), h("div", { class: "hero" }, panel, form));
    if (!firstScreen) $("#main").focus({ preventScroll: true });
    firstScreen = false;
    announce(view.title);
    return;
  }
  const shell = signedIn && !view.narrow;
  const scope = signedIn && !view.narrow ? scopeLabel() : null;
  const head = h("header", { class: "page-head" }, h("h1", { id: "page-title", tabindex: "-1" }, view.title), view.lead ? h("p", { class: "lead" }, view.lead) : null,
    scope ? h("p", { class: "scope" }, "For ", h("strong", {}, scope)) : null);
  const main = h("main", { id: "main", tabindex: "-1", class: view.narrow ? "narrow" : "" }, head, shell ? chapterTabs() : null, view.narrow ? h("div", { class: "auth-card" }, view.nodes) : view.nodes);
  mount(app,
    h("a", { class: "skip", href: "#page-title" }, "Skip to content"),
    banner,
    h("header", { class: "bar" }, signedIn ? switcher() : h("span", { class: "brand" }, h("span", { class: "mark", "aria-hidden": "true" }), brand), nav),
    shell ? h("div", { class: "app" }, sidebar(), main) : main);
  // Move focus to the new screen after in-app navigation (so screen-reader and keyboard users land
  // on it), but not on the very first load: there the first Tab must reach the "Skip to content" link.
  for (const wrap of app.querySelectorAll(".table-wrap")) { wrap.tabIndex = 0; wrap.setAttribute("role", "region"); wrap.setAttribute("aria-label", "Table, scrolls sideways"); }
  if (!firstScreen) $("#main").focus({ preventScroll: true });
  firstScreen = false;
  announce(view.title);
}

let renderSeq = 0;
let renderedAt = "";  // the path and query of the last screen drawn; a hash-only change is not a new screen
export async function render() {
  const seq = ++renderSeq;
  renderedAt = location.pathname + location.search;
  const path = location.pathname.replace(/\/+$/, "") || "/";
  const query = new URLSearchParams(location.search);
  for (const { pattern, handler } of state.routes) {
    const match = typeof pattern === "string" ? (pattern === path ? [] : null) : path.match(pattern);
    if (match) {
      let view;
      try { view = await handler({ path, query, match }); }
      catch (err) {
        if (seq !== renderSeq) return;
        console.error(err);
        layout({ title: "Something went wrong", narrow: true, nodes: [message("error", err instanceof ApiError ? explain(err) : "This page could not be loaded. Reload the page and try again.")] });
        return;
      }
      if (seq !== renderSeq) return; // a newer navigation started while this view loaded: do not overwrite it
      if (view) layout(view);
      return;
    }
  }
  layout({ title: "Not found", narrow: true, nodes: [h("p", {}, "There is nothing here."), h("a", { href: "/", "data-link": true }, "Go to the start page")] });
}

document.addEventListener("click", (e) => {
  // CLI-305: the "Skip to content" link only moves focus; a hash change must not redraw the screen
  const skip = e.target.closest?.("a.skip");
  if (skip && !e.defaultPrevented && e.button === 0) { e.preventDefault(); document.getElementById("page-title")?.focus(); return; }
  const a = e.target.closest?.("a[data-link]");
  if (!a || e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey) return;
  e.preventDefault();
  navigate(a.getAttribute("href"));
});
window.addEventListener("popstate", () => { if (location.pathname + location.search !== renderedAt) render(); });

// ---- helpers shared by the screens ----

/** Run `fn`; if the server asks for a fresh step-up, ask for it in a dialog and try once more. */
export async function withStepUp(fn) {
  try { return await fn(); } catch (err) {
    if (!(err instanceof ApiError) || err.code !== "step_up_required") throw err;
    if (!(await stepUpDialog())) throw err;
    return fn();
  }
}

export function stepUpDialog() {
  return new Promise((resolve) => {
    const opener = document.activeElement;
    const status = h("div", {});
    const sso = (state.config?.sso_providers || [])[0];
    const dialog = h("dialog", { "aria-labelledby": "su-title" });
    let busy = false;
    const finish = (ok) => { dialog.close(); dialog.remove(); opener?.focus?.(); resolve(ok); };
    // while a request runs the buttons are off, so a double click cannot burn the attempt limit
    const working = (on) => { busy = on; for (const b of dialog.querySelectorAll("button:not([data-cancel])")) b.disabled = on; };
    async function submit(e, useKey) {
      e.preventDefault();
      if (busy) return;
      const body = { password: $("#su-password", dialog).value };
      const code = $("#su-code", dialog).value.trim();
      if (code) body.mfa_code = code;
      working(true);
      try {
        if (useKey) {
          const { options, state: st } = await api("/webauthn/assertion-options", { method: "POST" });
          body.webauthn_state = st; body.webauthn = await webauthn.get(options);
        }
        await api("/step-up", { method: "POST", body });
        finish(true);
      } catch (err) {
        mount(status, message("error", err instanceof ApiError ? explain(err, "mfa") : err instanceof webauthn.KeyError ? err.message : "That did not work."));
        working(false);
      }
    }
    async function viaSso() {
      if (busy) return;
      working(true);
      try {
        const r = await api(`/sso/${sso.slug}/step-up?next=${encodeURIComponent(location.pathname)}`, { method: "POST" });
        // the identity provider lives on another site, so only the scheme can be checked
        const url = new URL(r.url, location.origin);
        if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("bad address");
        location.href = url.href;
      } catch (err) {
        mount(status, message("error", err instanceof ApiError ? explain(err) : "Could not start single sign-on."));
        working(false);
      }
    }
    mount(dialog, h("form", { onsubmit: (e) => submit(e, false) },
      h("h2", { id: "su-title" }, "Confirm it is you"),
      h("p", { class: "hint" }, "This action needs a recent confirmation."),
      status,
      field("su-password", "Password", { type: "password", autocomplete: "current-password", required: true }),
      field("su-code", "Authenticator or recovery code (if you use one)", { autocomplete: "one-time-code", inputmode: "text" }),
      h("div", { class: "row" },
        h("button", { class: "primary", type: "submit" }, "Confirm"),
        webauthn.supported() ? h("button", { type: "button", onclick: (e) => submit(e, true) }, "Use a security key") : null,
        sso ? h("button", { type: "button", onclick: viaSso }, `Use ${sso.label}`) : null,
        h("button", { type: "button", "data-cancel": true, onclick: () => finish(false) }, "Cancel"))));
    // Esc closes a modal dialog by itself; take it out of the page too, or the next one repeats its ids
    dialog.addEventListener("cancel", () => { dialog.remove(); opener?.focus?.(); resolve(false); });
    document.body.append(dialog); dialog.showModal(); $("#su-password", dialog).focus();
  });
}

let confirmCount = 0;
/** Ask before something that cannot be undone. Resolves true on the confirm button, false on Cancel or Esc. */
export function confirmDialog(title, text, okLabel = "Delete") {
  return new Promise((resolve) => {
    const opener = document.activeElement;
    const id = `confirm-title-${++confirmCount}`;
    const dialog = h("dialog", { "aria-labelledby": id });
    const finish = (ok) => { dialog.close(); dialog.remove(); opener?.focus?.(); resolve(ok); };
    mount(dialog, h("form", { onsubmit: (e) => { e.preventDefault(); finish(true); } },
      h("h2", { id }, title), h("p", {}, text),
      h("div", { class: "row" },
        h("button", { class: "danger", type: "submit" }, okLabel),
        h("button", { type: "button", onclick: () => finish(false) }, "Cancel"))));
    dialog.addEventListener("cancel", () => { dialog.remove(); opener?.focus?.(); resolve(false); });
    document.body.append(dialog); dialog.showModal(); dialog.querySelector("button[type=button]").focus();  // Cancel first: a stray Enter does not delete
  });
}

/** Wrap an async action for a button: shows errors in `box`, disables the button while it runs. */
const running = new WeakSet(); // forms (or lone buttons) with a request in flight
export function action(box, fn, { ok, ctx } = {}) {
  return async (event) => {
    const button = event.currentTarget?.querySelector?.("button[type=submit]") || event.submitter || event.currentTarget;
    event.preventDefault();
    // every button of the form goes off while one runs: two requests must not race one ticket
    // aria-disabled, not disabled: a disabled button drops keyboard focus while the request runs
    const root = button?.closest?.("form") || button;
    if (root && running.has(root)) return; // a second Enter or click while the first request runs
    if (root) running.add(root);
    const buttons = button ? [...(button.closest?.("form")?.querySelectorAll("button") || [button])].filter((b) => !b.disabled) : [];
    for (const b of buttons) b.setAttribute("aria-disabled", "true");
    root?.setAttribute?.("aria-busy", "true");
    try { const result = await fn(event); if (ok) mount(box, message("ok", ok)); return result; }
    catch (err) { mount(box, message("error", err instanceof ApiError ? explain(err, ctx) : String(err.message || err))); box.querySelector?.(".msg.error")?.focus?.({ preventScroll: true }); box.scrollIntoView?.({ block: "nearest", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" }); }
    finally {
      for (const b of buttons) b.removeAttribute("aria-disabled");
      root?.removeAttribute?.("aria-busy");
      if (root) running.delete(root);
    }
  };
}
