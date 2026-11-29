// SPDX-License-Identifier: Apache-2.0
// Inside one project: its own people, sign-in settings, authenticator and numbers. Everything here
// applies to this app only; outside it (at the QAuth level) the same kinds of screens apply to
// QAuth itself.
import { h, mount, field, message, stat, fmt, eventName, actionsHead, copyButton, downloadBlob } from "../dom.js";
import { bulkInviteCard } from "./bulk_invite.js";
import { api, ApiError, prefix } from "../api.js";
import { explain } from "../strings.js";
import { action, confirmDialog, currentApp, loadApps, navigate, state, withStepUp } from "../shell.js";
import { projectAuthenticator } from "./account.js";
import { projectView } from "./admin_project.js";
import { bars, meter, table } from "./admin_reports.js";

const PAGES = {
  "": ["Overview", "Your access to this app."],
  "two-step": ["My two-step", "Your authenticator app for this app. It has its own QR code."],
  people: ["People", "Who can open this app, and what they may do in it."],
  invitations: ["Invitations", "Invite people to this app."],
  settings: ["Settings", "How people sign in to this app, who may open it, and its email."],
  "settings/people": ["Settings", "How people sign in to this app, who may open it, and its email."],
  "settings/email": ["Settings", "How people sign in to this app, who may open it, and its email."],
  "settings/advanced": ["Settings", "How people sign in to this app, who may open it, and its email."],
  group: ["Group", "The people and settings this app shares with the other apps of its group."],
  activity: ["Activity", "Sign-ins, failures, lockouts and changes in this app, newest first."],
  reports: ["Reports", "People and sign-ins in this app."],
  connection: ["Connection", "How the application connects to QAuth."],
};
const MANAGE = new Set(["people", "invitations", "settings", "settings/people", "settings/email", "settings/advanced", "group", "activity", "reports", "connection"]);
// what is about the app's own people: only someone of this app may open it (not QAuth's administrators)
const POOL_ONLY = new Set(["two-step", "people", "invitations", "activity", "reports"]);
const v = (id) => document.getElementById(id)?.value ?? "";

export async function projectArea({ match, query }) {
  if (!state.me) return navigate(`/login?next=${encodeURIComponent(location.pathname + location.search)}`, { replace: true });
  const cid = match[1];
  const page = (match[2] || "").replace(/^\//, "");
  if (!state.projects.length) await loadApps();
  const p = currentApp();
  if (page === "group" && p && !p.unknown && !p.in_group) {  // an app with its own people has no group page
    return { title: "Group", nodes: [message("error", "This app is not in a group: it has its own people."), h("p", {}, h("a", { href: `/p/${cid}`, "data-link": true }, "Back to the app"))] };
  }
  if (!p || p.unknown || !PAGES[page]) {
    return { title: "App", nodes: [message("error", "You do not have access to this app, or it does not exist."),
      h("p", {}, h("a", { href: "/account", "data-link": true }, "Back to QAuth"))] };
  }
  const box = h("div", {});
  const body = h("div", {});
  const run = (fn) => fn().catch((err) => mount(box, message("error", err instanceof ApiError ? explain(err) : String(err.message || err))));
  const [title, lead] = PAGES[page];
  if (MANAGE.has(page) && !p.can_manage) {
    return { title, nodes: [message("error", "Only administrators of this app can open this page."), h("p", {}, h("a", { href: `/p/${cid}`, "data-link": true }, "Back to the app"))] };
  }
  if (POOL_ONLY.has(page) && p.same_pool === false) {
    return { title, nodes: [message("error", "This is about the app's own people, which QAuth's administrators cannot see. You can invite its first administrator or reset a lost password on the Connection page."),
      h("p", {}, h("a", { href: `/p/${cid}/connection`, "data-link": true }, "Go to Connection"))] };
  }
  const notice = query.get("notice");
  if (notice === "app_mfa") mount(box, message("error", `${p.name} requires two-step verification. Set up your authenticator for it below.`));
  if (notice === "app_aal") mount(box, message("error", `Enter the code from your authenticator for ${p.name} to continue.`));
  const pages = { "": overview, "two-step": twoStep, people: (b, bx) => projectView(b, bx, cid, null, "people"), invitations, activity, reports, connection,
    settings: (b, bx) => projectView(b, bx, cid, null, "sign-in"), "settings/people": (b, bx) => projectView(b, bx, cid, null, "access"),
    "settings/email": (b, bx) => projectView(b, bx, cid, null, "email"), "settings/advanced": (b, bx) => projectView(b, bx, cid, null, "advanced"),
    group: (b, bx) => projectView(b, bx, cid, null, "group") };
  run(() => pages[page](body, box, p, query));
  return { title, docTitle: `${title} · ${p.name}`, lead, nodes: [box, body] };
}

/** What is left to set up on a new app, until all of it is done. */
function checklist(p, view) {
  const base = `/p/${p.client_id}`;
  const items = [
    ["Someone runs it", view.members > 0, "Invite its first administrator under Connection.", `${base}/connection`, "Open Connection"],
    ["Email works", view.email_settings?.enabled || (view.email === "inherit" && state.config?.email), "Invitations, password resets and verification need it. Without it, links are shown to copy.", `${base}/settings/email`, "Set up email"],
    ["Two-step is decided", view.mfa !== "inherit" || view.mfa_required, "Choose whether people need a second step.", `${base}/settings`, "Choose"],
    ["People can reach it", view.redirect_uris.length > 0, "The app needs at least one redirect address.", `${base}/connection`, "Open Connection"],
  ];
  if (items.every((i) => i[1])) return null;
  return h("div", { class: "card checklist" }, h("h2", {}, "Set up this app"),
    h("ul", { class: "checklist", role: "list" }, items.map(([title, done, text, href, link]) => h("li", {},
      h("span", { class: done ? "badge ok" : "badge warn" }, done ? "done" : "to do"), " ", h("strong", {}, title),
      done ? null : h("span", { class: "hint" }, ` ${text} `), done ? null : h("a", { href, "data-link": true }, link)))));
}

async function overview(body, box, p) {
  const cards = [h("div", { class: "card profile" },
    h("span", { class: "dot big", "aria-hidden": "true" }, p.name.slice(0, 1).toUpperCase()),
    h("div", { class: "profile-text" }, h("h2", {}, p.name),
      h("p", {}, p.administrator ? h("span", { class: "badge ok" }, "administrator of this app") : h("span", { class: "hint" }, "member")),
      h("p", {}, p.two_step ? h("span", { class: "badge ok" }, "authenticator on") : h("span", { class: "badge warn" }, "no authenticator"), " ",
        p.two_step_required ? h("span", { class: "badge" }, "required to sign in here") : h("span", { class: "hint" }, "two-step is optional here"))))];
  if (!p.two_step && p.same_pool !== false) cards.push(h("div", { class: "card" }, h("h2", {}, "Protect your access"),
    h("p", { class: "hint" }, "Set up an authenticator app for this app. Its QR code belongs to this app only."),
    h("a", { class: "button primary", href: `/p/${p.client_id}/two-step`, "data-link": true }, "Set up two-step")));
  mount(body, cards);
  if (p.can_manage) {
    const view = await api(`/admin/projects/${p.client_id}`);
    const list = checklist(p, view);
    if (list) cards.unshift(list);
    mount(body, cards);
  }
  if (p.can_manage && p.same_pool !== false) {
    const r = await api(`/admin/projects/${p.client_id}/reports?days=7`);
    mount(body, cards, h("h2", { class: "section" }, "Last 7 days"),
      h("div", { class: "stats" }, stat("People", r.members), stat("With two-step", `${r.with_2fa_percent}%`, `${r.with_2fa} of ${r.members}`),
        stat("Signed in", r.signed_in, "different people"), stat("Sign-ins", r.sign_ins.ok, `${r.sign_ins.failed} failed`)),
      h("p", {}, h("a", { href: `/p/${p.client_id}/reports`, "data-link": true }, "More in Reports")));
  }
}

async function twoStep(body, box, p, query) {
  const next = query.get("next") || "";
  const redraw = async () => { await loadApps(); const fresh = currentApp(); mount(body, projectAuthenticator(fresh, { next, redraw })); };
  mount(body, projectAuthenticator(p, { next, redraw }));
}

async function invitations(body, box, p) {
  const cid = p.client_id;
  const out = h("div", {});
  const list = h("div", {});
  async function load() {
    const rows = await api(`/admin/projects/${cid}/invitations`);
    if (!rows.length) { mount(list, h("p", { class: "empty" }, "No invitations yet. Create one above and send the link.")); return; }
    mount(list, h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["For", "Administrator", "Uses", "Expires"].map((t) => h("th", {}, t)), actionsHead())),
      h("tbody", {}, rows.map((i) => h("tr", {}, h("td", {}, i.email || "anyone with the link"), h("td", {}, i.administrator ? "yes" : "–"), h("td", {}, `${i.uses}/${i.max_uses}`),
        h("td", {}, i.revoked ? "revoked" : fmt(i.expires_at)),
        h("td", {}, i.revoked ? null : h("button", { type: "button", class: "danger", onclick: action(box, async () => { if (!(await confirmDialog("Revoke this invitation?", "The link stops working.", "Revoke"))) return; await withStepUp(() => api(`/admin/projects/${cid}/invitations/${i.id}`, { method: "DELETE" })); await load(); }) }, "Revoke"))))))));
  }
  mount(body, out, h("form", { class: "card", onsubmit: action(out, async () => {
    const r = await withStepUp(() => api(`/admin/projects/${cid}/invitations`, { method: "POST", body: { email: v("pi-email") || null, administrator: !!document.getElementById("pi-admin")?.checked, max_uses: Number(v("pi-uses")) || 1, ttl_days: Number(v("pi-days")) || 7, send_email: !!document.getElementById("pi-mail")?.checked } }));
    if (!r.token) { mount(out, h("div", { class: "msg ok" }, h("p", {}, `The invitation was emailed to ${r.email}. The link is not shown here.`))); await load(); return; }
    const link = `${location.origin}/register?invite=${r.token}`;
    mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, "Send this link. It is shown only once:")), h("p", { class: "secret mono" }, link),
      copyButton(link, "invitation link")));
    await load();
  }) }, h("h2", {}, `Invite someone to ${p.name}`),
  h("p", { class: "hint" }, "They create an account and become a member of this app only."),
  field("pi-email", "Email (optional)", { type: "email" }, "If set, only this address can use the link."),
  h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "pi-admin" }), " They become an administrator of this app")),
  h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "pi-mail" }), " Send it by email to the address above")),
  h("div", { class: "grid-2" }, field("pi-uses", "Number of uses", { type: "number", value: "1", min: "1" }), field("pi-days", "Valid for", { type: "number", value: "7", min: "1", max: "365", unit: "days" })),
  h("p", {}, h("button", { class: "primary", type: "submit" }, "Create invitation"))),
  bulkInviteCard(box, `/admin/projects/${cid}/invitations/bulk`, { call: (f) => withStepUp(f), done: load, prefix: "pbi" }), list);
  await load();
}

async function activity(body, box, p) {
  const cid = p.client_id;
  const rows = h("tbody", {});
  const more = h("p", {});
  const CATEGORIES = [["", "Everything"], ["sign_ins", "Sign-ins"], ["lockouts", "Failures and lockouts"], ["roles", "Administrators"], ["people", "People and passwords"]];
  let filters = "";
  async function load(before) {
    const page = await api(`/admin/projects/${cid}/audit?limit=50${filters}${before ? `&before_id=${before}` : ""}`);
    if (!before) rows.replaceChildren();
    page.items.forEach((r) => rows.append(h("tr", {}, h("td", {}, fmt(r.occurred_at)),
      h("td", {}, eventName(r.event), r.outcome === "failure" ? [" ", h("span", { class: "badge off" }, "failed")] : null),
      h("td", { class: "hide-sm" }, r.actor_email || r.actor_type), h("td", { class: "hide-sm" }, r.ip))));
    if (!before && !page.items.length) rows.append(h("tr", {}, h("td", { colspan: "4" }, "Nothing matches. Try another filter.")));
    mount(more, page.next_before_id ? h("button", { type: "button", onclick: action(box, () => load(page.next_before_id)) }, "Show older") : null);
  }
  const query = () => `${v("pa-cat") ? `&category=${v("pa-cat")}` : ""}${v("pa-out") ? `&outcome=${v("pa-out")}` : ""}`;
  mount(body, h("form", { class: "card", onsubmit: (e) => { e.preventDefault(); filters = query(); action(box, () => load())(e); } },
    h("div", { class: "row end" },
      h("div", {}, h("label", { for: "pa-cat" }, "Show"), h("select", { id: "pa-cat" }, CATEGORIES.map(([val, name]) => h("option", { value: val }, name)))),
      h("div", {}, h("label", { for: "pa-out" }, "Outcome"), h("select", { id: "pa-out" }, h("option", { value: "" }, "Any"), h("option", { value: "success" }, "Succeeded"), h("option", { value: "failure" }, "Failed"))),
      h("div", {}, h("button", { class: "primary", type: "submit" }, "Filter")),
      h("div", {}, h("button", { type: "button", onclick: action(box, async () => {
        const r = await withStepUp(() => api(`/admin/projects/${cid}/audit/export?format=csv${filters}`, { raw: true }));
        downloadBlob(await r.blob(), "activity.csv");
      }) }, "Download CSV")))),
    h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "What"), h("th", { class: "hide-sm" }, "Who"), h("th", { class: "hide-sm" }, "From"))), rows)), more),
    h("p", { class: "hint" }, "How long this log is kept is under ", h("a", { href: `/p/${cid}/settings/advanced`, "data-link": true }, "Settings → Advanced"), "."));
  await load();
}

async function reports(body, box, p) {
  const days = [7, 30, 90].includes(Number(new URLSearchParams(location.search).get("days"))) ? Number(new URLSearchParams(location.search).get("days")) : 30;
  const r = await api(`/admin/projects/${p.client_id}/reports?days=${days}`);
  const s = r.sign_ins;
  mount(body,
    h("nav", { class: "chips", "aria-label": "Period" }, [7, 30, 90].map((n) => h("a", { class: "chip", href: `/p/${p.client_id}/reports?days=${n}`, "data-link": true, "aria-current": n === days ? "page" : null }, `Last ${n} days`))),
    h("div", { class: "stats" }, stat("People", r.members), stat("With two-step", `${r.with_2fa_percent}%`, `${r.with_2fa} of ${r.members}`), stat("Signed in", r.signed_in, `different people, ${days} days`), stat("Failed", s.failed)),
    h("div", { class: "card" }, h("h2", {}, "Sign-ins"), s.ok + s.failed ? bars(s.by_day) : h("p", { class: "empty" }, "No sign-ins in this period yet.")),
    h("div", { class: "grid-2" },
      h("div", { class: "card" }, h("h2", {}, "Two-step"), meter(r.with_2fa, r.members, `${r.with_2fa} of ${r.members} people`)),
      h("div", { class: "card" }, h("h2", {}, "Administrators"), h("p", {}, h("strong", {}, String(r.administrators)), " of ", String(r.members), " people administer this app."))),
    h("div", { class: "card" }, h("h2", {}, "What happened"), table(["Event", "Done", "Failed"], r.events.slice(0, 12).map((x) => [eventName(x.event), x.ok, x.failed]), "Nothing in this period.")));
}

/** How many events are waiting, delivered or given up on, for the Connection page. */
function eventsBadges(e) {
  const n = (k) => e?.[k] || 0;
  return [n("pending") + n("sending") ? h("span", { class: "badge warn" }, `${n("pending") + n("sending")} waiting`) : null,
    n("failed") ? h("span", { class: "badge off" }, `${n("failed")} failed`) : null,
    n("done") ? h("span", { class: "badge ok" }, `${n("done")} delivered`) : null];
}

async function connection(body, box, p) {
  const out = h("div", {});
  const c = await api(`/admin/projects/${p.client_id}`);
  const admin = state.me.user.is_admin;
  const row = (k, val) => h("tr", {}, h("th", { scope: "row" }, k), h("td", {}, val));
  const patch = (b) => withStepUp(() => api(`/admin/oidc-clients/${p.client_id}`, { method: "PATCH", body: b }));
  const realms = admin ? await api("/admin/realms").catch(() => []) : [];
  const groups = realms.filter((r) => r.kind === "group");
  const vv = (id) => document.getElementById(id).value;
  const here = c.realm;
  const empty = here.users === 0;
  const peopleCard = !admin ? null : h("div", { class: "card" }, h("h2", {}, "Its people"),
    h("p", { class: "hint" }, here.kind === "group" ? `This app shares its people with the group “${here.name}”.` : "This app has its own people. No other app can see or use them."),
    h("p", { class: "hint" }, `${here.users} ${here.users === 1 ? "person" : "people"}. QAuth administrators can never see who they are; that is for its own administrators.`),
    here.kind === "standalone" ? h("p", { class: "hint" }, "Share people with other apps? ", h("a", { href: "/admin/settings/groups", "data-link": true }, "Create a group"), ", then move this app into it below.") : null,
    h("form", { class: "row end", onsubmit: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${p.client_id}/realm`, { method: "PUT", body: { realm_id: vv("mv-realm") || null } }));
      await loadApps(); await connection(body, box, p);
    }) },
      h("div", {}, h("label", { for: "mv-realm" }, "Move to"), h("select", { id: "mv-realm", disabled: !empty },
        h("option", { value: "", selected: here.kind === "standalone" }, "Its own people"),
        groups.map((g) => h("option", { value: g.id, selected: g.id === here.id }, `The group “${g.name}”`)))),
      h("p", {}, h("button", { type: "submit", disabled: !empty }, "Move")),
      empty ? null : h("p", { class: "hint" }, "People never move between groups, so this is possible only while there are none.")),
    h("h3", {}, "First administrator"),
    h("p", { class: "hint" }, "A new app has nobody to run it. Invite one person by email; they choose their own password and then manage its people."),
    h("form", { class: "row end", onsubmit: action(out, async () => {
      const r = await withStepUp(() => api(`/admin/projects/${p.client_id}/first-admin`, { method: "POST", body: { email: vv("fa-email") } }));
      mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, "Invitation made. Send this link to that person. It is shown only once.")), h("p", { class: "secret mono" }, `${location.origin}/register?invite=${r.token}`)));
    }) },
      field("fa-email", "Their email", { type: "email", required: true, autocomplete: "off" }),
      h("p", {}, h("button", { type: "submit" }, "Invite"))),
    h("h3", {}, "Lost password"),
    h("p", { class: "hint" }, "Set a temporary password for someone of this app who cannot get in. They must choose a new one at their next sign-in. This is recorded in the activity log."),
    h("form", { class: "row end", onsubmit: action(out, async () => {
      const r = await withStepUp(() => api(`/admin/projects/${p.client_id}/reset-password`, { method: "POST", body: { email: vv("rp-email") } }));
      mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, "Temporary password. Hand it over now. It is shown only once.")), h("p", { class: "secret mono" }, r.temporary_password)));
    }) },
      field("rp-email", "Their email", { type: "email", required: true, autocomplete: "off" }),
      h("p", {}, h("button", { type: "submit", class: "danger" }, "Reset password"))));
  mount(body, out, peopleCard, h("div", { class: "card" }, h("h2", {}, "How the application connects"),
    h("div", { class: "table-wrap" }, h("table", {}, h("tbody", {},
      row("Client ID", h("span", { class: "mono" }, c.client_id)),
      row("Sign-in address", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/authorize`)),
      row("Issuer", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/realms/${c.realm.id}`)),
      row("Discovery address", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/realms/${c.realm.id}/.well-known/openid-configuration`)),
      row("Key set (JWKS)", h("span", { class: "mono" }, `${location.origin}${prefix}/jwks/${c.realm.id}`)),
      row("Token address", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/token`)),
      row("Logout address", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/logout`)),
      row("Revocation address", h("span", { class: "mono" }, `${location.origin}${prefix}/oidc/revoke`)),
      row("Redirect addresses", h("span", { class: "mono" }, c.redirect_uris.join(", "))),
      row("After logout", c.post_logout_redirect_uris.length ? h("span", { class: "mono" }, c.post_logout_redirect_uris.join(", ")) : h("span", { class: "hint" }, "None. The app cannot send the browser anywhere after it ends the session here.")),
      row("Stays signed in", c.scopes.includes("offline_access") ? h("span", { class: "badge ok" }, "refresh tokens allowed") : h("span", { class: "hint" }, "No refresh tokens: the app has the short access token only.")),
      row("People events", c.lifecycle_uri ? h("span", {}, h("span", { class: "mono" }, c.lifecycle_uri), " ", eventsBadges(c.events)) : h("span", { class: "hint" }, "Not sent. The app is not told when someone is created, disabled or deleted.")),
      row("Client secret", c.public ? "None (a public client relies on PKCE)" : "Kept hidden. An instance administrator can issue a new one."),
      row("Status", c.enabled ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge off" }, "off"))))),
    admin ? h("form", { class: "row end", onsubmit: action(out, async (e) => {
      e.preventDefault();
      await patch({ lifecycle_uri: vv("lc-uri").trim() });
      await connection(body, box, p);
    }) },
      field("lc-uri", "Address for people events", { type: "url", value: c.lifecycle_uri || "", placeholder: "https://app.example.com/qauth/events" }, "The app is told here when a person of this app is created, disabled, enabled or deleted, in a signed message it can check with its key set. Leave empty to turn it off."),
      h("p", {}, h("button", { type: "submit" }, "Save"))) : null,
    admin ? h("form", { class: "subform", onsubmit: action(out, async (e) => {
      e.preventDefault();
      const uris = vv("pl-uris").split(/\n/).map((x) => x.trim()).filter(Boolean);
      const scopes = c.scopes.filter((x) => x !== "offline_access");
      if (document.getElementById("pl-offline").checked) scopes.push("offline_access");
      await patch({ post_logout_redirect_uris: uris, scopes });
      await connection(body, box, p);
    }) },
      h("h3", {}, "Signing out and staying signed in"),
      h("div", {}, h("label", { for: "pl-uris" }, "Addresses the app may send the browser to after it signs the person out (one per line)"),
        h("textarea", { id: "pl-uris", rows: "2", class: "mono" }, c.post_logout_redirect_uris.join("\n")),
        h("p", { class: "hint" }, "The app ends the session here with the logout address above and its id_token_hint; the person then comes back to one of these.")),
      h("label", { class: "check" }, h("input", { type: "checkbox", id: "pl-offline", checked: c.scopes.includes("offline_access") }), " Allow refresh tokens (the offline_access scope)"),
      h("p", { class: "hint" }, "The app stays signed in past the short access token while the person's sign-in here lives. It ends when they sign out, change their password or are disabled."),
      h("p", {}, h("button", { type: "submit" }, "Save"))) : null,
    admin ? h("div", { class: "row" },
      c.public ? null : h("button", { type: "button", onclick: action(out, async () => { const r = await patch({ rotate_secret: true }); mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, "New secret. Copy it now. It is shown only once.")), h("p", { class: "secret mono" }, r.client_secret))); }) }, "New secret"),
      h("button", { type: "button", onclick: action(out, async () => { await patch({ enabled: !c.enabled }); await connection(body, box, p); }) }, c.enabled ? "Turn off" : "Turn on"),
      h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog(`Delete ${p.name}?`, "Its people, settings and sign-in connection are removed. This cannot be undone.", "Delete app"))) return; await withStepUp(() => api(`/admin/oidc-clients/${p.client_id}`, { method: "DELETE" })); await loadApps(); navigate("/admin/settings/shared-login"); }) }, "Delete app"))
      : h("p", { class: "hint" }, "Changing the secret or deleting the app is done by a QAuth administrator.")));
}
