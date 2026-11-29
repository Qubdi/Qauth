// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, fmt, avatar, stat, eventName, icon, actionsHead, copyButton, downloadBlob } from "../dom.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { action, confirmDialog, navigate, state, withStepUp } from "../shell.js";
import { userDetail } from "./admin_user.js";
import { rolesView } from "./admin_roles.js";
import { settingsView, settingsTitle } from "./admin_settings.js";
import { reportsView } from "./admin_reports.js";
import { bulkInviteCard } from "./bulk_invite.js";

const TITLES = { "": ["Users", "Everyone who has an account here."], invitations: ["Invitations", "Invite people to create an account."], roles: ["Roles", "What each role may do, and custom roles of your own."], audit: ["Security log", "Every sign-in and change, in order."], reports: ["Reports", "Who is here, how they sign in, and how strong that sign-in is."], settings: ["Settings", ""], projects: ["App settings", "Who can open this app, and its own two-step verification, single sign-on and email."], users: ["Users", ""] };
const v = (id) => document.getElementById(id)?.value ?? ""; // null-safe: the first load runs before the page is on screen

export async function adminView({ match }) {
  if (!state.me) return navigate(`/login?next=${encodeURIComponent(location.pathname + location.search)}`, { replace: true });
  if (!state.me.user.is_admin) return { title: "Administration", nodes: [message("error", "Only administrators can open this area.")] };
  const tab = (match[1] || "").replace(/^\//, "");
  const sub = (match[2] || "").replace(/^\//, "");
  const box = h("div", {});
  const body = h("div", {});
  const run = (fn) => fn().catch((err) => mount(box, message("error", err instanceof ApiError ? explain(err) : String(err.message || err))));
  if (tab === "users" && sub) run(() => userDetail(body, box, sub));
  else if (tab === "roles") run(() => rolesView(body, box));
  else if (tab === "reports") run(() => reportsView(body, box));
  else if (tab === "settings") run(() => settingsView(body, box, sub));
  else if (tab === "projects" && sub) { navigate(`/p/${sub}/settings`, { replace: true }); return null; }
  else run(() => ({ "": users, invitations, audit }[tab] || users)(body, box));
  const [title, lead] = TITLES[tab] || TITLES[""];
  const detail = tab === "users" && sub;
  return { title: tab === "settings" ? settingsTitle(sub) : detail ? "Account details" : title, lead: tab === "settings" ? "" : detail ? "" : lead, nodes: [box, body] };
}

async function users(body, box) {
  const stats = h("div", { class: "stats" });
  const list = h("div", {});
  const out = h("div", {});
  const PAGE = 50;
  let offset = 0;
  async function load() {
    const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
    if (v("q")) params.set("search", v("q"));
    if (v("status")) params.set("status", v("status"));
    const page = await api(`/admin/users?${params}`);
    const [active, disabled] = await Promise.all(["active", "disabled"].map((s) => api(`/admin/users?limit=1&status=${s}`)));
    mount(stats, stat("Accounts", active.total + disabled.total), stat("Active", active.total), stat("Disabled", disabled.total));
    const pager = h("div", { class: "row pager" },
      h("button", { type: "button", disabled: offset === 0, onclick: action(box, async () => { offset = Math.max(0, offset - PAGE); await load(); }) }, "Previous"),
      h("span", { class: "hint" }, page.total ? `${offset + 1} to ${Math.min(offset + PAGE, page.total)} of ${page.total}` : "None"),
      h("button", { type: "button", disabled: offset + PAGE >= page.total, onclick: action(box, async () => { offset += PAGE; await load(); }) }, "Next"));
    mount(list, h("p", { class: "hint" }, `${page.total} account(s)`),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Account"), h("th", { class: "hide-sm" }, "Last sign-in"), h("th", {}, "Actions"))),
        h("tbody", {}, page.items.map((u) => h("tr", {},
          h("td", {}, avatar(u.display_name || u.email), h("a", { href: `/admin/users/${u.id}`, "data-link": true }, h("strong", {}, u.display_name || u.email)), h("br", {}), u.email, " ", u.is_admin ? h("span", { class: "badge" }, "admin") : null, " ", u.status === "disabled" ? h("span", { class: "badge off" }, "disabled") : null, " ", u.mfa_enabled ? h("span", { class: "badge ok" }, "MFA") : null),
          h("td", { class: "hide-sm" }, fmt(u.last_login_at)),
          h("td", {}, h("div", { class: "row" },
            u.status === "active"
              ? h("button", { type: "button", onclick: action(box, async () => { await withStepUp(() => api(`/admin/users/${u.id}/disable`, { method: "POST" })); await load(); }) }, "Disable")
              : h("button", { type: "button", onclick: action(box, async () => { await api(`/admin/users/${u.id}/enable`, { method: "POST" }); await load(); }) }, "Enable"),
            h("button", { type: "button", onclick: action(box, async () => { await withStepUp(() => api(`/admin/users/${u.id}/force-signout`, { method: "POST" })); mount(box, message("ok", "Signed out everywhere.")); }) }, "Sign out"),
            h("button", { type: "button", onclick: action(box, async () => {
              const r = await withStepUp(() => api(`/admin/users/${u.id}/temporary-password`, { method: "POST" }));
              mount(box, h("div", { class: "msg ok" }, h("p", {}, `Temporary password for ${u.email} (shown once; they must change it):`), h("p", { class: "secret mono" }, r.temporary_password)));
            }) }, "Reset password"),
            u.mfa_enabled ? h("button", { type: "button", onclick: action(box, async () => { await withStepUp(() => api(`/admin/users/${u.id}/reset-mfa`, { method: "POST" })); mount(box, message("ok", "Two-step verification removed.")); await load(); }) }, "Reset MFA") : null))))))), pager);
  }
  mount(body, out, stats,
    h("form", { class: "card", onsubmit: (e) => { e.preventDefault(); offset = 0; action(box, load)(e); } },
      h("div", { class: "row end" }, h("div", {}, h("label", { for: "q" }, "Search"), h("input", { id: "q", type: "search" })),
        h("div", {}, h("label", { for: "status" }, "Status"), h("select", { id: "status" }, h("option", { value: "" }, "All"), h("option", { value: "active" }, "Active"), h("option", { value: "disabled" }, "Disabled"))),
        h("div", {}, h("button", { class: "primary", type: "submit" }, "Search")))),
    list,
    h("details", { class: "card fold" }, h("summary", {}, icon("plus"), " Add an account"),
    h("form", { onsubmit: action(box, async () => {
      await api("/admin/users", { method: "POST", body: { email: v("new-email"), display_name: v("new-name"), password: v("new-pw") || null } });
      mount(box, message("ok", "Account created.")); await load();
    }) },
    field("new-email", "Email", { type: "email", required: true }), field("new-name", "Name"),
    field("new-pw", "Temporary password (optional)", { type: "password", autocomplete: "new-password" }, "They must change it at first sign-in."),
    h("p", {}, h("button", { type: "submit" }, "Create")))));
  await load();
}

async function invitations(body, box) {
  const out = h("div", {});
  const list = h("div", {});
  let roles = [];
  try { roles = (await api("/admin/roles")).map((r) => r.name); } catch { roles = []; }
  let apps = [];
  try { apps = await api("/admin/oidc-clients"); } catch { apps = []; }  // only when apps can sign in here
  async function load() {
    const rows = await api("/invitations");
    if (!rows.length) { mount(list, h("p", { class: "empty" }, "No invitations yet. Create one above and send the link.")); return; }
    mount(list, h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "For"), h("th", {}, "Role"), h("th", { class: "hide-sm" }, "Uses"), h("th", {}, "Expires"), actionsHead())),
      h("tbody", {}, rows.map((i) => h("tr", {}, h("td", {}, i.email || "anyone with the link"), h("td", {}, i.role || "–", i.make_admin ? " (admin)" : ""), h("td", { class: "hide-sm" }, `${i.uses}/${i.max_uses}`), h("td", {}, i.revoked ? "revoked" : fmt(i.expires_at)),
        h("td", {}, i.revoked ? null : h("button", { type: "button", class: "danger", onclick: action(box, async () => { if (!(await confirmDialog("Revoke this invitation?", "The link stops working.", "Revoke"))) return; await api(`/invitations/${i.id}`, { method: "DELETE" }); await load(); }) }, "Revoke"))))))));
  }
  mount(body, out, h("form", { class: "card", onsubmit: action(out, async () => {
    const r = await withStepUp(() => api("/invitations", { method: "POST", body: { email: v("inv-email") || null, role: v("inv-role") || null, max_uses: Number(v("inv-uses")) || 1, ttl_days: Number(v("inv-days")) || 7, project: v("inv-app") || null, send_email: !!document.getElementById("inv-mail")?.checked } }));
    if (!r.token) { mount(out, h("div", { class: "msg ok" }, h("p", {}, `The invitation was emailed to ${r.email}. The link is not shown here.`))); await load(); return; }
    const link = `${location.origin}/register?invite=${r.token}`;
    mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, "Send this link. It is shown only once:")), h("p", { class: "secret mono" }, link),
      copyButton(link, "invitation link")));
    await load();
  }) }, h("h2", {}, "Invite someone"),
  field("inv-email", "Email (optional)", { type: "email" }, "If set, only this address can use the link."),
  h("div", {}, h("label", { for: "inv-role" }, "Role"), roles.length ? h("select", { id: "inv-role" }, h("option", { value: "" }, "No role"), roles.map((r) => h("option", { value: r }, r))) : h("input", { id: "inv-role", placeholder: "member" })),
  apps.length ? h("div", {}, h("label", { for: "inv-app" }, "For app (optional)"), h("select", { id: "inv-app" }, h("option", { value: "" }, "Not for one app"), apps.map((x) => h("option", { value: x.client_id }, x.name))),
    h("p", { class: "hint" }, "An invitation for an app is emailed through that app's own email choice.")) : null,
  h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "inv-mail" }), " Send it by email to the address above")),
  h("div", { class: "grid-2" }, field("inv-uses", "Number of uses", { type: "number", value: "1", min: "1" }), field("inv-days", "Valid for", { type: "number", value: "7", min: "1", max: "365", unit: "days" })),
  h("p", {}, h("button", { class: "primary", type: "submit" }, "Create invitation"))),
  bulkInviteCard(box, "/invitations/bulk", { call: (f) => withStepUp(f), extra: () => ({ role: document.getElementById("inv-role")?.value || null }), done: load }), list);
  await load();
}

async function audit(body, box) {
  const table = h("tbody", {});
  const more = h("p", {});
  let filters = "";
  async function load(before) {
    const page = await api(`/admin/audit?limit=100${filters}${before ? `&before_id=${before}` : ""}`);
    if (!before) table.replaceChildren();
    page.items.forEach((r) => table.append(h("tr", {}, h("td", {}, fmt(r.occurred_at)), h("td", {}, eventName(r.event), r.outcome === "failure" ? [" ", h("span", { class: "badge off" }, "failed")] : null, h("br", {}), h("span", { class: "hint mono" }, r.event)),
      h("td", { class: "hide-sm" }, r.actor_email || r.actor_type), h("td", { class: "hide-sm" }, r.ip))));
    mount(more, page.next_before_id ? h("button", { type: "button", onclick: action(box, () => load(page.next_before_id)) }, "Show older") : null);
  }
  mount(body, h("form", { class: "card", onsubmit: (e) => { e.preventDefault(); filters = `${v("ev") ? `&event=${encodeURIComponent(v("ev"))}` : ""}${v("oc") ? `&outcome=${v("oc")}` : ""}`; action(box, () => load())(e); } },
    h("div", { class: "row end" }, h("div", {}, h("label", { for: "ev" }, "Event"), h("input", { id: "ev", placeholder: "auth.sign_in_failed" })),
      h("div", {}, h("label", { for: "oc" }, "Outcome"), h("select", { id: "oc" }, h("option", { value: "" }, "Any"), h("option", { value: "success" }, "Success"), h("option", { value: "failure" }, "Failure"))),
      h("div", {}, h("button", { class: "primary", type: "submit" }, "Filter")),
      h("div", {}, h("button", { type: "button", onclick: action(box, async () => {
        // api() renews an expired token and raises step_up_required, which withStepUp answers with the dialog
        const r = await withStepUp(() => api(`/admin/audit/export?format=csv${filters}`, { raw: true }));
        downloadBlob(await r.blob(), "audit.csv");
      }) }, "Export CSV")))),
    h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "What"), h("th", { class: "hide-sm" }, "Who"), h("th", { class: "hide-sm" }, "Address"))), table)), more));
  await load();
}
