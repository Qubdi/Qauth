// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, fmt, actionsHead } from "../dom.js";
import { api, setToken } from "../api.js";
import { action, confirmDialog, loadMe, navigate, state, withStepUp } from "../shell.js";

const v = (id) => document.getElementById(id).value;

export async function userDetail(body, box, id) {
  const [u, assignments, roles, projects] = await Promise.all([
    api(`/admin/users/${id}`), api(`/admin/roles/assignments?user_id=${id}`),
    api("/admin/roles").catch(() => []), api(`/admin/users/${id}/projects`).catch(() => []),
  ]);
  const out = h("div", {});
  const reload = () => userDetail(body, box, id);
  const me = state.me.user.id === u.id;

  mount(body, out,
    h("p", {}, h("a", { href: "/admin", "data-link": true }, "← All accounts")),
    h("div", { class: "card" },
      h("h2", {}, u.display_name || u.email),
      h("p", {}, u.email, " ", u.is_admin ? h("span", { class: "badge" }, "administrator") : null, " ",
        u.status === "disabled" ? h("span", { class: "badge" }, "disabled") : null, " ",
        u.mfa_enabled ? h("span", { class: "badge" }, "two-step on") : null, " ",
        u.email_verified ? h("span", { class: "badge" }, "email verified") : h("span", { class: "badge" }, "email not verified")),
      h("p", { class: "hint" }, `Created ${fmt(u.created_at)} · last sign-in ${fmt(u.last_login_at)}`),
      me ? h("p", { class: "hint" }, "This is you. Use your own account pages to change your settings.") : null,
      h("form", { onsubmit: action(out, async () => { await api(`/admin/users/${id}`, { method: "PATCH", body: { display_name: v("dn") } }); mount(out, message("ok", "Saved.")); await reload(); }) },
        field("dn", "Name", { value: u.display_name }), h("p", {}, h("button", { type: "submit" }, "Save name")))),

    h("div", { class: "card" }, h("h2", {}, "Apps"),
      h("p", { class: "hint" }, "Where this person can sign in. Add or remove people on each app's page."),
      projects.length ? h("ul", { class: "plain" }, projects.map((p) => h("li", {}, h("a", { href: `/p/${p.client_id}`, "data-link": true }, p.name), " ",
        p.member ? h("span", { class: "badge" }, "member") : h("span", { class: "badge off" }, "open to everyone"), " ",
        p.two_step ? h("span", { class: "badge ok" }, "authenticator on") : null))) : h("p", { class: "empty" }, "Not part of any app.")),

    h("div", { class: "card" }, h("h2", {}, "Roles"),
      assignments.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Role"), h("th", {}, "Where"), actionsHead())),
        h("tbody", {}, assignments.map((a) => h("tr", {}, h("td", {}, a.role), h("td", {}, a.scope_type === "instance" ? "everywhere" : `${a.scope_type} ${a.scope_id}`),
          h("td", {}, h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog(`Remove the role “${a.role}”?`, "They lose what it allows at once.", "Remove"))) return; await withStepUp(() => api("/admin/roles/assignments", { method: "DELETE", body: a })); await reload(); }) }, "Remove"))))))) : h("p", {}, "No roles."),
      h("form", { onsubmit: action(out, async () => {
        await withStepUp(() => api("/admin/roles/assignments", { method: "POST", body: { user_id: id, role: v("ar-role"), scope_type: v("ar-type"), scope_id: v("ar-scope") } }));
        await reload();
      }) },
        h("div", { class: "row end" },
          h("div", {}, h("label", { for: "ar-role" }, "Role"), roles.length ? h("select", { id: "ar-role" }, roles.map((r) => h("option", { value: r.name }, r.name))) : h("input", { id: "ar-role", placeholder: "member" })),
          h("div", {}, h("label", { for: "ar-type" }, "Applies to"), h("select", { id: "ar-type" }, ["instance", "workspace", "project"].map((t) => h("option", { value: t }, t === "instance" ? "everything" : t)))),
          h("div", {}, h("label", { for: "ar-scope" }, "Name or id (not for everything)"), h("input", { id: "ar-scope" })),
          h("div", {}, h("button", { type: "submit" }, "Give role"))))),

    me ? null : h("div", { class: "card" }, h("h2", {}, "Administrator"),
      h("p", {}, u.is_admin ? "This person is an administrator." : "This person is not an administrator."),
      h("button", { type: "button", onclick: action(out, async () => {
        await withStepUp(() => api(`/admin/users/${id}`, { method: "PATCH", body: { is_admin: !u.is_admin } })); await reload();
      }) }, u.is_admin ? "Remove administrator rights" : "Make administrator")),

    me || u.is_admin || !state.config?.impersonation ? null : h("div", { class: "card" }, h("h2", {}, "Sign in as this person (support)"),
      h("p", { class: "hint" }, "For helping someone. They are told by email, it ends after 30 minutes, and changing their password or security settings is blocked."),
      h("form", { onsubmit: action(out, async () => {
        const r = await withStepUp(() => api(`/admin/users/${id}/impersonate`, { method: "POST", body: { reason: v("why") } }));
        setToken(r.access_token, { impersonated: true }); await loadMe(); navigate("/account");
      }) }, field("why", "Reason (kept in the security log)", { required: true, minlength: "8", placeholder: "Support ticket 1234" }),
      h("p", {}, h("button", { type: "submit" }, "Sign in as this person")))),

    me ? null : h("div", { class: "card" }, h("h2", {}, "Delete this account"),
      h("p", {}, "Removes the person, their devices, keys and tokens. The security log keeps an anonymous record."),
      h("form", { onsubmit: action(out, async () => {
        if (!document.getElementById("del-sure").checked) throw new Error("Tick the box to confirm.");
        await withStepUp(() => api(`/admin/users/${id}`, { method: "DELETE" })); navigate("/admin");
      }) }, h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "del-sure" }), ` I want to delete ${u.email}`)),
      h("p", {}, h("button", { type: "submit", class: "danger" }, "Delete account")))));
}
