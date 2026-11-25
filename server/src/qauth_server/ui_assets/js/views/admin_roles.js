// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, actionsHead } from "../dom.js";
import { api, ApiError } from "../api.js";
import { action, confirmDialog, withStepUp } from "../shell.js";

const v = (id) => document.getElementById(id).value;

export async function rolesView(body, box) {
  const out = h("div", {});
  const [roles, permissions] = await Promise.all([api("/admin/roles"), api("/admin/permissions")]);
  const names = Object.keys(permissions).sort();
  const products = [...new Set(names.map((n) => n.split(".")[0]))];

  function editor(role) {
    const have = new Set(role?.permissions || []);
    const boxes = products.map((product) => h("fieldset", {}, h("legend", {}, product),
      h("label", {}, h("input", { type: "checkbox", class: "perm", value: `${product}.*`, checked: have.has(`${product}.*`) }), ` Everything in ${product}`),
      names.filter((n) => n.startsWith(product + ".")).map((n) => h("div", {}, h("label", {}, h("input", { type: "checkbox", class: "perm", value: n, checked: have.has(n) }), ` ${n} `, h("span", { class: "hint" }, permissions[n]))))));
    const picked = () => [...document.querySelectorAll("input.perm:checked")].map((i) => i.value);
    return h("form", { class: "card", onsubmit: action(out, async () => {
      if (role) await withStepUp(() => api(`/admin/roles/${role.name}`, { method: "PATCH", body: { description: v("rd"), permissions: picked() } }));
      else await withStepUp(() => api("/admin/roles", { method: "POST", body: { name: v("rn"), description: v("rd"), permissions: picked() } }));
      mount(out, message("ok", "Saved.")); await rolesView(body, box);
    }) },
      h("h2", {}, role ? `Edit ${role.name}` : "Create a role"),
      role ? null : field("rn", "Name", { required: true, pattern: "[a-z][a-z0-9_]{0,63}", placeholder: "triager" }, "Lower-case letters, digits and underscores."),
      field("rd", "Description", { value: role?.description || "" }),
      h("p", { class: "hint" }, "You can only give a role permissions that you have yourself."), boxes,
      h("p", { class: "row" }, h("button", { class: "primary", type: "submit" }, "Save role"),
        h("button", { type: "button", onclick: () => rolesView(body, box) }, "Cancel")));
  }

  async function remove(role, force) {
    try { await withStepUp(() => api(`/admin/roles/${role.name}${force ? "?force=true" : ""}`, { method: "DELETE" })); mount(out, message("ok", `Role ${role.name} deleted.`)); await rolesView(body, box); }
    catch (err) {
      if (err instanceof ApiError && err.code === "role_in_use") {
        mount(out, h("div", { class: "msg error", role: "alert" }, `${err.extra.holders || "Some"} people still have this role. `,
          h("button", { type: "button", class: "danger", onclick: () => remove(role, true) }, "Delete it and take it from them")));
      } else mount(out, message("error", "Could not delete the role."));
    }
  }

  mount(body, out, h("div", { class: "card" }, h("h2", {}, "Roles"),
    h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Role"), h("th", {}, "Gives"), actionsHead())),
      h("tbody", {}, roles.map((r) => h("tr", {},
        h("td", {}, h("strong", {}, r.name), " ", r.builtin ? h("span", { class: "badge" }, "built in") : null, r.description ? h("div", { class: "hint" }, r.description) : null),
        h("td", { class: "mono" }, r.permissions.join(", ") || "nothing"),
        h("td", {}, r.builtin ? null : h("div", { class: "row" },
          h("button", { type: "button", onclick: () => mount(out, editor(r)) }, "Edit"),
          h("button", { type: "button", class: "danger", onclick: async () => { if (await confirmDialog(`Delete the role “${r.name}”?`, "People who hold it are asked about before it is taken from them.", "Delete role")) await remove(r, false); } }, "Delete"))))))))),
    h("p", {}, h("button", { type: "button", class: "primary", onclick: () => mount(out, editor(null)) }, "Create a role")));
}
