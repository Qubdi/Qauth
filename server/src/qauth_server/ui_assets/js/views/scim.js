// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, fmt, copyButton } from "../dom.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { action, withStepUp, confirmDialog } from "../shell.js";

/** Directory sync (SCIM): keys for a company directory (Entra ID, Okta, ...) that creates, updates and
 * turns off the people of this pool. `base` is "/admin/scim-tokens" for QAuth's own people or
 * `/admin/projects/<id>/scim-tokens` for an app's or group's. */
export function scimCard(base) {
  const card = h("div", { class: "card" });
  const out = h("div", {});
  const draw = async () => {
    const keys = await api(base);
    mount(card, h("h2", {}, "Directory sync (SCIM)"),
      h("p", { class: "hint" }, "Let a company directory such as Microsoft Entra ID or Okta create people here, change their names, turn them off and remove them. QAuth's own administrators are never changed this way. People are matched by email; they still sign in through single sign-on or a password they set by email."),
      out,
      keys.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Key"), h("th", {}, "Made"), h("th", {}, "Last used"), h("th", {}, ""))),
        h("tbody", {}, keys.map((k) => h("tr", {}, h("td", {}, k.name), h("td", {}, fmt(k.created_at)), h("td", {}, k.last_used_at ? fmt(k.last_used_at) : "never"),
          h("td", {}, h("button", { type: "button", class: "danger", onclick: action(out, async () => {
            if (!(await confirmDialog(`Revoke the key “${k.name}”?`, "The directory using it stops syncing at once.", "Revoke"))) return;
            await withStepUp(() => api(`${base}/${k.id}`, { method: "DELETE" })); await draw();
          }) }, "Revoke"))))))) : h("p", { class: "empty" }, "No keys yet."),
      h("form", { class: "row end", onsubmit: action(out, async () => {
        const r = await withStepUp(() => api(base, { method: "POST", body: { name: document.getElementById("scim-name").value } }));
        await draw();
        mount(out, h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, "Give these two values to your directory. The key is shown only once:")),
          h("p", {}, "Tenant URL"), h("p", { class: "secret mono" }, r.base_url), copyButton(r.base_url, "tenant URL"),
          h("p", {}, "Secret token"), h("p", { class: "secret mono" }, r.token), copyButton(r.token, "secret token")));
      }) }, field("scim-name", "Name for a new key", { required: true, maxlength: "120", placeholder: "Entra ID" }), h("p", {}, h("button", { type: "submit" }, "Create a key"))));
  };
  mount(card, out);
  draw().catch((err) => mount(out, message("error", err instanceof ApiError ? explain(err) : "Could not load the keys.")));
  return card;
}
