// SPDX-License-Identifier: Apache-2.0
import { h, mount, message, downloadBlob, unitBox } from "../dom.js";
import { api } from "../api.js";
import { action } from "../shell.js";

const WHY = {
  invalid_email: "not a valid address",
  duplicate_in_list: "listed twice",
  already_has_account: "already has an account",
  already_invited: "already has an open invitation",
  unknown_role: "unknown role",
};

function csvCell(s) {
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`; // a spreadsheet would run it as a formula
  return /[",\n\r]/.test(s) ? `"${s.replaceAll('"', '""')}"` : s;
}

/** "Invite many people": paste addresses or load a CSV. `path` is the bulk address, `call` wraps the
 * request (for example with the confirm-it-is-you step), `extra` adds fields such as a role, and
 * `done` runs after a batch (to refresh the list of invitations). */
export function bulkInviteCard(box, path, { call = (f) => f(), extra = () => ({}), done = () => {}, prefix = "bi" } = {}) {
  const out = h("div", {});
  const v = (id) => document.getElementById(`${prefix}-${id}`).value;
  const csvText = h("textarea", { id: `${prefix}-list`, rows: "5", class: "mono", placeholder: "ann@example.com\nbo@example.com" });
  const file = h("input", { type: "file", id: `${prefix}-file`, accept: ".csv,.txt,text/csv,text/plain",
    onchange: async (e) => {
      const f = e.target.files[0];
      if (!f) return;
      if (f.size > 256 * 1024) { mount(out, message("error", "That file is too large. Keep it under 256 KB, or split it.")); e.target.value = ""; return; }
      csvText.value = await f.text();
    } });
  const show = (r) => {
    const links = r.results.filter((x) => x.token);
    const rows = r.results.filter((x) => x.status !== "invited" || x.token);
    mount(out, message(r.failed ? "error" : "ok", `${r.invited} invited, ${r.skipped} skipped, ${r.failed} could not be invited.`),
      r.results.some((x) => x.status !== "invited") ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Address"), h("th", {}, "Result"))),
        h("tbody", {}, r.results.filter((x) => x.status !== "invited").map((x) => h("tr", {}, h("td", {}, x.email), h("td", {}, `${x.status}: ${WHY[x.reason] || x.reason}`)))))) : null,
      links.length ? h("div", {}, h("p", {}, h("strong", {}, `${links.length} links are shown only once. Send each to its person:`)),
        h("button", { type: "button", onclick: () => {
          const csv = "email,link\n" + links.map((x) => `${csvCell(x.email)},${csvCell(`${location.origin}/register?invite=${x.token}`)}`).join("\n") + "\n";
          downloadBlob(new Blob([csv], { type: "text/csv" }), "invitation-links.csv");
        } }, "Download the links (CSV)")) : (rows.length === 0 && r.invited ? h("p", { class: "hint" }, "Each link was sent to its address; none is shown here.") : null));
  };
  return h("form", { class: "card", onsubmit: action(out, async () => {
    const r = await call(() => api(path, { method: "POST", body: { csv: v("list"), ttl_days: Number(v("days")) || 7, send_email: document.getElementById(`${prefix}-mail`).checked, ...extra() } }));
    show(r); await done();
  }) }, h("h2", {}, "Invite many people"),
  h("p", { class: "hint" }, "Paste addresses, one per line, or load a CSV file with an email column. Each person gets their own single-use link, tied to their address. Up to 500 at a time. Administrators are not made this way."),
  h("div", {}, h("label", { for: `${prefix}-list` }, "Addresses or CSV"), csvText),
  h("div", {}, h("label", { for: `${prefix}-file` }, "Or load a file"), file),
  h("p", {}, h("label", {}, h("input", { type: "checkbox", id: `${prefix}-mail` }), " Send each link by email")),
  h("div", {}, h("label", { for: `${prefix}-days` }, "Valid for"), unitBox(h("input", { id: `${prefix}-days`, type: "number", value: "7", min: "1", max: "365" }), "days")),
  h("p", {}, h("button", { class: "primary", type: "submit" }, "Invite them")), out);
}
