// SPDX-License-Identifier: Apache-2.0
// Reports: who is here, how they sign in, how strong that sign-in is, what the apps use.
import { h, mount, message, stat, fmt } from "../dom.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { state } from "../shell.js";

const PERIODS = [7, 30, 90];
const EVENT_NAMES = {
  "auth.sign_in": "Signed in", "auth.sign_in_failed": "Failed sign-in", "auth.lockout": "Locked out",
  "user.registered": "Registered", "invitation.created": "Invitation created", "invitation.redeemed": "Invitation used",
  "auth.step_up": "Confirmed password again", "mfa.enrolled": "Two-step turned on", "mfa.failed": "Wrong two-step code",
  "password.changed": "Password changed", "oidc.token_issued": "App sign-in", "session.revoked": "Device signed out",
};
const label = (e) => EVENT_NAMES[e] || (e.replace(/[._]/g, " ").replace(/^./, (c) => c.toUpperCase()));
const METHODS = { password: "Password", sso: "Single sign-on" };

function bars(days) {
  const peak = Math.max(1, ...days.map((d) => d.ok + d.failed));
  const total = days.reduce((n, d) => n + d.ok + d.failed, 0);
  const chart = h("div", { class: "bars", role: "img", "aria-label": `Sign-ins per day. ${total} in this period.` },
    days.map((d) => {
      const col = h("div", { class: "bar-col", title: `${d.day}: ${d.ok} signed in, ${d.failed} failed` },
        h("span", { class: "bar fail" }), h("span", { class: "bar ok" }));
      col.children[0].style.setProperty("--h", String((100 * d.failed) / peak));
      col.children[1].style.setProperty("--h", String((100 * d.ok) / peak));
      return col;
    }));
  return h("div", {}, chart,
    h("p", { class: "axis hint" }, h("span", {}, days[0].day), h("span", {}, days[days.length - 1].day)),
    h("p", { class: "legend hint" }, h("span", { class: "swatch ok" }), " Signed in ", h("span", { class: "swatch fail" }), " Failed"),
    h("details", {}, h("summary", {}, "Show as a table"),
      h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Day", "Signed in", "Failed"].map((t) => h("th", {}, t)))),
        h("tbody", {}, days.filter((d) => d.ok || d.failed).map((d) => h("tr", {}, h("td", {}, d.day), h("td", {}, d.ok), h("td", {}, d.failed))))))));
}

function meter(value, max, text) {
  return h("div", { class: "meter-row" }, h("progress", { value: String(value), max: String(Math.max(max, 1)), "aria-label": text }), h("span", {}, text));
}

const table = (head, rows, empty) => rows.length
  ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, head.map((t) => h("th", {}, t)))), h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c)))))))
  : h("p", { class: "empty" }, empty);

async function download(kind, days, box) {
  try {
    const r = await api(`/admin/reports/export?kind=${kind}&days=${days}`, { raw: true });
    const url = URL.createObjectURL(await r.blob());
    const a = h("a", { href: url, download: `qauth-${kind}.csv` });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) { mount(box, message("error", err instanceof ApiError ? explain(err) : "Could not download.")); }
}

export async function reportsView(body, box) {
  const asked = Number(new URLSearchParams(location.search).get("days"));
  const days = PERIODS.includes(asked) ? asked : 30;
  let r;
  try { r = await api(`/admin/reports?days=${days}`); } catch (err) {
    mount(body, message("error", err instanceof ApiError ? explain(err) : "Could not load the reports."));
    return;
  }
  const p = r.people, s = r.sign_ins, a = r.assurance, g = r.registration;
  const modeText = { invite_only: "Invitation only", open: "Open to anyone", closed: "Closed" }[g.mode];
  mount(body,
    h("div", { class: "report-head" },
      h("nav", { class: "chips", "aria-label": "Period" }, PERIODS.map((n) =>
        h("a", { class: "chip", href: `/admin/reports?days=${n}`, "data-link": true, "aria-current": n === days ? "page" : null }, `Last ${n} days`))),
      h("p", { class: "hint" }, `Updated ${fmt(r.generated_at)}`)),
    h("div", { class: "stats" },
      stat("Active accounts", p.active, `${p.disabled} disabled`),
      stat("Signed in", p.signed_in, `of ${p.active} in the last ${days} days`),
      stat("Two-step on", `${p.with_2fa_percent}%`, `${p.with_2fa} of ${p.active} accounts`),
      stat("Failed sign-ins", s.failed, `${s.failed_percent}% of attempts`)),
    h("div", { class: "card" }, h("h2", {}, "Sign-ins"),
      s.ok + s.failed ? bars(s.by_day) : h("p", { class: "empty" }, "No sign-ins in this period yet."),
      s.by_method.length ? h("p", { class: "hint" }, "By method: ", s.by_method.map((m) => `${METHODS[m.method] || m.method} ${m.count}`).join(" · ")) : null,
      s.lockouts ? h("p", { class: "msg error" }, `${s.lockouts} account lockout(s) in this period. Repeated failures can mean someone is guessing passwords.`) : null),
    h("div", { class: "grid-2" },
      h("div", { class: "card" }, h("h2", {}, "How strongly people are signed in"),
        h("p", { class: "hint" }, "Level 1 is one factor (a password or single sign-on). Level 2 is two: a password plus a code or security key. Counts are for devices signed in right now."),
        meter(a.aal2, a.sessions, `${a.aal2} at level 2 (${a.aal2_percent}%)`),
        meter(a.aal1, a.sessions, `${a.aal1} at level 1`),
        a.enrolled_on_one_factor ? h("p", { class: "hint" }, `${a.enrolled_on_one_factor} ${a.enrolled_on_one_factor === 1 ? "person has" : "people have"} two-step set up but ${a.enrolled_on_one_factor === 1 ? "is" : "are"} signed in with one factor. Apps that require two-step will ask them to confirm.`) : null),
      h("div", { class: "card" }, h("h2", {}, "Two-step verification"),
        meter(p.with_2fa, p.active, `${p.with_2fa} of ${p.active} accounts`),
        meter(p.admins_with_2fa, p.admins, `${p.admins_with_2fa} of ${p.admins} administrators`),
        p.unverified ? h("p", { class: "hint" }, `${p.unverified} account(s) have not verified their email.`) : null)),
    h("div", { class: "card" }, h("h2", {}, "Registration"),
      h("p", {}, h("span", { class: `badge ${g.mode === "open" ? "warn" : "ok"}` }, modeText), " ",
        h("a", { href: "/admin/settings/sign-up", "data-link": true }, "Change")),
      h("div", { class: "stats" },
        stat("New accounts", p.joined), stat("Self-registered (all time)", p.self_registered),
        stat("Invitations created", g.invitations_created), stat("Invitations used", g.invitations_redeemed),
        stat("Open invitations", g.invitations_outstanding), stat("Rejected links", g.invitations_rejected))),
    h("div", { class: "card" }, h("h2", {}, "Apps"),
      state.config?.oidc_provider === false ? h("p", { class: "hint" }, "Apps sign in here through OpenID Connect.") : null,
      table(["App", "Sign-ins", "Failed"], r.apps.map((x) => [h("a", { href: `/admin/projects/${x.client_id}`, "data-link": true }, x.name), x.sign_ins, x.failed]), "No apps are registered yet.")),
    h("div", { class: "grid-2" },
      h("div", { class: "card" }, h("h2", {}, "People by role"),
        table(["Role", "People"], r.roles.map((x) => [h("span", { class: "badge" }, x.role), x.people]), "Nobody has a role yet.")),
      h("div", { class: "card" }, h("h2", {}, "What happened"),
        table(["Event", "Done", "Failed"], r.events.slice(0, 12).map((x) => [label(x.event), x.ok, x.failed]), "Nothing in this period."))),
    h("div", { class: "card" }, h("h2", {}, "Download"),
      h("p", { class: "hint" }, "Spreadsheets (CSV) for the period above. The people list covers everyone."),
      h("div", { class: "row" }, [["people", "People"], ["sign_ins", "Sign-ins per day"], ["apps", "Apps"], ["events", "Events"]].map(([kind, text]) =>
        h("button", { type: "button", onclick: () => download(kind, days, box) }, text)))));
}
