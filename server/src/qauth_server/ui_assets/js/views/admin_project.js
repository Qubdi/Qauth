// SPDX-License-Identifier: Apache-2.0
// One app's own choices. Each of two-step verification, single sign-on and email either follows
// the instance setting (the default) or is decided for this app alone.
import { h, mount, field, message, pill, copyButton, actionsHead } from "../dom.js";
import { riskCard } from "./risk.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { action, confirmDialog, state, withStepUp } from "../shell.js";
import { ssoProviders } from "./sso_providers.js";
import { keysCard } from "./admin_settings.js";  // (a cycle with that file, used only inside functions)

const v = (id) => document.getElementById(id)?.value ?? "";

/** A group of radio buttons; `current` is the saved value. Returns the element and a reader. */
const GROUP_NAMES = { mfa: "Two-step verification", sso: "Single sign-on", email: "Email", access: "Who can open this app", "dflt-mfa": "Default two-step verification", "signup-mode": "Who can create an account" };
export function choices(name, current, options) {
  const box = h("div", { class: "choices", role: "radiogroup", "aria-label": GROUP_NAMES[name] || name }, options.map(([value, title, text, extra]) =>
    h("label", { class: "choice" },
      h("input", { type: "radio", name, value, checked: value === current }),
      h("span", {}, h("strong", {}, title), text ? h("span", { class: "hint" }, text) : null, extra || null))));
  return { box, value: () => box.querySelector("input:checked")?.value };
}

/** The pages of an app's settings: a few common choices on each, the rest under "More options". */
const SETTINGS_TABS = [["", "Sign-in", "sign-in"], ["/people", "People", "access"], ["/email", "Email", "email"], ["/advanced", "Advanced", "advanced"]];

function settingsTabs(clientId, part) {
  const base = `/p/${clientId}/settings`;
  return h("nav", { class: "tabs", "aria-label": "Settings pages" }, h("ul", { role: "list" }, SETTINGS_TABS.map(([sub, label, id]) =>
    h("li", {}, h("a", { href: base + sub, "data-link": true, "aria-current": part === id ? "page" : null }, label)))));
}

/** The less common choices of a page, folded away so the page opens with what most people need. */
const more = (...nodes) => h("details", { class: "more" }, h("summary", {}, "More options"), ...nodes);

/** How long the activity log is kept. It belongs to the app's people (a group's log is shared). */
function retentionCard(cid, p, out) {
  const box = h("div", {});
  const draw = async () => {
    const r = await api(`/admin/projects/${cid}/audit-retention`);
    const grp = p.realm?.kind === "group" ? " The log is the group's, so this applies to all of its apps." : "";
    mount(box, h("form", { class: "row end", onsubmit: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${cid}/audit-retention`, { method: "PUT", body: { days: Number(document.getElementById("keep-days").value) } }));
      await draw();
    }) },
      field("keep-days", "Keep the activity log for", { type: "number", min: "30", max: "3650", value: String(r.days), required: true, unit: "days" },
        `${r.custom ? "Chosen for this log." : `The default is ${r.default_days} days.`} Between 30 days and 10 years. Older entries are deleted.${grp}`),
      h("p", {}, h("button", { type: "submit" }, "Save")),
      r.custom ? h("p", {}, h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`/admin/projects/${cid}/audit-retention`, { method: "PUT", body: { days: null } })); await draw(); }) }, "Use the default")) : null));
  };
  draw().catch((err) => mount(box, message("error", err instanceof ApiError ? explain(err) : "Could not load this setting.")));
  return h("div", { class: "card" }, h("h2", {}, "Activity log"), box);
}

/** One app's people ("people"), one of its settings pages ("sign-in", "people", "email", "advanced"), or its
 * group's page ("group"). What a group decides is edited on the group's page only; on its apps it is a short
 * summary with a link. */
export async function projectView(body, box, clientId, notice, part = "sign-in") {
  if (part === "settings") part = "sign-in";
  const out = h("div", {});
  mount(body, out);
  const redraw = (text) => projectView(body, box, clientId, text, part);
  let p;
  try { p = await api(`/admin/projects/${clientId}`); } catch (err) {
    mount(body, message("error", err instanceof ApiError ? explain(err) : "Could not load this app."));
    return;
  }
  const ssoBase = `/admin/projects/${clientId}/sso-providers`;
  const providers = await api(ssoBase).catch(() => p.providers.map((x) => ({ ...x, enabled: true })));
  // like the password rules, these choices belong to its people: in a group they are the group's and
  // every app in it follows them; only an app with its own people chooses for itself
  const groupNote = p.policy_scope === "group"
    ? h("p", { class: "hint" }, `This choice applies to the whole group “${p.realm.name}”, so it is the same for all of its apps.`) : null;
  // ---- two-step verification ----
  const defaultWord = p.mfa_default === "required" ? "required" : "not required";
  const mfa = choices("mfa", p.mfa, [
    ["inherit", "Follow the instance setting", `Currently ${defaultWord} for apps that have not chosen.`],
    ["required", "Required for this app", "People set up an authenticator for this app and enter its code when they sign in to it."],
    ["off", "Not required for this app", "People can open it without two-step verification."]]);
  // an app of a group may ask for more than its group, for itself only (never less)
  const extraBox = (id, label, text, asked, groupAsks, key, saved) => p.policy_scope !== "group" ? null : h("div", { class: "subform" },
    h("label", { class: "check" }, h("input", { type: "checkbox", id, checked: groupAsks || asked, disabled: groupAsks }), ` ${label}`),
    h("p", { class: "hint" }, groupAsks ? `The group “${p.realm.name}” already asks for this, so it applies here too.` : text),
    groupAsks ? null : h("p", {}, h("button", { type: "button", onclick: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { [key]: document.getElementById(id).checked } }));
      await redraw(saved);
    }) }, "Save for this app")));
  const mfaCard = h("div", { class: "card" },
    h("h2", {}, "Two-step verification (2FA)"),
    h("p", { class: "hint" }, "Each person sets up an authenticator for this app only, with its own QR code."),
    groupNote,
    h("p", { class: "hint" }, "Now: ", pill(p.mfa_required ? "required" : "not required", p.mfa_required ? "ok" : ""), " for this app."),
    mfa.box,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { mfa: mfa.value() } }));
      await redraw("Two-step verification choice saved.");
    }) }, "Save")));
  const mfaExtra = extraBox("extra-mfa", "Also require it for this app only", "The group's other apps keep the group's choice. This app asks for two-step on top of it.", p.extra?.mfa, p.group_asks_mfa, "extra_mfa", "Saved: this app now asks for two-step by itself.");

  // ---- single sign-on ----
  const pickBox = h("div", { class: "pick" }, providers.length
    ? providers.map((s) => h("label", {}, h("input", { type: "checkbox", value: s.slug, checked: p.sso.providers.includes(s.slug) }), ` ${s.label}`, s.enabled ? null : h("span", { class: "hint" }, " (off)")))
    : h("p", { class: "hint" }, "No providers are set up for this app yet. Add one below."));
  const sso = choices("sso", p.sso.mode, [
    ["inherit", "All of this app's providers", "Every provider below that is turned on can sign people in to this app."],
    ["selected", "Only these providers", "Choose which ones below.", pickBox],
    ["none", "No single sign-on", "People sign in with their password only."]]);
  const ssoCard = h("div", { class: "card" },
    h("h2", {}, "Single sign-on"),
    h("p", { class: "hint" }, "People can sign in to this app with: ", p.sso_effective.length ? p.sso_effective.join(", ") : "no single sign-on provider"),
    sso.box,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      const chosen = [...pickBox.querySelectorAll("input:checked")].map((i) => i.value);
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { sso: { mode: sso.value(), providers: chosen } } }));
      await redraw("Single sign-on choice saved.");
    }) }, "Save")));

  // ---- password rules ----
  // The rules of this app: a full set, started from the instance's, free to be looser or stricter.
  const pw = p.password, base = p.password_instance;
  const num = (id) => (v(id).trim() === "" ? null : Number(v(id)));
  const tick = (id, label, text, checked) => h("label", { class: "choice" },
    h("input", { type: "checkbox", id, checked }),
    h("span", {}, h("strong", {}, label), h("span", { class: "hint" }, text)));
  const same = (k) => pw[k] === base[k];
  const shared = p.realm.kind === "group" ? `These rules apply to everyone in the group “${p.realm.name}”, so they are the same for all of its apps.` : "These rules apply to this app's own people only.";
  const passwordCard = h("div", { class: "card" },
    h("h2", {}, "Password rules"),
    h("p", { class: "hint" }, shared, " A new app or group starts with the instance's rules, and you can change any of them, looser or stricter. QAuth's own sign-in keeps the instance rules."),
    h("div", { class: "grid-2" },
      field("pw-min", "Minimum length", { type: "number", min: 8, max: 200, value: pw.min_length, required: true }, same("min_length") ? "Same as the instance." : `The instance asks for ${base.min_length}.`),
      field("pw-age", "Change every", { type: "number", min: 1, max: 3650, value: pw.max_age_days ?? "", placeholder: "never", unit: "days" }, "Leave blank for never. People must choose a new password after this long.")),
    field("pw-history", "Remember old passwords", { type: "number", min: 0, max: 24, value: pw.history || 0 }, "How many earlier passwords cannot be used again. 0 means only the current one."),
    h("div", { class: "choices" },
      tick("pw-capital", "A capital letter", "Every password needs one.", pw.capital),
      tick("pw-number", "A number", "Every password needs one.", pw.number),
      tick("pw-symbol", "A symbol", "Such as ! or #.", pw.symbol),
      tick("pw-common", "Not a common password", "Refuse passwords on the list of commonly used ones.", pw.common)),
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      const on = (id) => document.getElementById(id).checked;
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { password: {
        min_length: Number(v("pw-min")), max_age_days: num("pw-age"), history: num("pw-history") || 0,
        capital: on("pw-capital"), number: on("pw-number"), symbol: on("pw-symbol"), common: on("pw-common") } } }));
      await redraw("Password rules saved.");
    }) }, "Save")));

  // ---- email ----
  const own = p.email_settings || {};
  const smtp = h("form", { class: "subform", onsubmit: action(out, async () => {
    await withStepUp(() => api(`/admin/projects/${clientId}/email`, { method: "PUT", body: { host: v("pe-host"), port: Number(v("pe-port")), sender: v("pe-from"), username: v("pe-user"), password: v("pe-pass") || null, security: v("pe-sec") } }));
    await redraw("Saved. Send a test message to turn it on.");
  }) },
    h("h3", {}, "This app's own mail server"),
    h("div", { class: "grid-2" }, field("pe-host", "Mail server", { value: own.host || "", placeholder: "smtp.example.com", required: true }),
      field("pe-port", "Port", { type: "number", value: own.port || 587, required: true })),
    h("div", { class: "grid-2" }, field("pe-from", "Send from", { type: "email", value: own.sender || "", required: true }),
      h("div", {}, h("label", { for: "pe-sec" }, "Connection"), h("select", { id: "pe-sec" },
        [["starttls", "STARTTLS", "Usually port 587", "STARTTLS (usually port 587)"], ["ssl", "SSL/TLS", "Usually port 465", "SSL/TLS (usually port 465)"], ["none", "None", "Testing only", "None (testing only)"]].map(([val, title, desc, plain]) => h("option", { value: val, "data-title": title, "data-desc": desc, selected: (own.security || "starttls") === val }, plain))))),
    h("div", { class: "grid-2" }, field("pe-user", "Username", { value: own.username || "", autocomplete: "off" }),
      field("pe-pass", "Password", { type: "password", autocomplete: "new-password" }, own.password_set ? "A password is saved. Leave blank to keep it." : "")),
    h("p", { class: "row" }, h("button", { type: "submit" }, "Save mail server"),
      own.host ? pill(own.enabled ? "tested and ready" : "not tested yet", own.enabled ? "ok" : "warn") : null),
    own.host ? h("div", { class: "grid-2" },
      field("pe-test", "Send a test message to", { type: "email", placeholder: "you@example.com" }),
      h("div", { class: "end-self" }, h("button", { type: "button", onclick: action(out, async () => {
        const to = v("pe-test").trim();
        if (!to) throw new Error("Type the address to send the test message to.");
        await withStepUp(() => api(`/admin/projects/${clientId}/email/test`, { method: "POST", body: { to } }));
        await redraw("The test message was delivered. This mail server is ready.");
      }) }, "Send a test message"))) : null);
  const email = choices("email", p.email, [
    ["inherit", "Follow the instance", state.config?.email ? "Uses the instance's mail server." : "The instance has no email set up, so this app sends none."],
    ["own", "This app's own mail server", "Invitations for this app are sent from its own address."],
    ["off", "No email for this app", "Invitations are only shown as a link to copy."]]);
  // where the links in this app's mail lead: its own screens, on an address it registered
  const ml = p.mail_links || {};
  const mailLinksCard = h("div", { class: "card" },
    h("h2", {}, "Links in the mail"),
    h("p", { class: "hint" }, "By default the links in verification, password reset and invitation mail lead to QAuth's own pages. An app with its own sign-in screens says where they should lead instead. Each address holds {token} once and must be on an address this app registered."),
    [["verify", "Verify email address", "https://app.example.com/verify-email?token={token}"],
     ["reset", "Reset password", "https://app.example.com/reset-password?token={token}"],
     ["invite", "Invitation", "https://app.example.com/join?invite={token}"],
     ["email_change", "Confirm a new email address", "https://app.example.com/confirm-email?token={token}"]].map(([k, label, ph]) =>
      field(`ml-${k}`, label, { type: "url", value: ml[k] || "", placeholder: ph, class: "mono" })),
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      const body = {}; for (const k of ["verify", "reset", "invite", "email_change"]) body[k] = v(`ml-${k}`).trim() || null;
      await withStepUp(() => api(`/admin/projects/${clientId}/mail-links`, { method: "PUT", body }));
      await redraw("Mail links saved.");
    }) }, "Save")));
  // the websites whose pages may call the API from a browser (CORS)
  const originsCard = h("div", { class: "card" },
    h("h2", {}, "Websites that may call the API"),
    h("p", { class: "hint" }, "An app whose sign-in screens are a web page on its own address calls QAuth from the browser. List that address here (one per line, for example https://app.example.com). Nothing else is allowed, and cookies never cross sites: the page keeps its own tokens."),
    h("textarea", { id: "origins", rows: "3", class: "mono", placeholder: "https://app.example.com" }, (p.allowed_origins || []).join("\n")),
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      const origins = v("origins").split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
      await withStepUp(() => api(`/admin/projects/${clientId}/origins`, { method: "PUT", body: { origins } }));
      await redraw("Allowed websites saved. A change shows within a few seconds.");
    }) }, "Save")));
  const emailCard = h("div", { class: "card" },
    h("h2", {}, "Email"),
    groupNote,
    email.box, smtp,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { email: email.value() } }));
      await redraw("Email choice saved.");
    }) }, "Save email choice")));

  // ---- who can open it ----
  const access = choices("access", p.access, [
    ["members", "Only people I add", "Nobody can open this app unless they were added to it (or invited to it). Belonging to another app gives no access here."],
    ["everyone", "Everyone on this instance", "Any signed-in person can open it. Two-step still applies."]]);
  const peopleBox = h("div", {});
  const MEMBERS_PAGE = 100;
  let memberOffset = 0;
  const drawPeople = async () => {
    const rows = await api(`/admin/projects/${clientId}/members?limit=${MEMBERS_PAGE}&offset=${memberOffset}`);
    if (!rows.length && memberOffset > 0) { memberOffset = Math.max(0, memberOffset - MEMBERS_PAGE); return drawPeople(); } // the last page emptied out
    const pager = memberOffset === 0 && rows.length < MEMBERS_PAGE ? null : h("div", { class: "row pager" },
      h("button", { type: "button", disabled: memberOffset === 0, onclick: action(out, async () => { memberOffset = Math.max(0, memberOffset - MEMBERS_PAGE); await drawPeople(); }) }, "Previous"),
      h("span", { class: "hint" }, `${memberOffset + 1} to ${memberOffset + rows.length}`),
      h("button", { type: "button", disabled: rows.length < MEMBERS_PAGE, onclick: action(out, async () => { memberOffset += MEMBERS_PAGE; await drawPeople(); }) }, "Next"));
    mount(peopleBox,
      rows.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, ["Person", "Administrator", "Two-step"].map((t) => h("th", {}, t)), actionsHead())),
        h("tbody", {}, rows.map((m) => h("tr", {},
          h("td", {}, h("strong", {}, m.display_name || m.email), h("br", {}), m.email),
          h("td", {}, m.administrator ? h("span", { class: "badge ok" }, "yes") : h("span", { class: "hint" }, "no")),
          h("td", {}, m.two_step ? h("span", { class: "badge ok" }, "on") : h("span", { class: "badge off" }, "off")),
          h("td", {}, h("div", { class: "row" },
            h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`/admin/projects/${clientId}/members/${m.user_id}/administrator`, { method: "PUT", body: { administrator: !m.administrator } })); drawPeople(); }) }, m.administrator ? "Remove as administrator" : "Make administrator"),
            m.two_step ? h("button", { type: "button", onclick: action(out, async () => { await withStepUp(() => api(`/admin/projects/${clientId}/members/${m.user_id}/mfa`, { method: "DELETE" })); mount(out, message("ok", "Their authenticator for this app was cleared. They can set up a new one.")); drawPeople(); }) }, "Reset two-step") : null,
            h("button", { type: "button", class: "danger", onclick: action(out, async () => { if (!(await confirmDialog(`Remove ${m.email} from this app?`, "They can no longer sign in to it.", "Remove"))) return; await withStepUp(() => api(`/admin/projects/${clientId}/members/${m.user_id}`, { method: "DELETE" })); await drawPeople(); }) }, "Remove")))))))) : h("p", { class: "empty" }, "Nobody belongs to this app yet."),
      pager,
      h("form", { class: "subform", onsubmit: action(out, async () => {
        await withStepUp(() => api(`/admin/projects/${clientId}/members`, { method: "POST", body: { email: v("mem-email").trim(), administrator: document.getElementById("mem-admin").checked } }));
        await drawPeople();
        mount(out, message("ok", "Done. If that email belongs to an account, the person is now listed."));
      }) }, h("h3", {}, "Add a person"),
      h("div", { class: "grid-2" }, field("mem-email", "Their email (they need an account here)", { type: "email", required: true }),
        h("label", { class: "check" }, h("input", { type: "checkbox", id: "mem-admin" }), " Administrator of this app")),
      h("p", { class: "hint" }, "Administrators manage this app's settings and people. What a person may do inside the app is decided by the app itself."),
      h("p", {}, h("button", { type: "submit" }, "Add to this app"))));
  };
  const accessCard = h("div", { class: "card" }, h("h2", {}, "Who can open this app"),
    groupNote,
    access.box,
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      await withStepUp(() => api(`/admin/projects/${clientId}`, { method: "PATCH", body: { access: access.value() } }));
      await redraw("Access saved.");
    }) }, "Save access")));
  const accessExtra = extraBox("extra-members", "Only people added to this app", "The group's other apps keep the group's choice. Only people added to this app can open it.", p.extra?.members_only, p.group_asks_members_only, "extra_members_only", "Saved: only people added to this app can open it.");
  const membersCard = h("div", { class: "card" }, h("h2", {}, "People"),
    h("p", { class: "hint" }, "Who belongs to this app. Who may open it, and how people join, are under ", h("a", { href: `/p/${clientId}/settings/people`, "data-link": true }, "Settings → People"), "."),
    peopleBox);
  if (part === "people") {
    drawPeople().catch((err) => mount(out, message("error", err instanceof ApiError ? explain(err) : "Could not load the people list.")));
    if (notice) mount(out, message("ok", notice));
    mount(body, out, membersCard);
    return;
  }

  // ---- what sits in each box (single sign-on, passwords and sign-up are asked for one by one) ----
  const inGroup = p.realm.kind === "group";
  const onGroupPage = part === "group";
  const groupHref = `/p/${clientId}/group`;
  // a choice of the group: editable on the group's own page, a short summary (with a link) on its apps
  const groupOr = (card, title, text, extra) => !inGroup || onGroupPage ? [card, onGroupPage ? null : extra]
    : [h("div", { class: "card tone" }, h("h2", {}, title),
        h("p", {}, `Set by the group “${p.realm.name}”. ${text}`),
        h("p", { class: "hint" }, h("a", { href: groupHref, "data-link": true }, "Change it on the group's page")),
        extra || null)];
  const ssoBox = h("div", {}), pwBox = h("div", {}), riskBox = h("div", {}), signBox = h("div", {}), domBox = h("div", {});
  const providersAreDeniedNote = (text) => mount(ssoBox, h("div", { class: "card" }, h("h2", {}, "Single sign-on"), h("p", { class: "hint" }, text)));
  const needsSso = ["sign-in", "access", "group"].includes(part);
  if (needsSso) {
    api(ssoBase).then(async () => {
      const manage = h("div", {});
      if (!inGroup || onGroupPage) {
        mount(ssoBox, inGroup ? h("div", { class: "card tone" }, h("h2", {}, "Single sign-on"), h("p", { class: "hint" }, "These providers apply to everyone in the group, so they are the same for all of its apps.")) : ssoCard, manage);
        ssoProviders(manage, out, ssoBase);
      } else {
        mount(ssoBox, h("div", { class: "card tone" }, h("h2", {}, "Single sign-on"),
          h("p", {}, `Set by the group “${p.realm.name}”. People can sign in with: ${p.sso_effective.length ? p.sso_effective.join(", ") : "no single sign-on provider"}.`),
          h("p", { class: "hint" }, h("a", { href: groupHref, "data-link": true }, "Change it on the group's page"))));
      }
      if (part !== "access") await passwordLoginCard(pwBox, out, clientId, p, inGroup, onGroupPage, groupHref);
      if (part !== "access" && (!inGroup || onGroupPage)) mount(riskBox, riskCard(`/admin/projects/${clientId}/risk`));
      if (part !== "sign-in") {
        const editable = await signupCard(signBox, out, clientId, p, inGroup, onGroupPage, groupHref);
        if (editable !== false) await domainsCard(domBox, out, clientId);
      }
    }).catch((err) => {
      // only a refusal means "not yours to set up"; any other failure is shown as what it is
      if (!(err instanceof ApiError && err.status === 403)) { mount(ssoBox, message("error", err instanceof ApiError ? explain(err) : "Could not load single sign-on.")); return; }
      providersAreDeniedNote(inGroup
        ? `Single sign-on for the group “${p.realm.name}” is set up by the administrators of its people. QAuth's own providers sign in QAuth's own people only.`
        : "Single sign-on for this app's people is set up by the app's own administrators. QAuth's own providers sign in QAuth's own people only.");
    });
  }
  const wantsAdvanced = part === "advanced" || part === "group";
  const keys = wantsAdvanced ? keysCard(`/admin/projects/${clientId}/keys`) : null;
  const events = h("div", { class: "card" }, h("h2", {}, "People events"),
    p.lifecycle_uri ? h("p", {}, "The app is told when a person is created, disabled, enabled or deleted. ", eventsBadgesNode(p.events)) : h("p", { class: "hint" }, "Not sent. The app is not told when someone is created, disabled or deleted. A QAuth administrator sets the address under Connection."));

  if (notice) mount(out, message("ok", notice));
  const mfaParts = groupOr(mfaCard, "Two-step verification (2FA)", `Two-step is ${p.group_asks_mfa ? "required" : "not required"} for its apps.`, mfaExtra);
  const accessParts = groupOr(accessCard, "Who can open this app", `${p.group_asks_members_only ? "Only people added to an app can open it" : "Everyone in the group can open its apps"}.`, accessExtra);
  const emailParts = groupOr(emailCard, "Email", `Mail is sent ${p.email === "off" ? "by none of its apps" : p.email === "own" ? "from the group's own mail server" : "with the instance's mail server"}.`);
  const rulesParts = groupOr(passwordCard, "Password rules", `Passwords need at least ${p.password.min_length} characters.`);
  const keysParts = wantsAdvanced ? groupOr(keys, "Signing keys", "Its apps sign people in with the group's keys.") : [];
  const retentionParts = wantsAdvanced ? groupOr(retentionCard(clientId, p, out), "Activity log", "Its apps share the group's log.") : [];
  const cards = {
    "sign-in": [mfaParts, more(ssoBox, pwBox, riskBox)],
    access: [accessParts, more(signBox, domBox)],
    email: [emailParts, more(mailLinksCard)],
    advanced: [rulesParts, keysParts, retentionParts, originsCard, events],
    group: [groupHeader(p, clientId), mfaParts, accessParts, ssoBox, pwBox, riskBox, signBox, domBox, emailParts, rulesParts, keysParts, retentionParts],
  }[part];
  const intro = part === "group" ? null
    : h("div", { class: "card tone" }, h("p", { class: "hint" }, "A choice made here applies to this app only."));
  mount(body, out, part === "group" ? null : settingsTabs(clientId, part), intro, ...cards.flat());
}

/** The top of a group's page: who is in it, which apps, and a way to open each. */
function groupHeader(p, clientId) {
  const g = p.realm;
  return h("div", { class: "card" }, h("h2", {}, g.name),
    h("p", { class: "hint" }, `${g.users} ${g.users === 1 ? "person" : "people"} share one sign-in across ${g.apps.length} ${g.apps.length === 1 ? "app" : "apps"}. Everything below applies to all of them.`),
    h("ul", { class: "app-list", role: "list" }, g.apps.map((a) => h("li", { class: "app-item" },
      h("div", { class: "app-main" }, h("strong", {}, a.name), a.client_id === clientId ? h("span", { class: "hint" }, " (you are here)") : null),
      h("div", { class: "row app-actions" }, h("a", { class: "button", href: `/p/${a.client_id}`, "data-link": true }, "Open"))))));
}

function eventsBadgesNode(e) {
  const n = (k) => e?.[k] || 0;
  return h("span", { class: "hint" }, `${n("pending")} waiting, ${n("done")} delivered, ${n("failed")} failed`);
}

/** The company email domains this pool lists (for sign-up and for providers). A domain rule counts
 * only once its owner has proved the domain with a DNS TXT record. */
async function domainsCard(box, out, clientId) {
  const base = `/admin/projects/${clientId}/domains`;
  const list = await api(base);
  if (!list.length) { mount(box); return; }
  const redraw = () => domainsCard(box, out, clientId);
  mount(box, h("div", { class: "card" }, h("h2", {}, "Email domains"),
    h("p", { class: "hint" }, "A domain you list for sign-up or for a provider only counts once you have proved you own it. Until then it is kept but does nothing: nobody can join or sign in through it."),
    list.map((d) => h("div", { class: "subform" },
      h("h3", {}, d.domain, " ", d.verified ? h("span", { class: "badge ok" }, "verified") : h("span", { class: "badge warn" }, "not verified")),
      h("p", { class: "hint" }, "Used for: ", d.used_for.join(", ")),
      d.verified ? h("p", { class: "hint" }, "It is checked again from time to time; the activity log says if it stops being verified.") : h("div", {},
        h("p", { class: "hint" }, "Publish this as a TXT record, then check:"),
        h("p", {}, h("span", { class: "hint" }, "Name "), h("code", { class: "mono" }, d.record_name), " ", copyButton(d.record_name, "record name")),
        h("p", {}, h("span", { class: "hint" }, "Value "), h("code", { class: "mono" }, d.record_value), " ", copyButton(d.record_value, "record value"))),
      d.verified ? null : h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
        try { await withStepUp(() => api(`${base}/${encodeURIComponent(d.domain)}/verify`, { method: "POST" })); mount(out, message("ok", `${d.domain} is verified.`)); }
        catch (e) { if (e instanceof ApiError && e.code === "domain_not_verified") mount(out, message("error", "The record was not found yet. DNS changes can take a while; try again in a few minutes.")); else throw e; }
        await redraw();
      }) }, "Check now"))))));
}

/** Let people join without an invitation: anyone, or only those with an email address from the
 * listed domains. They are members only once they have verified the address. */
async function signupCard(box, out, clientId, p, inGroup, onGroupPage = false, groupHref = "") {
  const base = `/admin/projects/${clientId}/signup`;
  const s = await api(base);
  const redraw = () => signupCard(box, out, clientId, p, inGroup, onGroupPage, groupHref);
  if (inGroup && !onGroupPage) {  // a choice of the group: only a summary here
    mount(box, h("div", { class: "card tone" }, h("h2", {}, "Sign-up"),
      h("p", {}, `Set by the group “${p.realm.name}”. ${s.mode === "open" ? "People can join without an invitation" + (s.domains.length ? `, with an email address from ${s.domains.join(", ")}` : "") : "People join by invitation only"}.`),
      h("p", { class: "hint" }, h("a", { href: groupHref, "data-link": true }, "Change it on the group's page"))));
    return false;
  }
  const mode = choices("signup-mode", s.mode, [
    ["invite_only", "Invitation only", "Only people with an invitation link can create an account. This is the safest choice."],
    ["open", "Anyone with the right email address", "People create their own account on this app's sign-in page. They can do nothing until they have clicked the link we email them, so the address has to be theirs."]]);
  mount(box, h("div", { class: "card" }, h("h2", {}, "Sign-up"),
    inGroup ? h("p", { class: "hint" }, `This applies to the whole group “${p.realm.name}”: a new person becomes a member of all of its apps.`) : null,
    mode.box,
    s.email_ready ? null : h("p", { class: "hint" }, "Opening sign-up needs working email for this app (see Email above): without it nobody could prove their address."),
    h("div", {}, h("label", { for: "su-domains" }, "Only these email domains (one per line)"),
      h("textarea", { id: "su-domains", rows: "3", class: "mono", placeholder: "company.com" }, s.domains.join("\n")),
      h("p", { class: "hint" }, "Leave empty to let anyone with a verified email address join. For a company app, list the company's domain.")),
    h("p", {}, h("button", { type: "button", class: "primary", onclick: action(out, async () => {
      const domains = v("su-domains").split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
      await withStepUp(() => api(base, { method: "PUT", body: { mode: mode.value(), domains } }));
      await redraw(); mount(out, message("ok", "Sign-up choice saved."));
    }) }, "Save"))));
}

/** Allow passwords next to single sign-on, or require single sign-on, for this app's or group's pool.
 * Administrators of its people always keep a password as a way back in. */
async function passwordLoginCard(box, out, clientId, p, inGroup, onGroupPage = false, groupHref = "") {
  const base = `/admin/projects/${clientId}/password-login`;
  const s = await api(base);
  const redraw = () => passwordLoginCard(box, out, clientId, p, inGroup, onGroupPage, groupHref);
  if (inGroup && !onGroupPage) {  // a choice of the group: only a summary here
    mount(box, h("div", { class: "card tone" }, h("h2", {}, "Password sign-in"),
      h("p", {}, `Set by the group “${p.realm.name}”. ${s.enabled ? "People can sign in with a password or with single sign-on" : "People sign in with single sign-on only"}.`),
      h("p", { class: "hint" }, h("a", { href: groupHref, "data-link": true }, "Change it on the group's page"))));
    return;
  }
  mount(box, h("div", { class: "card" }, h("h2", {}, "Password sign-in"),
    inGroup ? h("p", { class: "hint" }, `This applies to the whole group “${p.realm.name}”, so it is the same for all of its apps.`) : null,
    h("p", {}, s.enabled ? "People can sign in with a password or with single sign-on." : "People sign in with single sign-on only."),
    h("p", { class: "hint" }, s.enabled
      ? "Requiring single sign-on means whoever leaves your company loses access the moment you disable them at your provider, and your provider's own two-step rules apply. Administrators of this app keep a password as a way back in if the provider ever breaks. To turn this on, sign in once through one of the providers above yourself."
      : "Administrators of this app can still sign in with a password, so a broken provider does not lock everyone out."),
    s.enabled && !s.providers ? h("p", { class: "hint" }, "Add and turn on a provider first.") : null,
    h("button", { type: "button", class: s.enabled ? "danger" : "primary", disabled: s.enabled && !s.providers, onclick: action(out, async () => {
      await withStepUp(() => api(base, { method: "PUT", body: { enabled: !s.enabled } }));
      await redraw();
    }) }, s.enabled ? "Require single sign-on" : "Allow passwords again")));
}

/** The instance-wide default that apps follow until they choose. */
export async function defaultsCard(out, redraw) {
  const d = await api("/admin/app-defaults");
  const mfa = choices("dflt-mfa", d.mfa, [
    ["off", "Not required", "New apps accept people without two-step verification."],
    ["required", "Required", "New apps ask for it from the start."]]);
  return h("div", { class: "card" },
    h("h2", {}, "Two-step verification for new apps"),
    h("p", { class: "hint" }, "A new app starts with this choice as its own. It is copied when the app is made, so changing it later does not change apps that already exist. Any app can choose differently on its own page."),
    mfa.box,
    h("p", {}, h("button", { type: "button", onclick: action(out, async () => {
      await withStepUp(() => api("/admin/app-defaults", { method: "PUT", body: { mfa: mfa.value() } }));
      mount(out, message("ok", "Default saved.")); redraw();
    }) }, "Save default")));
}
