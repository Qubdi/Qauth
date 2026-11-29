// SPDX-License-Identifier: Apache-2.0
import { h, mount, field, message, fmt, avatar, actionsHead, copyButton, eventName, downloadBlob, passwordInput } from "../dom.js";
import { api, ApiError, prefix, setToken } from "../api.js";
import { S, explain, policy } from "../strings.js";
import { action, confirmDialog, loadMe, navigate, state, stepUpDialog, withStepUp } from "../shell.js";
import * as webauthn from "../webauthn.js";

const v = (id) => document.getElementById(id).value;

const PAGES = {
  "": ["Your account", "Your profile and how well your account is protected."],
  security: ["Security", "Your password and email address."],
  "two-step": ["Two-step verification (2FA)", "A second step at sign-in, so a stolen password is not enough."],
  sessions: ["Devices", "Where you are signed in. End any you do not recognise."],
  tokens: ["API tokens", "Keys that let scripts act as you, with only the access you choose."],
  history: ["Activity", "Recent security events on your account."],
  data: ["Your data", "Download everything we hold about you, or delete your account."],
};

export async function accountView({ match, query }) {
  if (!state.me) return navigate(`/login?next=${encodeURIComponent(location.pathname + location.search)}`, { replace: true });
  const tab = (match[1] || "").replace(/^\//, "");
  const box = h("div", {});
  const body = h("div", {});
  const panels = { "": overview, security, "two-step": twoStep, sessions, tokens, history, data };
  if (query.get("notice") === "password") mount(box, message("error", "Choose a new password before you do anything else."));
  if (query.get("notice") === "mfa") mount(box, message("error", "Two-step verification is required. Set it up below."));
  // the panels fill the page when their data arrives; a failing request is shown, not left as a blank page
  const panel = panels[tab] || overview;
  (async () => { try { await panel(body, box, query); } catch (err) { mount(box, message("error", err instanceof ApiError ? explain(err) : "Could not load this page. Reload and try again.")); } })();
  const [title, lead] = PAGES[tab] || PAGES[""];
  return { title, lead, nodes: [box, body] };
}

function overview(body) {
  const u = state.me.user;
  const step = (done, title, text, to) => h("li", { class: done ? "done" : "todo" },
    h("span", { class: "tick", "aria-hidden": "true" }, done ? "\u2713" : ""),
    h("div", {}, h("strong", {}, title), h("p", { class: "hint" }, text)),
    done ? null : h("a", { class: "button", href: to, "data-link": true }, "Set up"));
  mount(body,
    h("div", { class: "card profile" },
      avatar(u.display_name || u.email, "lg"),
      h("div", { class: "profile-text" },
        h("h2", {}, u.display_name || u.email),
        h("p", {}, u.email, " ", u.is_admin ? h("span", { class: "badge" }, "administrator") : null, " ",
          u.email_verified ? h("span", { class: "badge ok" }, "verified") : h("span", { class: "badge warn" }, "not verified")),
        !u.email_verified && state.config?.email ? h("p", {}, h("button", { type: "button", onclick: async (e) => {
          try { await api("/resend-verification", { method: "POST" }); e.target.textContent = "Verification email sent"; e.target.disabled = true; }
          catch { e.target.textContent = "Could not send. Try later."; }
        } }, "Send me the verification email")) : null)),
    state.me.impersonator_id ? message("error", "An administrator is signed in as you for support.") : null,
    state.me.impersonator_id ? null : nameCard(u),
    h("div", { class: "card" }, h("h2", {}, "Account security"),
      h("p", { class: "hint" }, "Two-step verification: ", u.mfa_enabled ? "on" : "off"),
      h("ul", { class: "checklist", role: "list" },
        step(u.mfa_enabled, "Two-step verification", u.mfa_enabled ? "A second step protects your sign-in." : "Add a second step so a stolen password is not enough.", "/account/two-step"),
        step(!u.must_change_password, "Your own password", u.must_change_password ? "You are using a temporary password. Choose your own." : "You chose your own password.", "/account/security"),
        state.config?.email || u.email_verified ? step(u.email_verified, "Verified email", u.email_verified ? "Your address is confirmed." : "Confirm your address so you can recover your account.", "/account") : null)),
    u.is_admin ? h("div", { class: "card" }, h("h2", {}, "Set up this instance"),
      h("p", { class: "hint" }, "Optional steps that make sign-in easier and safer for everyone."),
      h("ul", { class: "checklist", role: "list" },
        step(!!state.config?.email, "Email", "Needed for password resets, verification and security alerts.", "/admin/settings/email"),
        step((state.config?.sso_providers || []).length > 0, "Single sign-on", "Let people sign in with Google, Microsoft, Okta or another OpenID Connect provider.", "/admin/settings/sso"),
        step(!!state.config?.oidc_provider, "Apps", "Let your other apps sign in here, each with its own two-step, single sign-on and email choices.", "/admin/settings/shared-login"))) : null,
    state.me.roles.length ? h("div", { class: "card" }, h("h2", {}, "Your roles"), h("ul", { class: "plain" }, state.me.roles.map((r) => h("li", {}, h("span", { class: "badge" }, r.role), r.scope_id ? ` in ${r.scope_type} ${r.scope_id}` : "")))) : null);
}

// PRIV-312: a person corrects their own display name
function nameCard(u) {
  const out = h("div", {});
  return h("div", { class: "card" }, h("h2", {}, "Your name"), out,
    h("form", { onsubmit: action(out, async () => {
      await api("/me", { method: "PATCH", body: { display_name: v("profile-name") } });
      await loadMe();
      await navigate(location.pathname, { replace: true });
    }) },
      field("profile-name", S.profile.name, { autocomplete: "name", maxlength: "200", value: u.display_name || "" }),
      h("p", {}, h("button", { class: "primary", type: "submit" }, "Save name"))));
}

function security(body, box) {
  const u = state.me.user;
  const pwBox = h("div", {});
  mount(body,
    h("div", { class: "card" }, h("h2", {}, "Password"), pwBox,
      h("form", { onsubmit: action(pwBox, async () => {
        await api("/change-password", { method: "POST", body: { current_password: v("current"), new_password: v("new"), mfa_code: (u.mfa_enabled && v("pwcode").trim()) || undefined } });
        await loadMe(); mount(box, message("ok", "Your password was changed. Your other devices were signed out."));
        document.querySelector("form").reset();
      }) },
        field("current", "Current password", { type: "password", autocomplete: "current-password", required: true }),
        passwordInput("new", "New password", "new-password", policy.hint()),
        u.mfa_enabled ? field("pwcode", "Authenticator or recovery code", { autocomplete: "one-time-code" }) : null,
        h("p", {}, h("button", { class: "primary", type: "submit" }, "Change password")))),
    state.config?.email ? h("div", { class: "card" }, h("h2", {}, "Email address"), emailBox(u)) : null);
}

async function twoStep(body, box, query) {
  const mfaBox = h("div", {});
  const keyBox = h("div", {});
  const next = query?.get("next") || "";
  const back = next.startsWith(`${prefix}/oidc/authorize?`)
    ? h("div", { class: "card tone" }, h("p", {}, "Once two-step verification is on, carry on to the app you were signing in to."),
        h("a", { class: "button primary", href: next }, "Continue to the app"))  // a full page load: it is a server address
    : null;
  const me = state.me;
  const raise = me.aal < 2 && me.aal_possible === 2;
  const toApp = next.startsWith(`${prefix}/oidc/authorize?`);
  const level = me.aal_possible === 2 ? h("div", { class: "card" }, h("h2", {}, "This sign-in"),
    h("p", {}, h("span", { class: `badge ${me.aal >= 2 ? "ok" : "warn"}` }, `Level ${me.aal >= 2 ? 2 : 1}`), " ",
      me.aal >= 2 ? "You proved two factors when you signed in." : "You signed in with one factor (for example single sign-on)."),
    h("p", { class: "hint" }, "Some apps and actions need level 2. Confirm your second step to raise this device to it."),
    raise ? h("p", {}, h("button", { type: "button", class: "primary", onclick: action(mfaBox, async () => {
      if (!(await stepUpDialog())) return;
      await loadMe();
      if (toApp) { location.assign(next); return; }
      await navigate(location.pathname, { replace: true });
    }) }, toApp ? "Confirm and continue to the app" : "Confirm my second step")) : null) : null;
  mount(body, raise && toApp ? null : back, level,
    h("div", { class: "card" }, h("h2", {}, "Authenticator app"), h("p", { class: "hint" }, "For your account: signing in here and to the administration area. A 6-digit code from an app such as Google Authenticator, 1Password or Authy. Apps have their own, below."), mfaBox),
    h("div", { class: "card" }, h("h2", {}, "Security keys"), h("p", { class: "hint" }, "A hardware key or your device's passkey (fingerprint, face or PIN)."), keyBox),
    );
  drawMfa(mfaBox);
  await drawKeys(keyBox);
}

/** One authenticator per project: its own QR code, its own codes. Used inside the app. */
export function projectAuthenticator(p, { next = "", redraw }) {
  const focus = p.client_id;
  const toApp = next.startsWith(`${prefix}/oidc/authorize?`);
  {
    const cid = p.client_id;
    const setup = h("div", {});
    const msg = h("div", {});
    const goOn = () => (focus === cid && toApp ? h("p", {}, h("a", { class: "button primary", href: next }, "Continue to the app")) : null);
    const body = [];
    if (!p.two_step) {
      body.push(h("p", { class: "hint" }, "Scan a QR code that belongs to this app only. Codes for other apps will not work here."),
        h("p", {}, h("button", { type: "button", onclick: action(msg, async () => {
          const { secret, uri } = await withStepUp(() => api(`/projects/${cid}/mfa/enroll`, { method: "POST" }));
          const svg = await (await api("/_ui/qr", { method: "POST", body: { uri }, raw: true })).text();
          mount(setup, h("div", { class: "subform" },
            h("p", {}, `Scan this with your authenticator app. It will appear as “${p.name}”. Or type the secret.`),
            h("div", { class: "qr" }, h("img", { alt: `QR code for ${p.name}`, src: "data:image/svg+xml;utf8," + encodeURIComponent(svg) })),
            h("p", { class: "secret mono" }, secret),
            h("form", { onsubmit: action(msg, async () => {
              const r = await withStepUp(() => api(`/projects/${cid}/mfa/confirm`, { method: "POST", body: { code: document.getElementById(`pc-${cid}`).value.trim() } }));
              mount(setup, recoveryCodes(r.recovery_codes), goOn());
              mount(msg, message("ok", `Two-step verification is on for ${p.name}.`));
            }) }, field(`pc-${cid}`, "Code from the app", { autocomplete: "one-time-code", inputmode: "numeric", required: true }),
            h("p", {}, h("button", { class: "primary", type: "submit" }, "Turn it on")))));
        }) }, `Set up for ${p.name}`)));
    } else {
      body.push(h("form", { class: "row end", onsubmit: action(msg, async () => {
        await api(`/projects/${cid}/mfa/verify`, { method: "POST", body: { code: document.getElementById(`pv-${cid}`).value.trim() } });
        if (focus === cid && toApp) { location.assign(next); return; }
        mount(msg, message("ok", `Confirmed for this sign-in. ${p.name} will let you in.`));
      }, { ctx: "mfa" }) }, field(`pv-${cid}`, "Code for this app", { autocomplete: "one-time-code", required: true }),
        h("div", {}, h("button", { class: "primary", type: "submit" }, focus === cid && toApp ? "Confirm and continue" : "Confirm for this sign-in"))),
        h("p", {}, h("button", { type: "button", class: "danger", onclick: () => mount(setup, h("form", { onsubmit: action(msg, async () => {
          await withStepUp(() => api(`/projects/${cid}/mfa/disable`, { method: "POST", body: { code: document.getElementById(`po-${cid}`).value.trim() } }));
          redraw();
        }, { ctx: "mfa" }) }, field(`po-${cid}`, "A current code (or recovery code) for this app", { autocomplete: "one-time-code", required: true }),
        h("p", {}, h("button", { class: "danger", type: "submit" }, "Turn it off for this app")))) }, "Turn off")));
    }
    return h("div", { class: `card${focus === cid ? " tone" : ""}`, id: `project-${cid}` },
      h("h2", {}, p.name),
      h("p", {}, p.two_step ? h("span", { class: "badge ok" }, "authenticator on") : h("span", { class: "badge warn" }, "no authenticator"), " ",
        p.two_step_required ? h("span", { class: "badge" }, "required for this app") : h("span", { class: "hint" }, "optional here")),
      msg, body, setup);
  }
}

function emailBox(u) {
  const out = h("div", {});
  return h("div", {}, out, h("p", {}, "Now: ", h("strong", {}, u.email)),
    h("form", { onsubmit: action(out, async () => {
      await api("/email-change", { method: "POST", body: { new_email: v("new-email"), password: v("email-pw"), mfa_code: u.mfa_enabled && v("email-code") ? v("email-code").trim() : undefined } });
      mount(out, message("ok", "We sent a link to the new address. Your address changes when you open it."));
    }) },
      field("new-email", "New email address", { type: "email", autocomplete: "email", required: true }),
      field("email-pw", "Your password", { type: "password", autocomplete: "current-password", required: true }),
      u.mfa_enabled ? field("email-code", "Authenticator or recovery code", { autocomplete: "one-time-code" }) : null,
      h("p", {}, h("button", { type: "submit" }, "Change email address"))));
}

function recoveryCodes(codes) {
  return h("div", { class: "msg ok" }, h("p", {}, h("strong", {}, "Save these recovery codes now. They are shown only once.")),
    h("ul", { class: "mono" }, codes.map((c) => h("li", {}, c))));
}

function drawMfa(box) {
  const u = state.me.user;
  const out = h("div", {});
  const setup = h("div", {});
  mount(box, out, setup,
    h("p", {}, u.mfa_enabled ? "Two-step verification is on." : "Add a second step at sign-in."),
    h("p", { class: "row" },
      h("button", { type: "button", onclick: action(out, async () => {
        const { secret, uri } = await withStepUp(() => api("/mfa/enroll", { method: "POST" }));
        const svg = await (await api("/_ui/qr", { method: "POST", body: { uri }, raw: true })).text();
        mount(setup, h("div", { class: "card" },
          h("p", {}, "Scan this with your authenticator app, or type the secret."),
          h("div", { class: "qr" }, h("img", { alt: "QR code for your authenticator app", src: "data:image/svg+xml;utf8," + encodeURIComponent(svg) })),
          h("p", { class: "secret mono", id: "totp-secret" }, secret),
          h("form", { onsubmit: action(out, async () => {
            const r = await withStepUp(() => api("/mfa/confirm", { method: "POST", body: { code: v("confirm-code").trim() } }));
            await loadMe(); drawMfa(box);  // the card now says "on" and offers Turn off
            box.prepend(recoveryCodes(r.recovery_codes));
          }) }, field("confirm-code", "Code from the app", { autocomplete: "one-time-code", inputmode: "numeric", required: true }),
          h("p", {}, h("button", { class: "primary", type: "submit" }, "Turn it on")))));
      }) }, "Set up an authenticator app"),
      u.mfa_enabled ? h("button", { type: "button", onclick: () => mount(setup, h("form", { onsubmit: action(out, async () => {
        const r = await api("/mfa/recovery-codes", { method: "POST", body: { code: v("rc-code").trim() } });
        mount(setup, recoveryCodes(r.recovery_codes));
      }, { ctx: "mfa" }) }, field("rc-code", "Current code", { autocomplete: "one-time-code", required: true }), h("p", {}, h("button", { type: "submit" }, "Make new recovery codes")))) }, "New recovery codes") : null,
      u.mfa_enabled ? h("button", { type: "button", class: "danger", onclick: () => mount(setup, h("form", { onsubmit: action(out, async () => {
        await api("/mfa/disable", { method: "POST", body: { password: v("off-pw"), code: v("off-code").trim() } });
        await loadMe(); mount(out, message("ok", "Two-step verification is off.")); drawMfa(box);
      }) }, field("off-pw", "Password", { type: "password", autocomplete: "current-password", required: true }), field("off-code", "Current code", { autocomplete: "one-time-code" }),
      h("p", {}, h("button", { class: "danger", type: "submit" }, "Turn it off")))) }, "Turn off") : null));
}

async function drawKeys(box) {
  const out = h("div", {});
  let list;
  try { list = await api("/webauthn"); }
  catch (err) { mount(box, message("error", err instanceof ApiError ? explain(err) : "Could not load your security keys. Reload and try again.")); return; }
  // `passkey`: made to sign in on its own (the device checks who is holding it); else a second step
  const add = (e, passkey) => action(out, async () => {
    const result = await withStepUp(async () => {
      const { options, state: st } = await api(`/webauthn/register-options${passkey ? "?passkey=true" : ""}`, { method: "POST" });
      const credential = await webauthn.create(options);
      return api("/webauthn/register", { method: "POST", body: { state: st, credential, name: v("key-name") || (passkey ? "Passkey" : "Security key"), passkey } });
    });
    await loadMe(); await drawKeys(box);
    if (result.recovery_codes) box.prepend(recoveryCodes(result.recovery_codes));
  })(e);
  const rows = list.map((k) => h("tr", {}, h("td", {}, k.name, " ", k.passkey ? h("span", { class: "badge ok" }, "passkey") : null), h("td", { class: "hide-sm" }, fmt(k.created_at)), h("td", {}, fmt(k.last_used_at)),
    h("td", {}, h("button", { type: "button", class: "danger", onclick: action(out, async () => {
      if (!(await confirmDialog(`Remove the security key “${k.name}”?`, "You will no longer be able to sign in with it.", "Remove"))) return;
      await withStepUp(() => api(`/webauthn/${k.id}`, { method: "DELETE" })); await loadMe(); await drawKeys(box);
    }) }, "Remove"))));
  mount(box, out,
    list.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", { class: "hide-sm" }, "Added"), h("th", {}, "Last used"), actionsHead())), h("tbody", {}, rows))) : h("p", {}, "No passkeys or security keys yet."),
    webauthn.supported() ? h("form", { onsubmit: (e) => add(e, false) },
      field("key-name", "Name for the new passkey or key", { placeholder: "Laptop" }),
      h("p", { class: "row" },
        state.config?.passkeys ? h("button", { type: "button", class: "primary", onclick: (e) => add(e, true) }, "Add a passkey") : null,
        h("button", { type: "submit" }, "Add a security key")),
      h("p", { class: "hint" }, "A passkey (your device's fingerprint, face or PIN) signs you in on its own, without a password. A security key is a second step after your password."))
      : h("p", { class: "hint" }, "This browser cannot use passkeys or security keys."));
}

async function sessions(body, box) {
  const rows = await api("/sessions");
  mount(body, h("div", { class: "card" },
    h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Device"), h("th", { class: "hide-sm" }, "Address"), h("th", {}, "Last active"), actionsHead())),
      h("tbody", {}, rows.map((s) => h("tr", {}, h("td", {}, (s.user_agent || "Unknown device").slice(0, 80), " ", s.current ? h("span", { class: "badge" }, "this device") : null),
        h("td", { class: "hide-sm" }, s.ip), h("td", {}, fmt(s.last_seen_at)),
        h("td", {}, s.current ? null : h("button", { type: "button", onclick: action(box, async () => { await api(`/sessions/${s.id}`, { method: "DELETE" }); await sessions(body, box); }) }, "Sign out"))))))),
    h("p", {}, h("button", { type: "button", class: "danger", onclick: action(box, async () => { await api("/logout-all", { method: "POST" }); setToken(null); state.me = null; navigate("/login"); }) }, "Sign out everywhere"))));
}

async function tokens(body, box) {
  const list = await api("/api-tokens");
  const out = h("div", {});
  mount(body, out, h("div", { class: "card" },
    h("h2", {}, "Your API tokens"),
    list.length ? h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "Name"), h("th", {}, "Scopes"), h("th", { class: "hide-sm" }, "Expires"), actionsHead())),
      h("tbody", {}, list.map((t) => h("tr", {}, h("td", {}, t.name, " ", h("span", { class: "mono" }, `${t.prefix}…`)), h("td", { class: "mono" }, t.scopes.join(", ")), h("td", { class: "hide-sm" }, fmt(t.expires_at)),
        h("td", {}, h("button", { type: "button", class: "danger", onclick: action(box, async () => { if (!(await confirmDialog(`Revoke the token “${t.name}”?`, "Anything using it stops working at once.", "Revoke"))) return; await api(`/api-tokens/${t.id}`, { method: "DELETE" }); await tokens(body, box); }) }, "Revoke"))))))) : h("p", {}, "None yet."),
    h("h2", {}, "Create a token"),
    h("form", { onsubmit: action(out, async () => {
      const scopes = v("scopes").split(",").map((s) => s.trim()).filter(Boolean);
      const t = await withStepUp(() => api("/api-tokens", { method: "POST", body: { name: v("tname"), scopes, expires_in_days: Number(v("days")) || 365 } }));
      await tokens(body, box);
      const shown = h("div", { class: "msg ok", role: "status", tabindex: "-1" }, h("p", {}, h("strong", {}, "Copy this token now. It is shown only once.")), h("p", { class: "secret mono" }, t.token), copyButton(t.token, "API token"));
      document.querySelector("main").prepend(shown);
      shown.focus();
    }) },
      field("tname", "Name", { required: true, placeholder: "CI" }),
      field("scopes", "Permissions (comma separated)", { required: true, placeholder: "qauth.audit.read" }, "Use * for everything you may do."),
      field("days", "Expires after", { type: "number", value: "365", min: "1", max: "3650", unit: "days" }),
      h("p", {}, h("button", { class: "primary", type: "submit" }, "Create token")))));
}

async function history(body, box) {
  const table = h("tbody", {});
  const more = h("p", {});
  async function load(before) {
    const page = await api(`/me/history${before ? `?before_id=${before}` : ""}`);
    page.items.forEach((r) => table.append(h("tr", {}, h("td", {}, fmt(r.occurred_at)), h("td", {}, eventName(r.event), r.outcome === "failure" ? " (failed)" : ""), h("td", { class: "hide-sm" }, r.ip))));
    mount(more, page.next_before_id ? h("button", { type: "button", onclick: action(box, () => load(page.next_before_id)) }, "Show older") : null);
  }
  mount(body, h("div", { class: "card" }, h("div", { class: "table-wrap" }, h("table", {}, h("thead", {}, h("tr", {}, h("th", {}, "When"), h("th", {}, "What"), h("th", { class: "hide-sm" }, "Address"))), table)), more));
  await load();
}

function data(body, box) {
  const out = h("div", {});
  mount(body, out, h("div", { class: "card" }, h("h2", {}, "Download your data"),
    h("p", { class: "hint" }, "Everything this service holds about you, as a file. It never includes passwords or secrets."),
    h("button", { type: "button", onclick: action(out, async () => {
      const r = await withStepUp(() => api("/me/export", { raw: true }));
      const blob = new Blob([await r.text()], { type: "application/json" });
      downloadBlob(blob, "my-data.json");
    }) }, "Download")),
  h("div", { class: "card" }, h("h2", {}, "Delete your account"),
    h("p", {}, "This cannot be undone. Your sign-ins and devices are removed; the security log keeps an anonymous record."),
    h("form", { onsubmit: action(out, async () => {
      if (!document.getElementById("sure").checked) throw new Error("Tick the box to confirm.");
      await withStepUp(() => api("/me", { method: "DELETE", body: { password: v("del-pw"), mfa_code: v("del-code").trim() || undefined } }));
      setToken(null); state.me = null;
      navigate("/login");
    }) }, field("del-pw", "Password", { type: "password", autocomplete: "current-password", required: true }),
    state.me.user.mfa_enabled ? field("del-code", "Authenticator or recovery code", { autocomplete: "one-time-code" }) : h("input", { id: "del-code", type: "hidden" }),
    h("p", {}, h("label", {}, h("input", { type: "checkbox", id: "sure" }), " I understand this deletes my account")),
    h("p", {}, h("button", { class: "danger", type: "submit" }, "Delete my account")))));
}
