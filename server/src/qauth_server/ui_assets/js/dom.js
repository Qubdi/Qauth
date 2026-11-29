// SPDX-License-Identifier: Apache-2.0
import "./select.js"; // dropdowns: draws every <select> in the page the same way in all browsers
// Build DOM from text nodes only, so nothing that comes from the server can ever become markup.
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === false || value === null || value === undefined) continue;
    if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value);
    else if (key === "class") el.className = value;
    else if (key === "value") el.value = value;
    else if (value === true) el.setAttribute(key, "");
    else el.setAttribute(key, String(value));
  }
  append(el, children);
  return el;
}
function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}
function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
export function mount(el, ...children) { clear(el); append(el, children); enhanceTables(el); }

// Every scrollable table wrapper can be reached and scrolled with the keyboard and has a name, and
// the columns hidden on small screens (th.hide-sm) are repeated under the first cell there.
function enhanceTables(root) {
  for (const wrap of root.querySelectorAll(".table-wrap:not([data-enhanced])")) {
    wrap.dataset.enhanced = "1";
    const table = wrap.querySelector("table");
    if (!wrap.hasAttribute("tabindex")) {
      wrap.setAttribute("tabindex", "0"); wrap.setAttribute("role", "region");
      const heading = wrap.closest(".card")?.querySelector("h2, h3")?.textContent?.trim();
      wrap.setAttribute("aria-label", heading ? `${heading} (table)` : "Table");
    }
    if (!table) continue;
    const heads = [...table.querySelectorAll("thead th")];
    const hidden = heads.map((th, i) => (th.classList.contains("hide-sm") ? i : -1)).filter((i) => i >= 0);
    if (!hidden.length) continue;
    for (const row of table.querySelectorAll("tbody tr")) {
      const cells = [...row.children];
      const lines = hidden.map((i) => (cells[i]?.textContent?.trim() ? `${heads[i].textContent.trim()}: ${cells[i].textContent.trim()}` : "")).filter(Boolean);
      if (!lines.length || !cells[0]) continue;
      const extra = document.createElement("div");
      extra.className = "show-sm hint";
      extra.textContent = lines.join(" \u00b7 ");
      cells[0].append(extra);
    }
  }
}
export const $ = (selector, root = document) => root.querySelector(selector);

let live;
export function message(kind, text) {
  // role=alert makes screen readers announce errors as they appear
  return h("p", { class: `msg ${kind}`, role: kind === "error" ? "alert" : "status", tabindex: kind === "error" ? "-1" : null }, text);
}
/** A number field with its unit inside the field as a muted suffix ("days"); the unit is read out as the field's description. */
export function unitBox(input, unit) {
  const tag = h("span", { class: "unit", id: `${input.id}-unit` }, unit);
  input.setAttribute("aria-describedby", [input.getAttribute("aria-describedby"), tag.id].filter(Boolean).join(" "));
  return h("div", { class: "num" }, input, tag);
}
export function field(id, label, attrs = {}, hint) {
  const { unit, ...rest } = attrs;
  attrs = rest;
  // no spellchecking of emails, codes or user names; the hint is tied to the input for screen readers
  const plain = attrs.type === "email" || /^(username|one-time-code)/.test(attrs.autocomplete || "");
  const extra = { ...(plain ? { spellcheck: "false", autocapitalize: "none" } : {}), ...(hint ? { "aria-describedby": `${id}-hint` } : {}) };
  // the hint sits above the input, so the browser's autofill list does not cover it
  return h("div", {}, h("label", { for: id }, label), hint ? h("p", { class: "hint", id: `${id}-hint` }, hint) : null, unit ? unitBox(h("input", { id, name: id, ...extra, ...attrs }), unit) : h("input", { id, name: id, ...extra, ...attrs }));
}
/** A password input with a show/hide toggle (one fixed label, state in aria-pressed). */
export function passwordInput(id, label, autocomplete, hint) {
  const input = h("input", { id, name: id, type: "password", autocomplete, required: true, ...(hint ? { "aria-describedby": `${id}-hint` } : {}) });
  const toggle = h("button", { type: "button", class: "reveal", "aria-pressed": "false", "aria-label": "Show password", onclick: () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.setAttribute("aria-pressed", String(show));
    toggle.replaceChildren(icon(show ? "eye-off" : "eye"));
  } }, icon("eye"));
  return h("div", {}, h("label", { for: id }, label), hint ? h("p", { class: "hint", id: `${id}-hint` }, hint) : null, h("div", { class: "pw" }, input, toggle));
}
// Validation bridge: a field the browser refuses is marked aria-invalid until the person edits it.
document.addEventListener("invalid", (e) => { if (e.target instanceof HTMLElement) e.target.setAttribute("aria-invalid", "true"); }, true);
document.addEventListener("input", (e) => { if (e.target instanceof HTMLElement) e.target.removeAttribute("aria-invalid"); });
/** A table heading for a column of buttons: empty to the eye, "Actions" to a screen reader. */
export function actionsHead() { return h("th", {}, h("span", { class: "vh" }, "Actions")); }
/** A copy button. `name` says what is copied (for screen readers); it defaults to the text itself. */
export function copyButton(text, name) {
  return h("button", { type: "button", class: "copy", "aria-label": `Copy ${name || text}`, onclick: async (e) => {
    const b = e.currentTarget;
    try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; announce("Copied"); } catch { b.textContent = "Select and copy"; announce("Could not copy. Select the text and copy it."); }
    setTimeout(() => { b.textContent = "Copy"; }, 1600);
  } }, "Copy");
}
/** Save a blob as a file, then release the object URL. */
export function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export function announce(text) {
  live ??= document.body.appendChild(h("div", { class: "skip", "aria-live": "polite" }));
  live.textContent = text;
}
export function fmt(iso) { return iso ? new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "never"; }

const EVENT_NAMES = {
  "auth.sign_in": "Signed in", "auth.sign_in_failed": "Failed sign-in", "auth.lockout": "Locked out", "auth.logout": "Signed out",
  "auth.step_up": "Confirmed password again", "auth.sso_failed": "Single sign-on failed", "auth.sso_linked": "Single sign-on linked",
  "user.registered": "Registered", "user.created_by_admin": "Account created by an administrator", "user.disabled": "Account disabled",
  "user.enabled": "Account enabled", "user.deleted": "Account deleted", "user.bootstrap": "First administrator created",
  "user.admin_changed": "Administrator rights changed", "user.updated": "Account updated", "data.exported": "Data exported",
  "invitation.created": "Invitation created", "invitation.redeemed": "Invitation used", "invitation.revoked": "Invitation revoked", "invitation.rejected": "Invitation refused",
  "mfa.enrolled": "Two-step turned on", "mfa.disabled": "Two-step turned off", "mfa.reset": "Two-step reset", "mfa.failed": "Wrong two-step code",
  "mfa.recovery_code_used": "Recovery code used", "mfa.recovery_codes_regenerated": "Recovery codes replaced", "mfa.security_key_added": "Security key added", "mfa.security_key_removed": "Security key removed",
  "password.changed": "Password changed", "password.reset_requested": "Password reset requested", "password.reset_by_admin": "Password reset by an administrator",
  "oidc.token_issued": "App sign-in", "oidc.token_failed": "App sign-in failed", "oidc.client_changed": "App changed", "session.revoked": "Device signed out",
  "role.assigned": "Role given", "role.removed": "Role removed", "role.defined": "Role created", "role.deleted": "Role deleted",
  "project.policy_changed": "App settings changed", "signup.settings_changed": "Registration settings changed", "sso.provider_changed": "Single sign-on provider changed",
  "email.settings_changed": "Email settings changed", "email.verified": "Email verified", "email.changed": "Email address changed",
  "api_token.created": "API token created", "api_token.revoked": "API token revoked", "key.rotated": "Signing key rotated", "key.retired": "Old signing key retired", "key.schedule_changed": "Key rotation schedule changed",
  "impersonation.started": "Support sign-in started", "impersonation.ended": "Support sign-in ended",
};
/** A readable name for an audit event; unknown ones are made readable from their code. */
export function eventName(code) { return EVENT_NAMES[code] || code.replace(/[._]/g, " ").replace(/^./, (c) => c.toUpperCase()); }

/** A round badge with the person's initials. Decorative: the name is always written next to it. */
export function avatar(name, size = "") {
  const text = String(name || "?").trim();
  const parts = text.split(/[\s@.]+/).filter(Boolean);
  const initials = ((parts[0]?.[0] || "?") + (parts.length > 1 ? parts[1][0] : "")).toUpperCase();
  let hue = 0;
  for (const ch of text) hue = (hue * 31 + ch.charCodeAt(0)) % 360;
  const el = h("span", { class: `avatar ${size}`.trim(), "aria-hidden": "true" }, initials);
  el.style.setProperty("--hue", String(hue));
  return el;
}
/** A coloured status pill. kind: ok | warn | off | "" */
export function pill(text, kind = "") { return h("span", { class: `badge ${kind}`.trim() }, text); }
/** A number with a caption, for the summary strips. */
export function stat(label, value, note) {
  return h("div", { class: "stat" }, h("div", { class: "stat-value" }, String(value)), h("div", { class: "stat-label" }, label), note ? h("div", { class: "hint" }, note) : null);
}

const SVG = "http://www.w3.org/2000/svg";
const ICONS = {
  home: ["M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z", "M9 22V12h6v10"],
  shield: ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"],
  activity: ["M22 12h-4l-3 9L9 3l-3 9H2"],
  users: ["M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2", "M9 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M23 21v-2a4 4 0 0 0-3-3.87", "M16 3.13a4 4 0 0 1 0 7.75"],
  invite: ["M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2", "M8.5 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M20 8v6M23 11h-6"],
  lock: ["M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z", "M7 11V7a5 5 0 0 1 10 0v4"],
  list: ["M8 6h13M8 12h13M8 18h13", "M3 6h.01M3 12h.01M3 18h.01"],
  link: ["M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71", "M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"],
  grid: ["M3 3h7v7H3z", "M14 3h7v7h-7z", "M14 14h7v7h-7z", "M3 14h7v7H3z"],
  copy: ["M9 9h11a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2v-9a2 2 0 0 1 2-2z", "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"],
  check: ["M20 6L9 17l-5-5"],
  chart: ["M3 3v18h18", "M7 15l4-4 3 3 5-6"],
  eye: ["M1 12s4-7.500 11-7.500S23 12 23 12s-4 7.500-11 7.500S1 12 1 12z", "M12 15.500a3.500 3.500 0 1 0 0-7 3.500 3.500 0 0 0 0 7z"],
  "eye-off": ["M17.940 17.940A10.700 10.700 0 0 1 12 19.500C5 19.500 1 12 1 12a18.500 18.500 0 0 1 5.060-5.940", "M9.900 4.240A9.100 9.100 0 0 1 12 4.500c7 0 11 7.500 11 7.500a18.600 18.600 0 0 1-2.160 3.190", "M14.120 14.120a3 3 0 1 1-4.240-4.240", "M1 1l22 22"],
  chevron: ["M6 9l6 6 6-6"],
  back: ["M19 12H5", "M12 19l-7-7 7-7"],
  sliders: ["M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3", "M1 14h6M9 8h6M17 16h6"],
  plus: ["M12 5v14M5 12h14"],
};
/** A decorative line icon (the label is always next to it). */
export function icon(name) {
  const svg = document.createElementNS(SVG, "svg");
  for (const [k, val] of Object.entries({ viewBox: "0 0 24 24", width: "18", height: "18", fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true", focusable: "false", class: "icon" })) svg.setAttribute(k, val);
  for (const d of ICONS[name] || []) { const p = document.createElementNS(SVG, "path"); p.setAttribute("d", d); svg.append(p); }
  return svg;
}
