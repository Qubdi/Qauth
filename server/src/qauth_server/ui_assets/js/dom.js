// SPDX-License-Identifier: Apache-2.0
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
export function clear(el) { while (el.firstChild) el.removeChild(el.firstChild); }
export function mount(el, ...children) { clear(el); append(el, children); }
export const $ = (selector, root = document) => root.querySelector(selector);

let live;
export function message(kind, text) {
  // role=alert makes screen readers announce errors as they appear
  return h("p", { class: `msg ${kind}`, role: kind === "error" ? "alert" : "status" }, text);
}
export function field(id, label, attrs = {}, hint) {
  return h("div", {}, h("label", { for: id }, label), h("input", { id, name: id, ...attrs }), hint ? h("p", { class: "hint" }, hint) : null);
}
export function announce(text) {
  live ??= document.body.appendChild(h("div", { class: "skip", "aria-live": "polite" }));
  live.textContent = text;
}
export function fmt(iso) { return iso ? new Date(iso).toLocaleString() : "never"; }
