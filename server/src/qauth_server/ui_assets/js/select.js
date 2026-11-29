// SPDX-License-Identifier: Apache-2.0
// Dropdowns that look the same in every browser. A real <select> stays in the page (hidden) and keeps the value,
// so forms, `.value` and `change` events work as before; this file only draws the trigger and the list on top of it.
//
// Looks, chosen by what the select is for:
//   default                      menu list, same as the account menu (a check marks the chosen row)
//   <option data-desc="...">     a muted second line under the label (use `data-title` for the short label shown on the trigger)
//   more than 8 options, or      a search box above the list
//     <select data-search>
//   <select data-variant="radio">  radio dots, for a choice of language
// Every part is built from text nodes, so nothing from the server can become markup.

const SEARCH_AT = 8;
let uid = 0;

function el(tag, attrs = {}, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) if (v !== null && v !== undefined && v !== false) node.setAttribute(k, v === true ? "" : String(v));
  node.append(...kids);
  return node;
}

function enhance(select) {
  if (select.dataset.dd || select.multiple || select.size > 1 || !select.isConnected) return;
  select.dataset.dd = "1";
  const n = ++uid;
  const options = [...select.options];
  const radio = select.dataset.variant === "radio";
  const searchable = select.hasAttribute("data-search") || options.length > SEARCH_AT;
  const titleOf = (o) => o.dataset.title || o.textContent;

  const label = select.id ? document.querySelector(`label[for="${CSS.escape(select.id)}"]`) : null;
  if (label && !label.id) label.id = `dd${n}-label`;
  const value = el("span", { class: "dd-value", id: `dd${n}-value` });
  const trigger = el("button", {
    type: "button", class: "dd-trigger", role: "combobox", "aria-haspopup": "listbox", "aria-expanded": "false",
    "aria-controls": `dd${n}-list`, "data-for": select.id || null,
    "aria-labelledby": label ? `${label.id} ${value.id}` : null, "aria-label": !label ? select.getAttribute("aria-label") : null,
  }, value, el("i", { class: "dd-chev", "aria-hidden": "true" }));
  const search = searchable ? el("input", { type: "text", class: "dd-search", placeholder: "Search…", autocomplete: "off", spellcheck: "false", role: "combobox", "aria-label": "Search", "aria-controls": `dd${n}-list`, "aria-expanded": "true" }) : null;
  const empty = searchable ? el("div", { class: "dd-empty" }, "No matches") : null;
  empty?.setAttribute("hidden", "");
  const list = el("div", { class: "dd-list", role: "listbox", id: `dd${n}-list`, "aria-labelledby": label?.id || null, "aria-label": label ? null : select.getAttribute("aria-label") });
  const rows = options.map((o, i) => {
    const desc = o.dataset.desc;
    const row = el("div", { class: "dd-opt", role: "option", id: `dd${n}-o${i}`, "data-value": o.value, "aria-selected": "false", "aria-disabled": o.disabled ? "true" : null },
      el("span", { class: "dd-text" }, titleOf(o), desc ? el("span", { class: "dd-desc" }, desc) : ""));
    row.dataset.search = `${titleOf(o)} ${desc || ""}`.toLowerCase();
    row.dataset.i = String(i);
    return row;
  });
  list.append(...rows);
  const panel = el("div", { class: `dd-panel${radio ? " dd-radio" : ""}${options.some((o) => o.dataset.desc) ? " has-desc" : ""}`, popover: "auto", "data-for": select.id || null }, search || "", list, empty || "");
  const wrap = el("div", { class: "dd" });
  select.before(wrap);
  select.classList.add("dd-native");
  select.tabIndex = -1;
  select.setAttribute("aria-hidden", "true");
  wrap.append(select, trigger, panel);
  label?.addEventListener("click", () => trigger.focus());

  let active = null;
  const focusHolder = () => search || trigger;
  const visible = () => rows.filter((r) => !r.hidden && r.getAttribute("aria-disabled") !== "true");
  function setActive(row) {
    active?.classList.remove("active");
    active = row;
    if (row) { row.classList.add("active"); row.scrollIntoView({ block: "nearest" }); focusHolder().setAttribute("aria-activedescendant", row.id); }
    else focusHolder().removeAttribute("aria-activedescendant");
  }
  function sync() {
    const o = select.selectedOptions[0];
    value.textContent = o ? titleOf(o) : "";
    rows.forEach((r, i) => r.setAttribute("aria-selected", String(options[i].selected)));
    trigger.disabled = select.disabled;
  }
  function place() {
    const r = trigger.getBoundingClientRect();
    const below = innerHeight - r.bottom - 14, above = r.top - 14;
    const flip = below < 200 && above > below;
    const s = panel.style;
    s.left = `${Math.max(8, Math.min(r.left, innerWidth - 8 - Math.max(r.width, 220)))}px`;
    s.width = `${Math.max(r.width, 220)}px`;
    s.maxHeight = `${Math.max(120, Math.min(360, flip ? above : below))}px`;
    s.top = flip ? "auto" : `${r.bottom + 6}px`;
    s.bottom = flip ? `${innerHeight - r.top + 6}px` : "auto";
  }
  const reposition = (e) => { if (!panel.contains(e.target)) place(); };
  function open() {
    if (select.disabled || panel.matches(":popover-open")) return;
    place();
    panel.showPopover();
    addEventListener("resize", place); addEventListener("scroll", reposition, true);
    setActive(rows[select.selectedIndex] || visible()[0] || null);
    search?.focus();
  }
  function close() { if (panel.matches(":popover-open")) panel.hidePopover(); }
  function choose(row) {
    if (!row || row.getAttribute("aria-disabled") === "true") return;
    const changed = select.selectedIndex !== Number(row.dataset.i);
    select.selectedIndex = Number(row.dataset.i);
    if (changed) { select.dispatchEvent(new Event("input", { bubbles: true })); select.dispatchEvent(new Event("change", { bubbles: true })); }
    sync(); close(); trigger.focus();
  }
  function move(step, to) {
    const v = visible();
    if (!v.length) return;
    const at = v.indexOf(active);
    setActive(to === "first" ? v[0] : to === "last" ? v[v.length - 1] : v[Math.max(0, Math.min(v.length - 1, at < 0 ? (step > 0 ? 0 : v.length - 1) : at + step))]);
  }
  panel.addEventListener("toggle", (e) => {
    const isOpen = e.newState === "open";
    trigger.setAttribute("aria-expanded", String(isOpen));
    if (isOpen) return;
    removeEventListener("resize", place); removeEventListener("scroll", reposition, true);
    if (search) { search.value = ""; filter(); }
    setActive(null);
    if (panel.contains(document.activeElement)) trigger.focus();
  });
  function filter() {
    const q = search.value.trim().toLowerCase();
    rows.forEach((r) => { r.hidden = q !== "" && !r.dataset.search.includes(q); });
    empty.hidden = rows.some((r) => !r.hidden);
    setActive(visible()[0] || null);
  }
  search?.addEventListener("input", filter);

  list.addEventListener("click", (e) => choose(e.target.closest(".dd-opt")));
  list.addEventListener("mousemove", (e) => { const r = e.target.closest(".dd-opt"); if (r && r !== active && r.getAttribute("aria-disabled") !== "true") setActive(r); });
  trigger.addEventListener("click", () => (panel.matches(":popover-open") ? close() : open()));

  let typed = "", typedAt = 0;
  function keys(e) {
    const isOpen = panel.matches(":popover-open");
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); if (!isOpen) open(); else move(e.key === "ArrowDown" ? 1 : -1); return; }
    if (e.target === trigger && (e.key === "Home" || e.key === "End") && isOpen) { e.preventDefault(); move(0, e.key === "Home" ? "first" : "last"); return; }
    if (e.key === "Enter" || (e.key === " " && e.target === trigger)) {
      e.preventDefault();
      if (!isOpen) open(); else choose(active);
      return;
    }
    if (e.key === "Tab") { close(); return; }
    if (e.target === trigger && e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey && e.key !== " ") {
      const now = Date.now();
      typed = now - typedAt > 700 ? e.key.toLowerCase() : typed + e.key.toLowerCase();
      typedAt = now;
      const hit = visible().find((r) => r.dataset.search.startsWith(typed));
      if (hit) { if (isOpen) setActive(hit); else choose(hit); }
    }
  }
  trigger.addEventListener("keydown", keys);
  search?.addEventListener("keydown", keys);

  select.addEventListener("change", sync);
  select.form?.addEventListener("reset", () => queueMicrotask(sync));
  new MutationObserver(sync).observe(select, { attributes: true, attributeFilter: ["disabled"] });
  sync();
}

function scan(root) {
  if (!(root instanceof Element)) return;
  if (root.matches("select")) enhance(root);
  for (const s of root.querySelectorAll("select")) enhance(s);
}
if ("showPopover" in HTMLElement.prototype) {
  scan(document.body);
  new MutationObserver((records) => { for (const r of records) r.addedNodes.forEach(scan); }).observe(document.body, { childList: true, subtree: true });
}
