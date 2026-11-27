// docs.js — progressive enhancement for the docs pages. Nothing here is needed to read them.
// Theme button, "On this page" list, heading links, Copy buttons on code, and the small-screen menu.
(function () {
  "use strict";
  var root = document.documentElement;

  // theme: remember the choice in this browser only (storage can be blocked, so every access is guarded)
  try { var saved = localStorage.getItem("docs-theme"); if (saved) root.setAttribute("data-theme", saved); } catch (e) {}
  var btn = document.getElementById("theme-btn");
  if (btn) btn.addEventListener("click", function () {
    var dark = root.getAttribute("data-theme") ? root.getAttribute("data-theme") === "dark"
      : window.matchMedia("(prefers-color-scheme: dark)").matches;
    var next = dark ? "light" : "dark";
    root.setAttribute("data-theme", next);
    try { localStorage.setItem("docs-theme", next); } catch (e) {}
  });

  // small-screen menu
  var toggle = document.querySelector(".navtoggle");
  if (toggle) toggle.addEventListener("click", function () {
    toggle.setAttribute("aria-expanded", toggle.getAttribute("aria-expanded") === "true" ? "false" : "true");
  });

  var doc = document.querySelector(".doc");
  if (!doc) return;
  var heads = Array.prototype.slice.call(doc.querySelectorAll("h2[id], h3[id]"));

  // a link on every heading, so a section can be shared
  heads.forEach(function (h) {
    var a = document.createElement("a");
    a.className = "anchor"; a.href = "#" + h.id; a.setAttribute("aria-label", "Link to this section"); a.textContent = "#";
    h.appendChild(a);
  });

  // "On this page"
  var toc = document.getElementById("toc");
  if (toc && heads.length > 1) {
    var list = document.createElement("ul");
    heads.forEach(function (h) {
      var li = document.createElement("li");
      if (h.tagName === "H3") li.className = "l3";
      var a = document.createElement("a");
      a.href = "#" + h.id;
      var copy = h.cloneNode(true), mark = copy.querySelector(".anchor"); if (mark) mark.remove();
      a.textContent = copy.textContent.trim();
      li.appendChild(a); list.appendChild(li);
    });
    toc.appendChild(list);
    if ("IntersectionObserver" in window) {
      var links = {};
      Array.prototype.forEach.call(list.querySelectorAll("a"), function (a) { links[a.getAttribute("href").slice(1)] = a; });
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (e.isIntersecting) {
            Object.keys(links).forEach(function (k) { links[k].removeAttribute("aria-current"); });
            links[e.target.id].setAttribute("aria-current", "true");
          }
        });
      }, { rootMargin: "-10% 0px -80% 0px" });
      heads.forEach(function (h) { io.observe(h); });
    }
  } else if (toc) { toc.hidden = true; }

  // Copy buttons
  Array.prototype.forEach.call(doc.querySelectorAll("pre"), function (pre) {
    if (!navigator.clipboard) return;
    var b = document.createElement("button");
    b.type = "button"; b.className = "copy"; b.textContent = "Copy";
    b.addEventListener("click", function () {
      var code = pre.querySelector("code");
      navigator.clipboard.writeText((code || pre).innerText.replace(/\n$/, "")).then(function () {
        b.textContent = "Copied"; setTimeout(function () { b.textContent = "Copy"; }, 1600);
      }, function () { b.textContent = "Press Ctrl+C"; });
    });
    pre.appendChild(b);
  });
})();
