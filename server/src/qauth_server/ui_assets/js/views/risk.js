// SPDX-License-Identifier: Apache-2.0
import { h, mount, message } from "../dom.js";
import { api, ApiError } from "../api.js";
import { explain } from "../strings.js";
import { action, withStepUp } from "../shell.js";

const MODES = [
  ["notify", "Tell the person", "An email says a sign-in came from a new address or country. Nothing is blocked. This is the default."],
  ["challenge", "Ask for a code on a new device or country", "As above, and someone without an authenticator app must also enter a code sent to their verified email before the sign-in completes. People with two-step verification already give a second step every time."],
  ["off", "Do nothing", "No emails and no codes about where people sign in from."],
];

/** What a sign-in from somewhere new leads to. `base` is "/admin/risk" for QAuth's own people or
 * `/admin/projects/<id>/risk` for an app's or group's. */
export function riskCard(base) {
  const card = h("div", { class: "card" });
  const out = h("div", {});
  const draw = async () => {
    const r = await api(base);
    mount(card, h("h2", {}, "Sign-ins from somewhere new"),
      h("p", { class: "hint" }, "QAuth remembers the devices (a cookie in the browser) and countries each person signs in from. A sign-in from one it has not seen, for someone who has signed in before, is unusual."),
      out,
      h("form", { onsubmit: action(out, async () => {
        const mode = card.querySelector("input[name=risk-mode]:checked")?.value;
        await withStepUp(() => api(base, { method: "PUT", body: { mode } }));
        await draw(); mount(out, message("ok", "Saved."));
      }) },
        h("div", { class: "choices", role: "radiogroup", "aria-label": "What to do about a sign-in from somewhere new" },
          MODES.map(([value, label, text]) => h("label", { class: "choice" },
            h("input", { type: "radio", name: "risk-mode", value, checked: r.mode === value }), " ", h("strong", {}, label), h("span", { class: "hint" }, text)))),
        r.country_known ? null : h("p", { class: "hint" }, "A new country is noticed only when the server can see the country: set QAUTH_COUNTRY_HEADER to a header your proxy fills in (for example CF-IPCountry)."),
        h("p", { class: "hint" }, "An app with its own sign-in screens has no cookie: it must keep the device_id that sign-in returns and send it back, or every sign-in there looks like a new device."),
        h("p", {}, h("button", { type: "submit", class: "primary" }, "Save"))));
  };
  mount(card, out);
  draw().catch((err) => mount(out, message("error", err instanceof ApiError ? explain(err) : "Could not load this setting.")));
  return card;
}
