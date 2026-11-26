// SPDX-License-Identifier: Apache-2.0
import { mount, message } from "./dom.js";
import { refresh } from "./api.js";
import { loadConfig, loadMe, navigate, render, route, state } from "./shell.js";
import { confirmChangeView, forgotView, loginView, registerView, resetView, verifyEmailView } from "./views/public.js";

// The signed-in areas load when first visited: the sign-in page does not pay for the admin screens.
const lazy = (load, name) => async (ctx) => (await load())[name](ctx);
const accountView = lazy(() => import("./views/account.js"), "accountView");
const adminView = lazy(() => import("./views/admin.js"), "adminView");
const projectArea = lazy(() => import("./views/project.js"), "projectArea");

route("/", async () => { await navigate(state.me ? "/account" : "/login", { replace: true }); return null; });
route("/login", loginView);
route("/register", registerView);
route("/forgot-password", forgotView);
route("/reset-password", resetView);
route("/verify-email", verifyEmailView);
route("/confirm-email-change", confirmChangeView);
route(/^\/account(\/[a-z-]+)?$/, accountView);
route(/^\/admin(\/[a-z]+)?(\/[A-Za-z0-9_-]+)?$/, adminView);
route(/^\/p\/([A-Za-z0-9_-]+)(\/[a-z-]+(?:\/[a-z-]+)?)?$/, projectArea);

// A promise nobody awaited failed: say so, instead of leaving a silent console line.
window.addEventListener("unhandledrejection", (e) => {
  console.error(e.reason);
  const main = document.getElementById("main");
  if (main) mount(main, message("error", "Something went wrong. Reload the page and try again."));
});

// A page load: if the refresh cookie is still good, we are signed in already.
const [, signedIn] = await Promise.all([loadConfig(), refresh()]); // independent requests: run together
if (signedIn) await loadMe();
await render();
