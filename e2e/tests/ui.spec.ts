// SPDX-License-Identifier: Apache-2.0
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import { PASSWORD, SETUP_TOKEN, signIn, totp, watchCsp } from "./helpers";

test.describe.configure({ mode: "serial" });

const ADMIN = "root@example.com";
/** Accessibility problems of every weight but "minor" (serious, critical and moderate). */
const axeProblems = async (page: Page) =>
  (await new AxeBuilder({ page }).analyze()).violations.filter((v) => v.impact === "serious" || v.impact === "critical" || v.impact === "moderate").map((v) => `${v.id}: ${v.help}`);
let inviteLink = "";
let totpSecret = "";
let recovery: string[] = []; // single-use codes from the enrollment screen, used for the later sign-ins
const nextRecovery = () => {
  const code = recovery.shift();
  if (!code) throw new Error("out of recovery codes");
  return code;
};

test("the first administrator is created, and anonymous visitors get the sign-in page", async ({ page, request }) => {
  const denied = await request.post("/auth/bootstrap", { data: { email: ADMIN, password: PASSWORD } });
  expect(denied.status()).toBe(403); // the setup token is required
  const made = await request.post("/auth/bootstrap", { data: { email: ADMIN, password: PASSWORD, display_name: "Root", setup_token: SETUP_TOKEN } });
  expect(made.status()).toBe(201);
  await page.goto("/account");
  await expect(page).toHaveURL(/\/login\?next=/);
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
});

test("a wrong password gets one generic message", async ({ page }) => {
  const csp = await watchCsp(page);
  await signIn(page, ADMIN, "not the password");
  const alert = page.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert).not.toContainText(/no such|unknown|not found|disabled/i);
  await signIn(page, "nobody@example.com", "not the password");
  await expect(page.getByRole("alert")).toHaveText(await alert.innerText());
  expect(csp).toEqual([]);
});

test("sign in, stay signed in across a reload, sign out", async ({ page, context }) => {
  const csp = await watchCsp(page);
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText(ADMIN).first()).toBeVisible();
  await page.reload(); // the refresh cookie brings the session back
  await expect(page.getByRole("heading", { name: "Your account" })).toBeVisible();
  const cookies = await context.cookies();
  const refresh = cookies.find((c) => c.name.endsWith("qauth_refresh"));
  expect(refresh?.httpOnly).toBe(true); // JavaScript can never read the refresh token
  expect(refresh?.sameSite).toBe("Lax");
  expect(await page.evaluate(() => document.cookie)).not.toContain("qauth_refresh");
  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.goto("/account");
  await expect(page).toHaveURL(/\/login/); // really signed out
  expect(csp).toEqual([]);
});

test("pages have no serious accessibility problems", async ({ page }) => {
  for (const path of ["/login", "/forgot-password"]) {
    await page.goto(path);
    await expect(page.getByRole("heading").first()).toBeVisible();
    expect(await axeProblems(page), path).toEqual([]);
  }
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/); // sign-in finished
  for (const path of ["/account", "/account/security", "/account/two-step", "/account/sessions", "/admin", "/admin/invitations", "/admin/audit", "/admin/reports", "/admin/settings/sign-up"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    await page.waitForLoadState("networkidle");
    expect(await axeProblems(page), path).toEqual([]);
  }
});

test("the keyboard can do everything on the sign-in page", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible(); // the screen is drawn
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Tab"); // the sign-in page has no top bar, so the form comes right after the skip link
  await expect(page.getByLabel("Email")).toBeFocused();
  await page.keyboard.type(ADMIN);
  await page.keyboard.press("Tab");
  await page.keyboard.type(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/account$/);
});

// The next four run while the administrator has no second step yet, so a password is all a sign-in needs.

test("a hostile next address is ignored instead of breaking navigation", async ({ page }) => {
  const errors: string[] = [];
  page.on("pageerror", (e) => errors.push(e.message));
  await page.goto("/login?next=%2F%09%2Fevil.example"); // "/", a tab, "/evil.example": the browser reads it as //evil.example
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/account$/);
  expect(new URL(page.url()).hostname).not.toBe("evil.example");
  expect(errors).toEqual([]);
});

test("an access token that expired is renewed quietly; a session that cannot be renewed goes to sign-in", async ({ page }) => {
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  let hits = 0;
  await page.route("**/auth/sessions", (route) => {
    hits++;
    if (hits === 1) return route.fulfill({ status: 401, json: { error: { code: "token_expired" } } });
    return route.continue();
  });
  await page.getByRole("link", { name: "Devices" }).click();
  await expect(page.getByRole("cell", { name: /this device/ })).toBeVisible(); // the 401 was answered with a refresh and a retry
  expect(hits).toBe(2);

  await page.unroute("**/auth/sessions");
  await page.route("**/auth/sessions", (route) => route.fulfill({ status: 401, json: { error: { code: "token_expired" } } }));
  await page.route("**/auth/refresh", (route) => route.fulfill({ status: 401, json: { error: { code: "invalid_token" } } }));
  await page.getByRole("link", { name: "Overview" }).click();
  await page.getByRole("link", { name: "Devices" }).click();
  await expect(page).toHaveURL(/\/login\?next=/); // no stale signed-in screen
});

/** The step-up dialog, answered with the password only (no second step is set up yet). */
async function confirmWithPassword(page: Page) {
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(dialog).toBeHidden();
}

test("the confirm-it-is-you dialog: asked for, answered, cancelled with Esc and asked for again", async ({ page }) => {
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  await page.goto("/admin/audit");
  let hits = 0;
  await page.route("**/auth/admin/audit/export*", (route) => {
    hits++;
    if (hits <= 2) return route.fulfill({ status: 403, json: { error: { code: "step_up_required" } } });
    return route.continue();
  });
  await page.getByRole("button", { name: "Export CSV" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("dialog")).toHaveCount(0); // gone from the page, not just hidden
  await page.getByRole("button", { name: "Export CSV" }).click();
  await expect(page.locator("dialog")).toHaveCount(1);
  await expect(page.locator("#su-password")).toHaveCount(1); // one set of ids, not two
  const download = page.waitForEvent("download");
  await confirmWithPassword(page);
  expect((await download).suggestedFilename()).toBe("audit.csv");
});

test("the security log can be exported as CSV", async ({ page }) => {
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  await page.goto("/admin/audit");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export CSV" }).click();
  try { await page.getByRole("dialog").waitFor({ state: "visible", timeout: 1500 }); await confirmWithPassword(page); } catch { /* no confirmation was needed */ }
  const file = await download;
  expect(file.suggestedFilename()).toBe("audit.csv");
});

test("two-step verification: set up an authenticator app, then sign in with a code", async ({ page }) => {
  const csp = await watchCsp(page);
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  await page.goto("/account/two-step");
  await page.getByRole("button", { name: "Set up an authenticator app" }).click();
  try { await page.getByRole("dialog").waitFor({ state: "visible", timeout: 1500 }); await confirmWithPassword(page); } catch { /* no confirmation was needed */ }
  const qr = page.getByRole("img", { name: /QR code/ });
  await expect(qr).toBeVisible();
  expect(await qr.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true); // it is really drawn, not a broken picture
  totpSecret = (await page.locator("#totp-secret").innerText()).trim();
  expect(totpSecret).toMatch(/^[A-Z2-7]{16,}$/);
  await page.getByLabel("Code from the app").fill(totp(totpSecret));
  await page.getByRole("button", { name: "Turn it on" }).click();
  await expect(page.getByText(/recovery codes now/i)).toBeVisible();
  recovery = (await page.locator("ul.mono li").allInnerTexts()).map((c) => c.trim());
  expect(recovery).toHaveLength(10);
  await page.getByRole("button", { name: "Sign out" }).click();

  await signIn(page, ADMIN);
  await expect(page.getByText(/code from your authenticator app/i)).toBeVisible();
  await page.getByLabel("Code").fill("000000");
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("alert")).toBeVisible(); // a wrong code is refused
  await page.getByLabel("Code").fill(totp(totpSecret, Date.now() + 30_000)); // the next step: the enrollment one is used up
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);
  expect(csp).toEqual([]);
});

test("a security key can be added and used to sign in (virtual authenticator)", async ({ page, context }) => {
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  await page.goto("/login");
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.getByLabel("Code").fill(nextRecovery());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);

  await page.goto("/account/two-step");
  await page.getByLabel("Name for the new key").fill("Test key");
  await page.getByRole("button", { name: "Add a security key" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible(); // adding a key needs a fresh confirmation
  await dialog.getByLabel("Password").fill(PASSWORD);
  await dialog.getByLabel(/Authenticator or recovery code/).fill(nextRecovery());
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByRole("cell", { name: "Test key" })).toBeVisible();
  await page.getByRole("button", { name: "Sign out" }).click();

  await signIn(page, ADMIN);
  await page.getByRole("button", { name: "Use a security key" }).click();
  await expect(page).toHaveURL(/\/account$/);
});

test("an administrator invites someone, who registers and signs in", async ({ page, browser }) => {
  const csp = await watchCsp(page);
  await signIn(page, ADMIN);
  await page.getByLabel("Code").fill(nextRecovery());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await page.goto("/admin/invitations");
  await page.getByRole("button", { name: "Create invitation" }).click();
  const link = page.locator(".secret").first();
  await expect(link).toContainText("/register?invite=");
  inviteLink = (await link.innerText()).trim();
  expect(csp).toEqual([]);

  const guest = await browser.newContext();
  const gp = await guest.newPage();
  await gp.goto(inviteLink.replace(/^https?:\/\/[^/]+/, ""));
  await gp.getByLabel("Email").fill("ann@example.com");
  await gp.getByLabel("Your name").fill("Ann Lee");
  await gp.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await gp.getByLabel("Repeat the password").fill(PASSWORD);
  await gp.getByRole("button", { name: "Create account" }).click();
  await expect(gp.getByText(/account is ready/i)).toBeVisible();
  await signIn(gp, "ann@example.com");
  await expect(gp.getByText("Ann Lee").first()).toBeVisible();
  await expect(gp.getByRole("link", { name: "Administration" })).toHaveCount(0); // not an admin
  await gp.goto("/admin");
  await expect(gp.getByText(/only administrators/i)).toBeVisible();
  await gp.goto(inviteLink.replace(/^https?:\/\/[^/]+/, ""));
  await gp.getByLabel("Email").fill("eve@example.com");
  await gp.getByLabel("Your name").fill("Eve");
  await gp.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await gp.getByLabel("Repeat the password").fill(PASSWORD);
  await gp.getByRole("button", { name: "Create account" }).click();
  await expect(gp.getByRole("alert")).toContainText(/not valid/i); // a one-use link works once
  await guest.close();
});

test("the administrator sees the new account and can disable it", async ({ page, browser }) => {
  await signIn(page, ADMIN);
  await page.getByLabel("Code").fill(nextRecovery());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await page.goto("/admin");
  await expect(page.getByRole("row", { name: /ann@example.com/ })).toBeVisible(); // the list is there before anyone searches
  await expect(page.getByText("Accounts", { exact: true })).toBeVisible(); // and so is the summary strip
  await page.getByLabel("Search").fill("ann");
  await page.getByRole("button", { name: "Search" }).click();
  const row = page.getByRole("row", { name: /ann@example.com/ });
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "Disable" }).click();
  await expect(row.getByText("disabled")).toBeVisible();
  const guest = await browser.newContext();
  const gp = await guest.newPage();
  await signIn(gp, "ann@example.com");
  await expect(gp.getByRole("alert")).toBeVisible();
  await expect(gp).toHaveURL(/\/login/);
  await guest.close();
});

/** Sign the administrator in (second step with a one-use recovery code) and wait for the account page. */
async function adminSignIn(page: Page) {
  await signIn(page, ADMIN);
  await page.getByLabel("Code").fill(nextRecovery());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);
}

/** If the page asks to confirm it is you, do it (with a recovery code). */
async function confirmIfAsked(page: Page) {
  const dialog = page.getByRole("dialog");
  try { await dialog.waitFor({ state: "visible", timeout: 2500 }); } catch { return; }
  await dialog.getByLabel("Password").fill(PASSWORD);
  await dialog.getByLabel(/Authenticator or recovery code/).fill(nextRecovery());
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(dialog).toBeHidden();
}

test("the settings screens: email, single sign-on, shared login, log delivery, password sign-in, health", async ({ page, browser }) => {
  const csp = await watchCsp(page);
  await adminSignIn(page);

  // without email set up the account page offers no email controls
  await expect(page.getByText("not verified")).toBeVisible();
  await page.goto("/account/security");
  await expect(page.getByRole("heading", { name: "Password" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Email address" })).toHaveCount(0);

  // email: saving needs a fresh confirmation; a test message that cannot be delivered keeps it off
  await page.goto("/admin/settings/email");
  await page.getByLabel("Mail server").fill("127.0.0.1");
  await page.getByLabel("Port").fill("1");
  await page.locator("#smtp-sec").selectOption("none");
  await page.getByLabel("Send from").fill("no-reply@example.com");
  await page.getByRole("button", { name: "Save settings" }).click();
  await confirmIfAsked(page);
  await expect(page.getByText(/Saved\. Send a test message/)).toBeVisible();
  await page.getByLabel("To", { exact: true }).fill("someone@example.com");
  await page.getByRole("button", { name: "Send test message" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByText("Off", { exact: true })).toBeVisible();

  // single sign-on: add, see the addresses to register, delete
  await page.goto("/admin/settings/sso");
  await page.getByLabel("Short name").fill("company");
  await page.getByLabel("Button text").fill("Company login");
  await page.getByLabel("Issuer address").fill("https://idp.example.test/realms/main");
  await page.getByLabel("Client ID").fill("qauth-client");
  await page.getByLabel("Client secret").fill("a-client-secret");
  await page.getByRole("button", { name: "Add provider" }).click();
  await expect(page.getByText(/Register the two addresses/)).toBeVisible();
  await expect(page.getByText("/auth/sso/company/callback")).toBeVisible();
  const visitor = await browser.newContext();
  const anon = await visitor.newPage();
  await anon.goto("/login");
  await expect(anon.getByRole("link", { name: "Sign in with Company login" })).toBeVisible(); // the login page offers it
  await visitor.close();
  await page.goto("/admin/settings/sso");
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete provider" }).click(); // asks first
  await expect(page.getByText("None yet.")).toBeVisible();

  // shared login: add a product, the secret is shown once, rotate it, delete it
  await page.goto("/admin/settings/shared-login");
  await expect(page.getByText(/oidc\/\.well-known\/openid-configuration/)).toBeVisible();
  await page.getByLabel("Name", { exact: true }).fill("Shop");
  await page.locator("#oc-uris").fill("https://shop.example.test/callback");
  await page.getByRole("button", { name: "Add product" }).click();
  const first = await page.locator(".msg.ok .secret").innerText();
  expect(first.length).toBeGreaterThan(30);
  await page.getByRole("button", { name: "New secret" }).click();
  await expect(page.locator(".msg.ok .secret")).not.toHaveText(first);

  // this app's own choices: nothing is global unless the app follows the instance
  await page.getByRole("link", { name: "Open" }).click();
  await page.getByRole("link", { name: "Sign-in settings" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /Sign-in settings/ })).toBeVisible();
  const card = (title: string) => page.locator(".card", { has: page.getByRole("heading", { name: title }) });
  await expect(card("Two-step verification (2FA)").getByRole("radio", { name: /Follow the instance setting/ })).toBeChecked();
  await card("Two-step verification (2FA)").getByRole("radio", { name: /Required for this app/ }).check();
  await card("Two-step verification (2FA)").getByRole("button", { name: "Save" }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("Two-step verification choice saved.")).toBeVisible();
  await card("Single sign-on").getByRole("radio", { name: /No single sign-on/ }).check();
  await card("Single sign-on").getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Single sign-on choice saved.")).toBeVisible();
  await card("Email").getByRole("radio", { name: /No email for this app/ }).check();
  await card("Email").getByRole("button", { name: "Save email choice" }).click();
  await expect(page.getByText("Email choice saved.")).toBeVisible();
  await page.reload();
  await expect(card("Two-step verification (2FA)").getByRole("radio", { name: /Required for this app/ })).toBeChecked();
  await expect(card("Single sign-on").getByRole("radio", { name: /No single sign-on/ })).toBeChecked();
  await expect(card("Email").getByRole("radio", { name: /No email for this app/ })).toBeChecked();
  await page.goto("/admin/settings/shared-login");
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete project" }).click(); // asks first
  await expect(page.getByText("None yet.")).toBeVisible();

  // log delivery
  await page.goto("/admin/settings/audit-webhook");
  await page.getByLabel("Address").fill("https://logs.example.test/qauth");
  await page.locator("#wh-secret").fill("a-long-random-signing-secret");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText(/Sending to https:\/\/logs\.example\.test\/qauth/)).toBeVisible();
  await page.getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("Not set up.")).toBeVisible();

  // password sign-in (read only here: switching it off would lock the test out)
  await page.goto("/admin/settings/sign-in");
  await expect(page.getByText("People can sign in with a password.")).toBeVisible();
  await expect(page.getByText(/qauth enable-password-login/)).toBeVisible();

  // health
  await page.goto("/admin/settings/health");
  await expect(page.getByText(/Status:/)).toContainText("ok");
  await page.getByRole("button", { name: "Show metrics" }).click();
  await expect(page.locator("pre")).toContainText("qauth_up 1");

  // the new screens are accessible too
  for (const path of ["/admin/settings/email", "/admin/settings/sso", "/admin/settings/shared-login", "/admin/settings/audit-webhook", "/admin/settings/health", "/account/two-step"]) {
    await page.goto(path);
    await page.waitForLoadState("networkidle");
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations.filter((v) => v.impact === "serious" || v.impact === "critical"), path).toEqual([]);
  }
  expect(csp).toEqual([]);
});

test("registration is chosen from the screen; projects are members-only with their own QR codes; reports show it", async ({ page, browser }) => {
  test.setTimeout(120_000); // a long walk through every project page, with an accessibility scan on each
  const csp = await watchCsp(page);
  await adminSignIn(page);
  const visitor = await browser.newContext();
  const anon = await visitor.newPage();

  // by default only an invitation works, and the sign-in page does not offer sign-up
  await anon.goto("/register");
  await expect(anon.getByText(/You need an invitation link/)).toBeVisible();
  await anon.goto("/login");
  await expect(anon.getByRole("link", { name: "Create an account" })).toHaveCount(0);

  // the administrator opens sign-up, limited to one email domain
  await page.goto("/admin/settings/sign-up");
  await expect(page.getByRole("radio", { name: /Invitation only/ })).toBeChecked();
  await page.getByRole("radio", { name: /Anyone can sign up/ }).check();
  await page.getByLabel(/Only these email domains/).fill("example.org");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("Registration settings saved.")).toBeVisible();
  await expect(page.getByText(/Open sign-up lets anyone on the internet/)).toBeVisible();

  // a visitor: the wrong domain is refused with a clear reason, the right one gets in
  await anon.goto("/login");
  await anon.getByRole("link", { name: "Create an account" }).click();
  await expect(anon.getByRole("heading", { level: 1, name: "Create your account" })).toBeVisible(); // the sign-in form is gone
  await anon.getByLabel("Email").fill("visitor@gmail.com");
  await anon.getByLabel("Password", { exact: true }).fill("a long unusual passphrase 42");
  await anon.getByLabel("Repeat the password").fill("a long unusual passphrase 42");
  await anon.getByRole("button", { name: "Create account" }).click();
  await expect(anon.getByRole("alert")).toContainText(/certain email domains/);
  await anon.getByLabel("Email").fill("visitor@example.org");
  await anon.getByRole("button", { name: "Create account" }).click();
  await expect(anon).toHaveURL(/\/login\?notice=registered/);
  await anon.getByLabel("Email").fill("visitor@example.org");
  await anon.getByLabel("Password").fill("a long unusual passphrase 42");
  await anon.getByRole("button", { name: "Sign in" }).click();
  await expect(anon).toHaveURL(/\/account$/);
  await visitor.close();

  // the administrator's own sign-in used two factors, and the page says so
  await page.goto("/account/two-step");
  await expect(page.getByText("You proved two factors when you signed in.")).toBeVisible();

  // reports
  await page.goto("/admin/reports");
  await expect(page.getByRole("heading", { level: 1, name: "Reports" })).toBeVisible();
  await expect(page.getByText("Active accounts")).toBeVisible();
  await expect(page.getByRole("heading", { name: "How strongly people are signed in" })).toBeVisible();
  await expect(page.getByText(/at level 2/)).toBeVisible();
  await expect(page.getByText("Open to anyone")).toBeVisible();
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations.filter((v) => v.impact === "serious" || v.impact === "critical")).toEqual([]);
  await page.getByRole("link", { name: "Last 7 days" }).click();
  await expect(page.getByRole("link", { name: "Last 7 days" })).toHaveAttribute("aria-current", "page");
  const [download] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "People", exact: true }).click()]);
  expect(download.suggestedFilename()).toBe("qauth-people.csv");
  const { readFile } = await import("node:fs/promises");
  const csv = await readFile((await download.path())!, "utf8");
  expect(csv).toContain("visitor@example.org");
  expect(csv).toContain("open sign-up");

  // ---- projects are independent: members only, each with its own authenticator and QR code ----
  // Ann was disabled by the earlier test: switch her back on
  await page.goto("/admin");
  await page.getByRole("row", { name: /ann@example.com/ }).getByRole("button", { name: "Enable" }).click();
  await expect(page.getByRole("row", { name: /ann@example.com/ }).getByRole("button", { name: "Disable" })).toBeVisible();

  // two projects
  for (const name of ["Shop", "Docs"]) {
    await page.goto("/admin/settings/shared-login");
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.locator("#oc-uris").fill(`https://${name.toLowerCase()}.example.test/callback`);
    await page.getByRole("button", { name: "Add product" }).click();
    await confirmIfAsked(page);
    await expect(page.locator(".msg.ok .secret")).toBeVisible();
  }

  // Ann is added to Shop only. Docs (listed first) starts with nobody and isolated access
  await page.goto("/admin/settings/shared-login");
  await page.getByRole("link", { name: "Open" }).first().click();
  await page.getByRole("link", { name: "People" }).click();
  await expect(page.getByRole("radio", { name: /Only people I add/ })).toBeChecked(); // isolated by default
  await expect(page.getByText("Nobody belongs to this project yet.")).toBeVisible();
  await page.goto("/admin/settings/shared-login");
  await page.getByRole("link", { name: "Open" }).nth(1).click(); // Shop
  await page.getByRole("link", { name: "People" }).click();
  await page.getByLabel(/Their email/).fill("ann@example.com");
  await page.getByRole("button", { name: "Add to this project" }).click();
  await confirmIfAsked(page);
  await expect(page.getByRole("row", { name: /ann@example.com/ })).toBeVisible();

  // Ann sees Shop, not Docs, and goes inside Shop to set up an authenticator that belongs to it alone
  const guest = await browser.newContext();
  const ap = await guest.newPage();
  await signIn(ap, "ann@example.com");
  await expect(ap).toHaveURL(/\/account$/); // signed in before going on
  await expect(ap.getByRole("heading", { name: "Your projects" })).toHaveCount(0); // not on the account page any more
  await ap.getByRole("button", { name: /QAuth/ }).first().click(); // the switcher
  await expect(ap.locator(".menu").getByRole("link", { name: "Docs" })).toHaveCount(0);
  await ap.locator(".menu").getByRole("link", { name: "Shop" }).click();
  await expect(ap.getByRole("heading", { level: 1, name: /Overview/ })).toBeVisible();
  await expect(ap.getByRole("link", { name: "People" })).toHaveCount(0); // she is a member, not an administrator here
  await ap.getByRole("link", { name: "My two-step" }).click();
  const shop = ap.locator(".card", { has: ap.getByRole("heading", { name: "Shop", exact: true }) });
  await shop.getByRole("button", { name: "Set up for Shop" }).click();
  const qr = shop.getByRole("img", { name: /QR code for Shop/ });
  await expect(qr).toBeVisible();
  expect(await qr.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);
  const secret = (await shop.locator(".secret").innerText()).trim();
  await shop.getByLabel("Code from the app").fill(totp(secret));
  await shop.getByRole("button", { name: "Turn it on" }).click();
  await expect(shop.getByText("Save these recovery codes now")).toBeVisible();
  await ap.goto("/admin"); // she is not a QAuth administrator
  await expect(ap.getByText(/only administrators/i)).toBeVisible();
  await guest.close();

  // the administrator sees it, and can reset it
  await page.reload();
  await expect(page.getByRole("row", { name: /ann@example.com/ })).toContainText("on");
  await page.getByRole("button", { name: "Reset two-step" }).click();
  await confirmIfAsked(page);
  await expect(page.getByText(/authenticator for this project was cleared/)).toBeVisible();

  // the administrator makes Ann an administrator of Shop only: she can now manage it from inside
  await page.getByLabel(/Their email/).fill("ann@example.com");
  await page.locator("#mem-role").selectOption("admin");
  await page.getByRole("button", { name: "Add to this project" }).click();
  await confirmIfAsked(page);
  await expect(page.getByRole("row", { name: /ann@example.com/ })).toContainText("admin");
  const guest2 = await browser.newContext();
  const ap2 = await guest2.newPage();
  await signIn(ap2, "ann@example.com");
  await expect(ap2).toHaveURL(/\/account$/);
  await ap2.getByRole("button", { name: /QAuth/ }).first().click();
  await ap2.locator(".menu").getByRole("link", { name: "Shop" }).click();
  await ap2.getByRole("link", { name: "People" }).click();
  await expect(ap2.getByRole("row", { name: /ann@example.com/ })).toBeVisible();
  await ap2.getByRole("link", { name: "Reports" }).click();
  await expect(ap2.getByText("Sign-ins", { exact: true }).first()).toBeVisible();
  for (const name of ["Overview", "My two-step", "People", "Invitations", "Sign-in settings", "Activity", "Reports", "Connection"]) { // every page of the project area, not just the last
    await ap2.getByRole("navigation", { name: /sections/ }).getByRole("link", { name, exact: true }).click();
    await expect(ap2.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(ap2.getByRole("navigation", { name: /sections/ }).getByRole("link", { name, exact: true })).toHaveAttribute("aria-current", "page"); // the page has switched
    expect(await axeProblems(ap2), name).toEqual([]);
  }
  await ap2.goto("/admin/settings/sign-up"); // administrating Shop is not administrating QAuth
  await expect(ap2.getByText(/only administrators/i)).toBeVisible();
  await guest2.close();

  // clean up both projects
  await page.goto("/admin/settings/shared-login");
  for (let i = 0; i < 2; i++) {
    await page.getByRole("button", { name: "Delete" }).first().click();
    await page.getByRole("dialog").getByRole("button", { name: "Delete project" }).click(); // asks first
    await confirmIfAsked(page);
    await expect(page.getByRole("button", { name: "Delete" })).toHaveCount(1 - i); // the row is gone
  }
  await expect(page.getByText("None yet.")).toBeVisible();

  // back to invitation only, so the rest of the suite is unchanged
  await page.goto("/admin/settings/sign-up");
  await page.getByRole("radio", { name: /Invitation only/ }).check();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("Registration settings saved.")).toBeVisible();
  expect(csp).toEqual([]);
});

test("roles, a person's page, administrator rights, support sign-in and deleting an account", async ({ page }) => {
  await adminSignIn(page);

  // a custom role from the permission picker
  await page.goto("/admin/roles");
  await page.getByRole("button", { name: "Create a role" }).click();
  await page.getByLabel("Name", { exact: true }).fill("auditor");
  await page.getByLabel("Description").fill("Reads the security log");
  await page.locator('input.perm[value="qauth.audit.read"]').check();
  await page.getByRole("button", { name: "Save role" }).click();
  await expect(page.getByRole("row", { name: /auditor/ })).toBeVisible();
  await expect(page.getByRole("row", { name: /auditor/ })).toContainText("qauth.audit.read");
  await expect(page.getByRole("row", { name: /owner/ }).getByText("built in")).toBeVisible();

  // create a person, open their page, give and take away the role
  await page.goto("/admin");
  await page.getByText("Add an account").click();
  await page.getByLabel("Email", { exact: true }).fill("eve@example.com");
  await page.locator("#new-name").fill("Eve Adams");
  await page.locator("#new-pw").fill(PASSWORD);
  await page.getByRole("button", { name: "Create", exact: true }).click();
  await expect(page.getByText("Account created.")).toBeVisible();
  await page.getByLabel("Search").fill("eve");
  await page.getByRole("button", { name: "Search" }).click();
  await page.getByRole("link", { name: "Eve Adams" }).click();
  await expect(page.getByRole("heading", { name: "Eve Adams" })).toBeVisible();
  await page.locator("#ar-role").selectOption("auditor");
  await page.getByRole("button", { name: "Give role" }).click();
  await expect(page.getByRole("row", { name: /auditor/ })).toContainText("everywhere");
  await page.getByRole("row", { name: /auditor/ }).getByRole("button", { name: "Remove" }).click();
  await expect(page.getByText("No roles.")).toBeVisible();

  // administrator rights need a fresh confirmation
  await page.getByRole("button", { name: "Make administrator" }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("This person is an administrator.")).toBeVisible();
  await page.getByRole("button", { name: "Remove administrator rights" }).click();
  await expect(page.getByText("This person is not an administrator.")).toBeVisible();

  // sign in as her for support: a banner shows, and stopping returns to the administrator
  await page.getByLabel(/Reason/).fill("Support ticket 4711, cannot find a file");
  await page.getByRole("button", { name: "Sign in as this person" }).click();
  await expect(page).toHaveURL(/\/account$/);
  await expect(page.getByText(/You are signed in as eve@example.com for support/).first()).toBeVisible();
  await page.getByRole("link", { name: "Security" }).click(); // in-app: an impersonated session cannot survive a reload
  await page.getByLabel("Current password").fill("x");
  await page.getByLabel("New password", { exact: true }).fill("another long passphrase");
  await page.getByLabel("Repeat the new password").fill("another long passphrase");
  await page.getByRole("button", { name: "Change password" }).click();
  await expect(page.getByRole("alert")).toBeVisible(); // changing her password is blocked while impersonating
  await page.getByRole("button", { name: "Stop and go back to your own account" }).click();
  await expect(page).toHaveURL(/\/admin$/);
  await expect(page.getByText(/for support/)).toHaveCount(0);

  // delete her account
  await page.getByLabel("Search").fill("eve");
  await page.getByRole("button", { name: "Search" }).click();
  await page.getByRole("link", { name: "Eve Adams" }).click();
  await page.getByLabel(/I want to delete eve@example.com/).check();
  await page.getByRole("button", { name: "Delete account" }).click();
  await expect(page).toHaveURL(/\/admin$/);
  await page.getByLabel("Search").fill("eve");
  await page.getByRole("button", { name: "Search" }).click();
  await expect(page.getByText("0 account(s)")).toBeVisible();
});

test("forgot password explains when email is not set up", async ({ page }) => {
  await page.goto("/forgot-password");
  await expect(page.getByText(/email is not set up/i)).toBeVisible();
});

test("a broken single-sign-on return lands on a clear message", async ({ page }) => {
  await page.goto("/login?error=sso_not_invited");
  await expect(page.getByRole("alert")).toContainText(/no account here yet/i);
});

test("dark mode and a phone-sized screen both work", async ({ page }) => {
  await page.emulateMedia({ colorScheme: "light" });
  await page.goto("/login");
  const light = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await page.emulateMedia({ colorScheme: "dark" });
  const dark = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  expect(dark).not.toBe(light);
  await page.setViewportSize({ width: 375, height: 700 });
  await page.goto("/login");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(overflow).toBe(false);
});

test("responses carry the security headers", async ({ request }) => {
  const r = await request.get("/login");
  const h = r.headers();
  expect(h["content-security-policy"]).toContain("script-src 'self'");
  expect(h["content-security-policy"]).not.toContain("unsafe-inline");
  expect(h["x-frame-options"]).toBe("DENY");
  expect(h["referrer-policy"]).toBe("no-referrer");
  expect(h["cache-control"]).toBe("no-store");
});
