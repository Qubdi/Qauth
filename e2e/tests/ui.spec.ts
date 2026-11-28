// SPDX-License-Identifier: Apache-2.0
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Browser, type Page } from "@playwright/test";
import { PASSWORD, SETUP_TOKEN, loadState, nextRecovery, saveState, signIn, signInAt, totp, watchCsp } from "./helpers";

// TEST-310: no serial mode. A failed test no longer makes Playwright skip every test after it; what the tests hand
// on lives in a file (helpers.ts), and a test that needs an earlier one fails with its own message.

const ADMIN = "root@example.com";
/** Accessibility problems of every weight but "minor" (serious, critical and moderate). */
const axeProblems = async (page: Page) =>
  (await new AxeBuilder({ page }).analyze()).violations.filter((v) => v.impact === "serious" || v.impact === "critical" || v.impact === "moderate").map((v) => `${v.id}: ${v.help}`);

test("the first administrator is created from the sign-in page, and then anonymous visitors get the sign-in form", async ({ page, request }) => {
  saveState({ recovery: [] }); // a new run starts with no codes
  const denied = await request.post("/auth/bootstrap", { data: { email: ADMIN, password: PASSWORD } });
  expect(denied.status()).toBe(403); // the setup token is required
  // nobody has an account yet: the sign-in page offers to create the first administrator
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Set up" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toHaveCount(0);
  await page.getByLabel("Setup token").fill("not the token");
  await page.getByLabel("Email").fill(ADMIN);
  await page.getByLabel("Your name").fill("Root");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByRole("alert")).toBeVisible(); // a wrong token is refused
  await page.getByLabel("Setup token").fill(SETUP_TOKEN);
  await page.getByLabel("Password", { exact: true }).fill("weak");
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByRole("alert")).toBeVisible(); // a password that breaks the rules is refused
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page).toHaveURL(/\/login\?notice=registered/);
  await expect(page.getByRole("button", { name: "Sign in", exact: true })).toBeVisible(); // the first-run form is gone for good
  await expect(page.getByRole("heading", { name: "Set up" })).toHaveCount(0);
  const again = await request.post("/auth/bootstrap", { data: { email: "other@example.com", password: PASSWORD, setup_token: SETUP_TOKEN } });
  expect(again.status()).toBe(403); // it works once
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

test("the sign-in page links the privacy policy and terms the operator set (PRIV-305)", async ({ page }) => {
  const csp = await watchCsp(page);
  await page.goto("/login");
  const privacy = page.getByRole("link", { name: "Privacy policy" });
  const terms = page.getByRole("link", { name: "Terms of use" });
  await expect(privacy).toHaveAttribute("href", "https://example.com/privacy");
  await expect(terms).toHaveAttribute("href", "https://example.com/terms");
  await expect(privacy).toHaveAttribute("rel", /noopener/); // the policy page gets no handle on this one
  expect(await axeProblems(page)).toEqual([]);
  expect(csp).toEqual([]);
});

test("a person corrects their own name on the account page (PRIV-312)", async ({ page }) => {
  const csp = await watchCsp(page);
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  const name = page.getByLabel("Your name");
  await expect(name).toHaveValue("Root");
  await name.fill("Root Admin");
  await page.getByRole("button", { name: "Save name" }).click();
  await expect(page.getByLabel("Your name")).toHaveValue("Root Admin");
  await page.reload(); // kept on the server, not only on the screen
  await expect(page.getByLabel("Your name")).toHaveValue("Root Admin");
  // a second change straight away is held back (5 s between changes), with a message and no crash
  await page.getByLabel("Your name").fill("Root");
  await page.getByRole("button", { name: "Save name" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await page.waitForTimeout(5500);
  await page.getByRole("button", { name: "Save name" }).click();
  await expect(page.getByLabel("Your name")).toHaveValue("Root"); // put back for the tests after this one
  expect(await axeProblems(page)).toEqual([]);
  expect(csp).toEqual([]);
  await page.getByRole("button", { name: "Sign out" }).click();
});

test("pages have no serious accessibility problems", async ({ page }) => {
  for (const path of ["/login", "/forgot-password"]) {
    await page.goto(path);
    await expect(page.getByRole("heading").first()).toBeVisible();
    expect(await axeProblems(page), path).toEqual([]);
  }
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/); // sign-in finished
  for (const path of ["/account", "/account/security", "/account/two-step", "/account/sessions", "/admin", "/admin/invitations", "/admin/audit", "/admin/reports", "/admin/settings/sign-up", "/admin/settings/password-rules", "/admin/settings/shared-login", "/admin/settings/groups", "/account/data", "/account/history", "/account/tokens", "/admin/users", "/admin/settings/sign-in", "/admin/settings/defaults", "/admin/settings/sso", "/admin/settings/email", "/admin/settings/keys", "/admin/settings/audit-webhook", "/admin/settings/health"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    expect(await axeProblems(page), path).toEqual([]);
  }
});

test("the email field offers passkeys in the browser's autofill, without a second request opening a prompt", async ({ page }) => {
  let optionsAsked = 0;
  page.on("request", (r) => { if (r.url().endsWith("/auth/passkey/options")) optionsAsked++; });
  await page.goto("/login");
  await expect(page.getByLabel("Email")).toHaveAttribute("autocomplete", "username webauthn"); // the browser lists passkeys here
  await expect.poll(() => optionsAsked).toBeGreaterThan(0); // a quiet request is waiting for a pick
  // typing a password sign-in still works while it waits
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeVisible();
  await expect(page.getByLabel("Password", { exact: true })).toBeVisible();
});

test("the keyboard can do everything on the sign-in page", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible(); // the screen is drawn
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Tab"); // the sign-in page has no top bar: the passkey button, then the form, come right after the skip link
  await expect(page.getByRole("button", { name: "Sign in with a passkey" })).toBeFocused();
  await page.keyboard.press("Tab");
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
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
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
  await page.getByRole("link", { name: "Security", exact: true }).click(); // a chapter of the side panel...
  await page.getByRole("link", { name: "Devices" }).click(); // ...and a tab inside it
  await expect(page.getByRole("cell", { name: /this device/ })).toBeVisible(); // the 401 was answered with a refresh and a retry
  expect(hits).toBe(2);

  await page.unroute("**/auth/sessions");
  await page.route("**/auth/sessions", (route) => route.fulfill({ status: 401, json: { error: { code: "token_expired" } } }));
  await page.route("**/auth/refresh", (route) => route.fulfill({ status: 401, json: { error: { code: "invalid_token" } } }));
  await page.getByRole("link", { name: "Overview" }).click();
  await page.getByRole("link", { name: "Security", exact: true }).click();
  await page.getByRole("link", { name: "Devices" }).click();
  await expect(page).toHaveURL(/\/login\?next=/); // no stale signed-in screen
});

/** The step-up dialog, answered with the password only (no second step is set up yet). */
async function confirmWithPassword(page: Page) {
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password", { exact: true }).fill(PASSWORD);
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
  if (await dialogAppears(page, 1500)) await confirmWithPassword(page); // no dialog: no confirmation was needed
  const file = await download;
  expect(file.suggestedFilename()).toBe("audit.csv");
});

test("two-step verification: set up an authenticator app, then sign in with a code", async ({ page }) => {
  const csp = await watchCsp(page);
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  await page.goto("/account/two-step");
  await page.getByRole("button", { name: "Set up an authenticator app" }).click();
  if (await dialogAppears(page, 1500)) await confirmWithPassword(page); // no dialog: no confirmation was needed
  const qr = page.getByRole("img", { name: /QR code/ });
  await expect(qr).toBeVisible();
  expect(await qr.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true); // it is really drawn, not a broken picture
  const totpSecret = (await page.locator("#totp-secret").innerText()).trim();
  expect(totpSecret).toMatch(/^[A-Z2-7]{16,}$/);
  await page.getByLabel("Code from the app").fill(totp(totpSecret));
  await page.getByRole("button", { name: "Turn it on" }).click();
  await expect(page.getByText(/recovery codes now/i)).toBeVisible();
  const codes = (await page.locator("ul.mono li").allInnerTexts()).map((c) => c.trim());
  expect(codes).toHaveLength(10);
  saveState({ recovery: codes });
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
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.getByLabel("Code").fill(nextRecovery());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page).toHaveURL(/\/account$/);

  await page.goto("/account/two-step");
  await page.getByLabel("Name for the new passkey or key").fill("Test key");
  await page.getByRole("button", { name: "Add a security key" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible(); // adding a key needs a fresh confirmation
  await dialog.getByLabel("Password", { exact: true }).fill(PASSWORD);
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
  const inviteLink = (await link.innerText()).trim();
  expect(csp).toEqual([]);

  const guest = await browser.newContext();
  const gp = await guest.newPage();
  await gp.goto(inviteLink.replace(/^https?:\/\/[^/]+/, ""));
  await gp.getByLabel("Email").fill("ann@example.com");
  await gp.getByLabel("Your name").fill("Ann Lee");
  await gp.getByLabel("Password", { exact: true }).fill(PASSWORD);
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
  await confirmIfAsked(page); // disabling a person asks the administrator to confirm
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
/** Only the wait is allowed to time out (TEST-005): the steps after it must fail loudly. */
async function dialogAppears(page: Page, timeout: number): Promise<boolean> {
  return page.getByRole("dialog").waitFor({ state: "visible", timeout }).then(() => true, () => false);
}

async function confirmIfAsked(page: Page) {
  const dialog = page.getByRole("dialog");
  if (!(await dialogAppears(page, 2500))) return;
  await dialog.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await dialog.getByLabel(/Authenticator or recovery code/).fill(nextRecovery());
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(dialog).toBeHidden();
}

test("the settings screens: email, single sign-on, shared login, log delivery, password sign-in, health", async ({ page, browser }) => {
  const csp = await watchCsp(page);
  await adminSignIn(page);
  await refillRecoveryIfLow(page, 8); // single-use codes run out over a long suite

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
  await page.getByLabel(/Only these email domains/).fill("company.example");
  await page.getByLabel(/Create an account the first time/).check();
  await page.getByRole("button", { name: "Add provider" }).click();
  await expect(page.getByText(/Register the two addresses/)).toBeVisible();
  await expect(page.getByText("/auth/sso/company/callback")).toBeVisible();
  await expect(page.getByText("creates accounts")).toBeVisible(); // the card says so, and it can be turned off
  await page.getByRole("button", { name: "Stop creating accounts" }).click();
  await expect(page.getByRole("button", { name: "Create accounts on first sign-in" })).toBeVisible();
  await expect(page.getByText("creates accounts")).toHaveCount(0);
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
  await page.getByRole("button", { name: "Add app" }).click();
  const first = await page.locator(".msg.ok .secret").innerText();
  expect(first.length).toBeGreaterThan(30);
  await page.getByRole("button", { name: "New secret" }).click();
  await expect(page.locator(".msg.ok .secret")).not.toHaveText(first);

  // this app's own choices: nothing is global unless the app follows the instance
  await page.getByRole("link", { name: "Open" }).click();
  await page.getByRole("navigation", { name: /sections/ }).getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Settings" })).toBeVisible();
  await expect(page.locator(".scope")).toContainText("QAuth administrators"); // who this page is for
  const card = (title: string) => page.locator(".card", { has: page.getByRole("heading", { name: title }) });
  // a new app starts from the defaults for new apps, copied: two-step is not required
  await expect(card("Two-step verification (2FA)").getByRole("radio", { name: /Not required for this app/ })).toBeChecked();
  await card("Two-step verification (2FA)").getByRole("radio", { name: /Required for this app/ }).check();
  await card("Two-step verification (2FA)").getByRole("button", { name: "Save" }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("Two-step verification choice saved.")).toBeVisible();
  // single sign-on signs in QAuth's own people only, so an app has no choice to make about it (under "More options")
  await page.getByText("More options").click();
  await expect(card("Single sign-on").getByText(/sign in QAuth's own people only/)).toBeVisible();
  await expect(card("Single sign-on").getByRole("radio")).toHaveCount(0);
  await page.getByRole("navigation", { name: "Settings pages" }).getByRole("link", { name: "Email" }).click();
  await card("Email").getByRole("radio", { name: /No email for this app/ }).check();
  await card("Email").getByRole("button", { name: "Save email choice" }).click();
  await expect(page.getByText("Email choice saved.")).toBeVisible();
  await page.reload();
  await expect(card("Email").getByRole("radio", { name: /No email for this app/ })).toBeChecked();
  await page.getByRole("navigation", { name: "Settings pages" }).getByRole("link", { name: "Sign-in" }).click();
  await expect(card("Two-step verification (2FA)").getByRole("radio", { name: /Required for this app/ })).toBeChecked();
  await page.goto("/admin/settings/shared-login");
  await page.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete app" }).click(); // asks first
  await expect(page.getByText("None yet.")).toBeVisible();

  // log delivery
  await page.goto("/admin/settings/audit-webhook");
  await page.getByLabel("Address").fill("https://logs.example.test/qauth");
  await page.locator("#wh-secret").fill("a-long-random-signing-secret");
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText(/Sending to https:\/\/logs\.example\.test\/qauth/)).toBeVisible();
  await page.getByRole("button", { name: "Remove" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click(); // asks first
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
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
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
  await anon.getByLabel("Password", { exact: true }).fill("A-long-unusual-passphrase-42!");
  await anon.getByRole("button", { name: "Create account" }).click();
  await expect(anon.getByRole("alert")).toContainText(/certain email domains/);
  await anon.getByLabel("Email").fill("visitor@example.org");
  await anon.getByRole("button", { name: "Create account" }).click();
  await expect(anon).toHaveURL(/\/login\?notice=registered/);
  await anon.getByLabel("Email").fill("visitor@example.org");
  await anon.getByLabel("Password", { exact: true }).fill("A-long-unusual-passphrase-42!");
  await anon.getByRole("button", { name: "Sign in", exact: true }).click();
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

  // ---- apps: each has its own people, and QAuth's administrators cannot see them ----
  for (const name of ["Shop", "Docs"]) {
    await page.goto("/admin/settings/shared-login");
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.locator("#oc-uris").fill(`https://${name.toLowerCase()}.example.test/callback`);
    await page.getByRole("button", { name: "Add app" }).click();
    await confirmIfAsked(page);
    await expect(page.locator(".msg.ok .secret")).toBeVisible();
  }

  // QAuth's administrator can set an app up, but its people are not theirs to see
  await page.goto("/admin/settings/shared-login");
  await expect(page.getByText("Its own people").first()).toBeVisible(); // each app has a pool of its own
  await page.getByRole("link", { name: "Open" }).nth(1).click(); // Shop (Docs is listed first)
  const shopPath = new URL(page.url()).pathname;
  const shopId = shopPath.split("/").pop()!;
  const sections = page.getByRole("navigation", { name: /sections/ });
  await expect(sections.getByRole("link", { name: "People", exact: true })).toHaveCount(0);
  await expect(sections.getByRole("link", { name: "My two-step", exact: true })).toHaveCount(0);
  await expect(sections.getByRole("link", { name: "Connection", exact: true })).toBeVisible();
  await page.goto(`${shopPath}/people`);
  await expect(page.getByText(/QAuth's administrators cannot see/)).toBeVisible();
  await page.goto(`${shopPath}/connection`);
  await expect(page.getByText(/This app has its own people/)).toBeVisible();
  await expect(page.getByText("0 people")).toBeVisible();
  await expect(page.getByText("Key set (JWKS)")).toBeVisible(); // its own issuer and key set
  expect(await axeProblems(page), "connection").toEqual([]);

  // an empty pool has nobody to run it: invite its first administrator (a link, shown once)
  await page.locator("#fa-email").fill("boss@shop.example.org");
  await page.getByRole("button", { name: "Invite", exact: true }).click();
  await confirmIfAsked(page);
  const bossLink = page.locator(".msg.ok .secret");
  await expect(bossLink).toContainText("/register?invite=");
  const bossPath = (await bossLink.innerText()).trim().replace(/^https?:\/\/[^/]+/, "");

  // the first administrator registers and signs in at QAuth, among Shop's people
  const bossCtx = await browser.newContext();
  const bp = await bossCtx.newPage();
  await bp.goto(bossPath);
  await bp.getByLabel("Email").fill("boss@shop.example.org");
  await bp.getByLabel("Your name").fill("Boss");
  await bp.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await bp.getByRole("button", { name: "Create account" }).click();
  await expect(bp).toHaveURL(/\/login\?notice=registered&client_id=/); // sent on to Shop's sign-in
  await expect(bp.getByText(/account is ready/i)).toBeVisible();
  await bp.getByLabel("Email").fill("boss@shop.example.org");
  await bp.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await bp.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(bp).toHaveURL(/\/account$/);
  await bp.getByRole("button", { name: /QAuth/ }).first().click(); // the switcher
  await expect(bp.locator(".menu").getByRole("link", { name: "Docs" })).toHaveCount(0); // only her own pool's app
  await bp.locator(".menu").getByRole("link", { name: "Shop" }).click();
  await expect(bp.getByRole("link", { name: "People" })).toBeVisible(); // she runs this app
  await bp.goto("/admin"); // but not QAuth
  await expect(bp.getByText(/only administrators/i)).toBeVisible();

  // the same address in another pool is another person: an enabled account of QAuth (the administrator,
  // TEST-300: Ann was disabled earlier, which alone would refuse her) cannot sign in to Shop
  const stranger = await browser.newContext();
  const sp = await stranger.newPage();
  await signInAt(sp, ADMIN, shopId);
  await expect(sp.getByRole("alert")).toBeVisible();
  await expect(sp).toHaveURL(/\/login/);
  await stranger.close();

  // the first administrator invites a member of Shop, who sets up an authenticator that belongs to Shop alone
  await bp.goto(`${shopPath}/invitations`);
  await bp.getByRole("button", { name: "Create invitation" }).click();
  if (await dialogAppears(bp, 2500)) await confirmWithPassword(bp); // no dialog: no confirmation was needed
  const danaLink = bp.locator(".msg.ok .secret");
  await expect(danaLink).toContainText("/register?invite=");
  const danaPath = (await danaLink.innerText()).trim().replace(/^https?:\/\/[^/]+/, "");
  const danaCtx = await browser.newContext();
  const dp = await danaCtx.newPage();
  await dp.goto(danaPath);
  await dp.getByLabel("Email").fill("dana@shop.example.org");
  await dp.getByLabel("Your name").fill("Dana");
  await dp.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await dp.getByRole("button", { name: "Create account" }).click();
  await expect(dp).toHaveURL(/\/login\?notice=registered&client_id=/);
  await dp.getByLabel("Email").fill("dana@shop.example.org");
  await dp.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await dp.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(dp).toHaveURL(/\/account$/);
  await dp.getByRole("button", { name: /QAuth/ }).first().click();
  await dp.locator(".menu").getByRole("link", { name: "Shop" }).click();
  await expect(dp.getByRole("heading", { level: 1, name: /Overview/ })).toBeVisible();
  await expect(dp.getByRole("link", { name: "People" })).toHaveCount(0); // a member, not an administrator here
  await dp.getByRole("link", { name: "My two-step" }).click();
  const shop = dp.locator(".card", { has: dp.getByRole("heading", { name: "Shop", exact: true }) });
  await shop.getByRole("button", { name: "Set up for Shop" }).click();
  if (await dialogAppears(dp, 1500)) await confirmWithPassword(dp); // setting up asks the member to confirm
  const qr = shop.getByRole("img", { name: /QR code for Shop/ });
  await expect(qr).toBeVisible();
  expect(await qr.evaluate((img: HTMLImageElement) => img.complete && img.naturalWidth > 0)).toBe(true);
  const secret = (await shop.locator(".secret").innerText()).trim();
  await shop.getByLabel("Code from the app").fill(totp(secret));
  await shop.getByRole("button", { name: "Turn it on" }).click();
  await expect(shop.getByText("Save these recovery codes now")).toBeVisible();

  // the first administrator sees it, and can reset it
  await bp.goto(`${shopPath}/people`);
  await expect(bp.getByRole("row", { name: /dana@shop.example.org/ })).toContainText("on");
  await bp.getByRole("button", { name: "Reset two-step" }).click();
  if (await dialogAppears(bp, 2500)) await confirmWithPassword(bp); // no dialog: no confirmation was needed
  await expect(bp.getByText(/authenticator for this app was cleared/)).toBeVisible();

  // every page of the project area, for the pool's own administrator
  for (const name of ["Overview", "My two-step", "People", "Invitations", "Settings", "Activity", "Reports", "Connection"]) {
    await bp.getByRole("navigation", { name: /sections/ }).getByRole("link", { name, exact: true }).click();
    await expect(bp.getByRole("heading", { level: 1 })).toBeVisible();
    await expect(bp.getByRole("navigation", { name: /sections/ }).getByRole("link", { name, exact: true })).toHaveAttribute("aria-current", "page");
    expect(await axeProblems(bp), name).toEqual([]);
  }

  // a lost password: QAuth's administrator resets the app's own administrator without seeing anyone (SEC-142:
  // never someone else's while the app has an administrator), and it is on the record
  await page.goto(`${shopPath}/connection`);
  await page.locator("#rp-email").fill("dana@shop.example.org");
  await page.getByRole("button", { name: "Reset password" }).click();
  await confirmIfAsked(page);
  await expect(page.getByRole("alert")).toBeVisible(); // Dana is a member: that is her app administrator's to do
  await page.locator("#rp-email").fill("boss@shop.example.org");
  await page.getByRole("button", { name: "Reset password" }).click();
  await confirmIfAsked(page);
  const temporary = (await page.locator(".msg.ok .secret").innerText()).trim();
  const bossAgain = await browser.newContext();
  const ba = await bossAgain.newPage();
  await signInAt(ba, "boss@shop.example.org", shopId, temporary);
  await expect(ba).toHaveURL(/\/account\/security\?notice=password/); // she must choose her own at once
  await bossAgain.close();
  await page.goto("/admin/audit");
  await expect(page.getByText(ADMIN).first()).toBeVisible();
  await expect(page.getByText("boss@shop.example.org")).toHaveCount(0); // QAuth's log is about QAuth's people
  await expect(page.getByText("dana@shop.example.org")).toHaveCount(0);
  await bossCtx.close();
  await danaCtx.close();

  // clean up both projects
  await page.goto("/admin/settings/shared-login");
  for (let i = 0; i < 2; i++) {
    await page.getByRole("button", { name: "Delete" }).first().click();
    await page.getByRole("dialog").getByRole("button", { name: "Delete app" }).click(); // asks first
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
  await refillRecoveryIfLow(page, 6);

  // a custom role from the permission picker
  await page.goto("/admin/roles");
  await page.getByRole("button", { name: "Create a role" }).click();
  await page.getByLabel("Name", { exact: true }).fill("auditor");
  await page.getByLabel("Description").fill("Reads the security log");
  await page.locator('input.perm[value="qauth.audit.read"]').check();
  await page.getByRole("button", { name: "Save role" }).click();
  await confirmIfAsked(page);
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
  await page.getByRole("dialog").getByRole("button", { name: "Remove" }).click(); // asks first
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
  await page.getByRole("link", { name: "Security", exact: true }).click(); // in-app: an impersonated session cannot survive a reload
  // TEST-301: the right current password is typed, so only the impersonation can be the reason it is refused
  await page.getByLabel("Current password").fill(PASSWORD);
  await page.getByLabel("New password", { exact: true }).fill("Another-long-passphrase-3!");
  const refused = page.waitForResponse((r) => r.url().endsWith("/auth/change-password"));
  await page.getByRole("button", { name: "Change password" }).click();
  const answer = await refused;
  expect(answer.status()).toBe(403);
  expect((await answer.json()).error.code).toBe("not_while_impersonating");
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

/** Single-use recovery codes run out: make ten new ones when few are left. */
async function refillRecoveryIfLow(page: Page, atLeast = 5) {
  if (loadState().recovery.length >= atLeast) return;
  await page.goto("/account/two-step");
  await page.getByRole("button", { name: "New recovery codes" }).click();
  await page.locator("#rc-code").fill(nextRecovery());
  await page.getByRole("button", { name: "Make new recovery codes" }).click();
  await expect(page.getByText(/recovery codes now/i)).toBeVisible();
  const fresh = (await page.locator("ul.mono li").allInnerTexts()).map((c) => c.trim());
  expect(fresh).toHaveLength(10);
  saveState({ recovery: fresh });
  await page.goto("/account"); // back where the caller was
}

test("QAuth's own password rules are changed on the settings page and reset to the server settings", async ({ page }) => {
  const csp = await watchCsp(page);
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  const rules = async () => (await (await page.request.get("/auth/config")).json()).password_rules;
  await page.goto("/admin/settings/password-rules");
  await expect(page.getByRole("heading", { name: "Password rules for QAuth" })).toBeVisible();
  await expect(page.getByText("From the server settings (.env)")).toBeVisible();
  expect(await axeProblems(page), "password rules").toEqual([]);
  await page.getByLabel("Minimum length").fill("14");
  await page.getByLabel("A symbol").uncheck();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await confirmIfAsked(page);
  await expect(page.getByText(/Password rules saved/)).toBeVisible();
  await expect(page.getByText("Changed here")).toBeVisible();
  expect(await rules()).toMatchObject({ min_length: 14, symbol: false, capital: true });
  await page.getByRole("button", { name: "Reset to the server settings" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Reset", exact: true }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("Back to the server settings.")).toBeVisible();
  await expect(page.getByText("From the server settings (.env)")).toBeVisible();
  expect(await rules()).toMatchObject({ min_length: 12, symbol: true });
  expect(csp).toEqual([]);
});

test("a group shares its people between apps, and an app moves only while its pool is empty", async ({ page }) => {
  const csp = await watchCsp(page);
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  // groups stay out of sight until one exists; an app starts with its own people and offers to make a group
  await page.getByRole("link", { name: "Apps and groups" }).click(); // a chapter of the side panel
  await expect(page.getByRole("navigation", { name: /pages/ }).getByRole("link", { name: "Groups", exact: true })).toHaveCount(0);
  await expect(page.getByText(/Share people with other apps\?/)).toBeVisible();
  await page.getByRole("link", { name: "Create a group" }).first().click();
  await expect(page).toHaveURL(/\/admin\/settings\/groups$/);
  await expect(page.getByText("No groups. Every app has its own people.")).toBeVisible();
  expect(await axeProblems(page), "groups").toEqual([]);
  // the field and its button line up on one row
  const field = page.locator("#rg-name");
  const button = page.getByRole("button", { name: "Create group" });
  const f = (await field.boundingBox())!;
  const b = (await button.boundingBox())!;
  expect(Math.abs(f.y + f.height - (b.y + b.height))).toBeLessThanOrEqual(2);
  await field.fill("Suite");
  await button.click();
  await confirmIfAsked(page);
  await expect(page.getByText(/0 people · no apps yet/)).toBeVisible();
  await expect(page.getByRole("navigation", { name: /pages/ }).getByRole("link", { name: "Groups", exact: true })).toBeVisible(); // now there is one

  await page.goto("/admin/settings/shared-login");
  for (const name of ["Alpha", "Beta"]) {
    await page.getByLabel("Name", { exact: true }).fill(name);
    await page.locator("#oc-uris").fill(`https://${name.toLowerCase()}.example.test/callback`);
    await page.locator("#oc-realm").selectOption({ index: 1 }); // the group
    await page.getByRole("button", { name: "Add app" }).click();
    await confirmIfAsked(page);
    await expect(page.locator(".msg.ok .secret")).toBeVisible();
  }
  const apps = page.locator(".card", { has: page.getByRole("heading", { name: "Apps that sign in here" }) });
  await expect(apps.getByText("Group: Suite")).toHaveCount(2);
  await page.goto("/admin/settings/groups");
  await expect(page.getByText(/0 people · Alpha, Beta/)).toBeVisible();

  // a group has one page for everything it decides; its apps show a short summary with a link to it
  await page.getByRole("link", { name: "Open", exact: true }).first().click();
  await expect(page).toHaveURL(/\/p\/[^/]+\/group$/);
  await expect(page.getByRole("heading", { level: 1, name: "Group" })).toBeVisible();
  await expect(page.locator(".scope")).toContainText("QAuth administrators");
  await expect(page.getByRole("heading", { name: "Suite", exact: true })).toBeVisible();
  await expect(page.getByText(/share one sign-in across 2 apps/)).toBeVisible();
  expect(await axeProblems(page), "group page").toEqual([]);
  await page.getByRole("link", { name: "Open", exact: true }).first().click(); // one of its apps
  await page.getByRole("navigation", { name: /sections/ }).getByRole("link", { name: "Settings", exact: true }).click();
  await expect(page.getByText(/Set by the group “Suite”/)).toBeVisible();
  await expect(page.getByRole("link", { name: "Change it on the group's page" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Group", exact: true })).toBeVisible(); // in the app's side panel too
  expect(await axeProblems(page), "app settings in a group").toEqual([]);
  await page.getByRole("link", { name: "People", exact: true }).first().click();
  await page.goto("/admin/settings/shared-login");

  // Alpha shares its people with the group, and can leave while the group has nobody
  await page.goto("/admin/settings/shared-login");
  await apps.locator(".app-item", { hasText: "Alpha" }).getByRole("link", { name: "Open" }).click();
  const alphaId = new URL(page.url()).pathname.split("/").pop()!;
  await page.goto(`/p/${alphaId}/connection`);
  await expect(page.getByText(/shares its people with the group/)).toBeVisible();
  await expect(page.locator("#mv-realm")).toBeEnabled();
  await page.locator("#mv-realm").selectOption("");
  await page.getByRole("button", { name: "Move", exact: true }).click();
  await confirmIfAsked(page);
  await expect(page.getByText(/This app has its own people/)).toBeVisible();
  await page.goto("/admin/settings/groups");
  await expect(page.getByText(/0 people · Beta/)).toBeVisible(); // the group now holds Beta only

  // clean up: the apps, then the empty group
  await page.goto("/admin/settings/shared-login");
  for (const name of ["Alpha", "Beta"]) {
    await apps.locator(".app-item", { hasText: name }).getByRole("button", { name: "Delete" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Delete app" }).click();
    await confirmIfAsked(page);
    await expect(apps.locator(".app-item", { hasText: name })).toHaveCount(0);
  }
  await page.goto("/admin/settings/groups");
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete group" }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("No groups. Every app has its own people.")).toBeVisible();
  expect(csp).toEqual([]);
});

test("the side panel has a few chapters, and the pages of a chapter are tabs", async ({ page }) => {
  const csp = await watchCsp(page);
  await adminSignIn(page);
  const side = page.getByRole("navigation", { name: "Sections" });
  expect(await side.getByRole("link").count()).toBeLessThanOrEqual(9); // chapters, not every page
  for (const name of ["Overview", "Security", "Activity and data", "People", "Sign-in policy", "Apps and groups", "Reports and logs", "System"]) {
    await expect(side.getByRole("link", { name, exact: true })).toBeVisible();
  }
  // one chapter, several pages: the sidebar marks the chapter, the tab bar marks the page
  await side.getByRole("link", { name: "Sign-in policy", exact: true }).click();
  const tabs = page.getByRole("navigation", { name: "Sign-in policy pages" });
  await expect(tabs.getByRole("link")).toHaveText(["Registration", "Password rules", "Password sign-in", "Single sign-on"]);
  await expect(tabs.getByRole("link", { name: "Registration" })).toHaveAttribute("aria-current", "page");
  for (const [tab, url] of [["Password rules", /password-rules$/], ["Password sign-in", /sign-in$/], ["Single sign-on", /sso$/]] as const) {
    await tabs.getByRole("link", { name: tab }).click();
    await expect(page).toHaveURL(url);
    await expect(tabs.getByRole("link", { name: tab })).toHaveAttribute("aria-current", "page");
    await expect(side.getByRole("link", { name: "Sign-in policy", exact: true })).toHaveAttribute("aria-current", "page");
  }
  // a person's page still belongs to People
  await side.getByRole("link", { name: "People", exact: true }).click();
  await page.locator('a[href^="/admin/users/"]').first().click();
  await expect(side.getByRole("link", { name: "People", exact: true })).toHaveAttribute("aria-current", "page");
  expect(await axeProblems(page), "tabs").toEqual([]);
  expect(csp).toEqual([]);
});

test("many people are invited at once from a pasted list, and the odd rows are explained", async ({ page }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page, 6);
  await page.goto("/admin/invitations");
  const card = page.locator(".card", { has: page.getByRole("heading", { name: "Invite many people" }) });
  await card.getByLabel("Addresses or CSV").fill("email\nbulk1@example.com\nbulk2@example.com\nbulk1@example.com\nnot-an-address\n");
  await card.getByRole("button", { name: "Invite them" }).click();
  await confirmIfAsked(page);
  await expect(card.getByText("2 invited, 1 skipped, 1 could not be invited.")).toBeVisible();
  await expect(card.getByText("listed twice")).toBeVisible();
  await expect(card.getByText("not a valid address")).toBeVisible();
  const download = page.waitForEvent("download");
  await card.getByRole("button", { name: "Download the links (CSV)" }).click();
  expect((await download).suggestedFilename()).toBe("invitation-links.csv");
  await expect(page.getByRole("cell", { name: "bulk2@example.com" })).toHaveCount(1); // now in the list of invitations (only invited rows are not in the result table)
  expect(await axeProblems(page), "invite many").toEqual([]);
});

test("directory sync: a key is made and shown once, a directory can use it, and revoking stops it", async ({ page, request }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page, 6);
  await page.goto("/admin/settings/sso");
  const card = page.locator(".card", { has: page.getByRole("heading", { name: "Directory sync (SCIM)" }) });
  await card.getByLabel("Name for a new key").fill("Entra");
  await card.getByRole("button", { name: "Create a key" }).click();
  await confirmIfAsked(page);
  const url = await card.locator(".msg.ok .secret").first().innerText();
  const token = await card.locator(".msg.ok .secret").nth(1).innerText();
  expect(url).toMatch(/\/auth\/scim\/v2$/);
  expect(token).toMatch(/^qs_/);
  expect(await axeProblems(page), "directory sync").toEqual([]);

  const api = (path: string) => new URL(path, page.url()).toString().replace(/^(https?:\/\/[^/]+).*/, "$1") + "/auth/scim/v2" + path;
  const headers = { Authorization: `Bearer ${token}` };
  const made = await request.post(api("/Users"), { headers, data: { userName: "scim-person@example.com", displayName: "Scim Person" } });
  expect(made.status()).toBe(201);
  expect((await request.get(api("/Users"), { headers: { Authorization: "Bearer qs_wrong" } })).status()).toBe(401);

  await card.getByRole("button", { name: "Revoke" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Revoke" }).click();
  await confirmIfAsked(page);
  await expect(card.getByText("No keys yet.")).toBeVisible();
  expect((await request.get(api("/Users"), { headers })).status()).toBe(401);
});

test("what a sign-in from somewhere new leads to is chosen on the sign-in settings", async ({ page }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page, 6);
  await page.goto("/admin/settings/sign-in");
  const card = page.locator(".card", { has: page.getByRole("heading", { name: "Sign-ins from somewhere new" }) });
  await expect(card.getByRole("radio", { name: /Tell the person/ })).toBeChecked(); // the default
  await card.getByRole("radio", { name: /Do nothing/ }).check();
  await card.getByRole("button", { name: "Save" }).click();
  await confirmIfAsked(page);
  await expect(card.getByText("Saved.")).toBeVisible();
  await expect(card.getByRole("radio", { name: /Do nothing/ })).toBeChecked();
  await card.getByRole("radio", { name: /Ask for a code/ }).check(); // codes travel by email, which is not set up here
  await card.getByRole("button", { name: "Save" }).click();
  await confirmIfAsked(page);
  await expect(page.getByRole("alert")).toBeVisible();
  await card.getByRole("radio", { name: /Tell the person/ }).check();
  await card.getByRole("button", { name: "Save" }).click();
  await confirmIfAsked(page);
  await expect(card.getByText("Saved.")).toBeVisible();
  expect(await axeProblems(page), "risk").toEqual([]);
});

test("signing keys: one key signs, rotating makes a new one, and the automatic schedule is saved", async ({ page }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page, 6);
  await page.goto("/admin/settings/keys");
  const card = page.locator(".card", { has: page.getByRole("heading", { name: "Signing keys" }) });
  const active = card.locator("tbody tr", { has: page.locator(".badge.ok") });
  await expect(active).toHaveCount(1);
  const kidBefore = await active.locator("td").first().innerText();
  const countBefore = await card.locator("tbody tr").count();
  const jwksBefore = (await (await page.request.get("/auth/jwks")).json()).keys.map((k: { kid: string }) => k.kid);
  expect(jwksBefore).toContain(kidBefore);
  expect(await axeProblems(page), "signing keys").toEqual([]);

  await card.getByRole("button", { name: "Rotate now" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Rotate now" }).click(); // "Rotate the signing key now?"
  await confirmIfAsked(page);
  await expect(page.getByText("A new signing key is in use.")).toBeVisible();
  await expect(active).toHaveCount(1);
  expect(await active.locator("td").first().innerText()).not.toBe(kidBefore);
  expect(await card.locator("tbody tr").count()).toBe(countBefore + 1); // the old key stays published for a while
  const jwksAfter = (await (await page.request.get("/auth/jwks")).json()).keys.map((k: { kid: string }) => k.kid);
  expect(jwksAfter).toContain(kidBefore); // old key still verifies tokens already issued

  await card.getByLabel("Rotate by itself").selectOption("90");
  await card.getByRole("button", { name: "Save" }).click();
  await confirmIfAsked(page);
  await expect(page.getByText("Saved.")).toBeVisible();
  await expect(card.getByText(/Rotates by itself every 90 days/)).toBeVisible();
});

/** The administrator (signed in on `page`) makes a one-use invitation; a visitor registers with it and signs in. */
async function invitedPerson(page: Page, browser: Browser, email: string, name: string) {
  await page.goto("/admin/invitations");
  await page.getByRole("button", { name: "Create invitation" }).click();
  const link = page.locator(".secret").first();
  await expect(link).toContainText("/register?invite=");
  const path = (await link.innerText()).trim().replace(/^https?:\/\/[^/]+/, "");
  const ctx = await browser.newContext();
  const gp = await ctx.newPage();
  await gp.goto(path);
  await gp.getByLabel("Email").fill(email);
  await gp.getByLabel("Your name").fill(name);
  await gp.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await gp.getByRole("button", { name: "Create account" }).click();
  await expect(gp.getByText(/account is ready/i)).toBeVisible();
  await signIn(gp, email);
  await expect(gp).toHaveURL(/\/account$/);
  return { ctx, gp };
}

/** A person without two-step verification confirms with the password, if the page asks. */
async function confirmAs(page: Page, password: string) {
  if (!(await dialogAppears(page, 2000))) return;
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password", { exact: true }).fill(password);
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(dialog).toBeHidden();
}

const pwned = (page: Page) => page.evaluate(() => (window as unknown as { __pwned?: number }).__pwned);

test("names from people are shown as text, never as markup", async ({ page, browser }) => {
  // TEST-009: a name that is a script and an image with an event handler
  const HOSTILE = '<img src=x onerror="window.__pwned=1"> <script>window.__pwned=2</script>';
  const csp = await watchCsp(page);
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  const { ctx, gp } = await invitedPerson(page, browser, "markup@example.com", HOSTILE);
  await expect(gp.getByText(HOSTILE).first()).toBeVisible(); // the characters themselves are on the page
  expect(await pwned(gp)).toBeUndefined();
  expect(await gp.locator('img[src="x"]').count()).toBe(0);
  await page.goto("/admin");
  await page.getByLabel("Search").fill("markup");
  await page.getByRole("button", { name: "Search" }).click();
  const row = page.getByRole("row", { name: /markup@example.com/ });
  await expect(row.getByText(HOSTILE)).toBeVisible(); // the administrator's list shows them the same way
  expect(await pwned(page)).toBeUndefined();
  expect(await page.locator('img[src="x"]').count()).toBe(0);
  await ctx.close();
  expect(csp).toEqual([]);
});

test("a person uses the account pages: password, API token, data download, delete; a temporary password must be replaced", async ({ page, browser }) => {
  // TEST-008 (the links in emails need a mail server, which the suite does not have)
  const NEW = "Another-long-passphrase-7";
  const LAST = "Yet-another-long-passphrase-3";
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  const { ctx, gp } = await invitedPerson(page, browser, "eli@example.com", "Eli Park");

  await gp.goto("/account/security");
  await gp.getByLabel("Current password").fill(PASSWORD);
  await gp.getByLabel("New password").first().fill(NEW);
  await gp.getByRole("button", { name: "Change password" }).click();
  await confirmAs(gp, PASSWORD);
  await expect(gp.getByText(/password was changed/i)).toBeVisible();

  await gp.goto("/account/tokens");
  await gp.getByLabel("Name").fill("CI");
  await gp.getByLabel(/Permissions/).fill("*");
  await gp.getByRole("button", { name: "Create token" }).click();
  await confirmAs(gp, NEW);
  await expect(gp.getByText("Copy this token now")).toBeVisible();
  const row = gp.getByRole("row", { name: /CI/ });
  await expect(row).toBeVisible();
  await row.getByRole("button", { name: "Revoke" }).click();
  await gp.getByRole("dialog").getByRole("button", { name: "Revoke" }).click();
  await expect(gp.getByRole("row", { name: /CI/ })).toHaveCount(0);

  await gp.goto("/account/data");
  const download = gp.waitForEvent("download");
  await gp.getByRole("button", { name: "Download" }).click();
  await confirmAs(gp, NEW);
  expect((await download).suggestedFilename()).toBe("my-data.json");
  await ctx.close();

  // the administrator resets the password; the person must choose their own at once, then deletes the account
  await page.goto("/admin");
  await page.getByLabel("Search").fill("eli@");
  await page.getByRole("button", { name: "Search" }).click();
  await page.getByRole("row", { name: /eli@example.com/ }).getByRole("button", { name: "Reset password" }).click();
  await confirmIfAsked(page);
  const temporary = (await page.locator(".msg.ok .secret").innerText()).trim();
  const again = await browser.newContext();
  const ep = await again.newPage();
  await signIn(ep, "eli@example.com", temporary);
  await expect(ep).toHaveURL(/\/account\/security\?notice=password/);
  await ep.getByLabel("Current password").fill(temporary);
  await ep.getByLabel("New password").first().fill(LAST);
  await ep.getByRole("button", { name: "Change password" }).click();
  await confirmAs(ep, temporary);
  await expect(ep.getByText(/password was changed/i)).toBeVisible();
  await ep.goto("/account/data");
  await ep.getByLabel("Password", { exact: true }).fill(LAST);
  await ep.getByLabel(/I understand/).check();
  await ep.getByRole("button", { name: "Delete my account" }).click();
  await confirmAs(ep, LAST);
  await expect(ep).toHaveURL(/\/login/);
  await signIn(ep, "eli@example.com", LAST);
  await expect(ep.getByRole("alert")).toBeVisible(); // the account is gone
  await again.close();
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

// A failing request is shown where it happened, instead of a blank card, a blank page or a bounce to the form.
test("a security-keys list that fails to load is shown in its card, and the rest of the page stays", async ({ page }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  await page.route("**/auth/webauthn", (route) => route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: { code: "internal_error" } }) }));
  await page.goto("/account/two-step");
  await expect(page.getByRole("heading", { name: "Security keys" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Authenticator app" })).toBeVisible();
  await expect(page.locator(".card", { has: page.getByRole("heading", { name: "Security keys" }) }).getByRole("alert")).toBeVisible();
});

test("a screen that cannot load shows an error instead of a blank page", async ({ page }) => {
  await page.route("**/js/views/account.js*", (route) => route.abort());
  await adminSignIn(page);
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Something went wrong" })).toBeVisible();
});

test("the Activity page loads older events without an error", async ({ page }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  const row = (n: number) => ({ occurred_at: "2026-01-01T10:00:00Z", event: `login.success`, outcome: "success", ip: `10.0.0.${n}` });
  await page.route("**/auth/me/history*", (route) => {
    const older = new URL(route.request().url()).searchParams.has("before_id");
    return route.fulfill({ json: older ? { items: [row(2)], next_before_id: null } : { items: [row(1)], next_before_id: 7 } });
  });
  await page.goto("/account/history");
  await expect(page.getByText("10.0.0.1")).toBeVisible();
  await page.getByRole("button", { name: "Show older" }).click();
  await expect(page.getByText("10.0.0.2")).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("a sign-in whose /me fails says so instead of showing the sign-in form again", async ({ page }) => {
  await page.route("**/auth/me", (route) => route.fulfill({ status: 500, contentType: "application/json", body: JSON.stringify({ error: { code: "internal_error" } }) }));
  await signIn(page, ADMIN);
  await page.getByLabel("Code").fill(nextRecovery());
  await page.getByRole("button", { name: "Verify" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
});

test("the Reports CSV export asks to confirm it is you, then downloads (CLI-304)", async ({ page }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  await page.goto("/admin/reports");
  let hits = 0;
  await page.route("**/auth/admin/reports/export*", (route) => {
    hits++;
    if (hits === 1) return route.fulfill({ status: 403, json: { error: { code: "step_up_required" } } });
    return route.continue();
  });
  await page.getByRole("button", { name: "People", exact: true }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  const download = page.waitForEvent("download");
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await dialog.getByLabel(/Authenticator or recovery code/).fill(nextRecovery());
  await dialog.getByRole("button", { name: "Confirm" }).click();
  expect((await download).suggestedFilename()).toBe("qauth-people.csv");
  await expect(page.getByRole("alert")).toHaveCount(0);
});

test("creating an invitation asks to confirm it is you and then shows the link (CLI-306)", async ({ page }) => {
  await adminSignIn(page);
  await refillRecoveryIfLow(page);
  await page.goto("/admin/invitations");
  let hits = 0;
  await page.route("**/auth/invitations", (route) => {
    if (route.request().method() !== "POST") return route.continue();
    hits++;
    if (hits === 1) return route.fulfill({ status: 403, json: { error: { code: "step_up_required" } } });
    return route.continue();
  });
  await page.getByLabel("Email (optional)").fill("stepup-invite@example.com");
  await page.getByRole("button", { name: "Create invitation" }).click();
  await expect(page.getByRole("dialog")).toBeVisible();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await dialog.getByLabel(/Authenticator or recovery code/).fill(nextRecovery());
  await dialog.getByRole("button", { name: "Confirm" }).click();
  await expect(page.getByText("Send this link. It is shown only once:")).toBeVisible();
  expect(hits).toBe(2);
});

test("the Skip to content link moves focus and does not redraw the screen (CLI-305)", async ({ page }) => {
  await adminSignIn(page);
  await page.goto("/admin/invitations");
  await expect(page.getByLabel("Email (optional)")).toBeVisible();
  await page.getByLabel("Email (optional)").fill("typed@example.com");
  const url = page.url();
  await page.locator("a.skip").focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#page-title")).toBeFocused();
  expect(page.url()).toBe(url); // no #page-title in the address
  await expect(page.getByLabel("Email (optional)")).toHaveValue("typed@example.com");
  // a hash-only change (popstate) is not a new screen either
  await page.evaluate(() => { location.hash = "x"; });
  await page.waitForTimeout(300);
  await expect(page.getByLabel("Email (optional)")).toHaveValue("typed@example.com");
});
