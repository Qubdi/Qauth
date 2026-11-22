// SPDX-License-Identifier: Apache-2.0
import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";
import { PASSWORD, SETUP_TOKEN, signIn, totp, watchCsp } from "./helpers";

test.describe.configure({ mode: "serial" });

const ADMIN = "root@example.com";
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
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations.filter((v) => v.impact === "serious" || v.impact === "critical"), path).toEqual([]);
  }
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/); // sign-in finished
  for (const path of ["/account", "/account/security", "/account/sessions", "/admin", "/admin/invitations", "/admin/audit"]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: /account|administration/i }).first()).toBeVisible();
    await page.waitForLoadState("networkidle");
    const results = await new AxeBuilder({ page }).analyze();
    expect(results.violations.filter((v) => v.impact === "serious" || v.impact === "critical"), path).toEqual([]);
  }
});

test("the keyboard can do everything on the sign-in page", async ({ page }) => {
  await page.goto("/login");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible(); // the screen is drawn
  await page.keyboard.press("Tab");
  await expect(page.getByRole("link", { name: "Skip to content" })).toBeFocused();
  await page.keyboard.press("Tab");
  await page.keyboard.press("Tab");
  await expect(page.getByLabel("Email")).toBeFocused();
  await page.keyboard.type(ADMIN);
  await page.keyboard.press("Tab");
  await page.keyboard.type(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/account$/);
});

test("two-step verification: set up an authenticator app, then sign in with a code", async ({ page }) => {
  const csp = await watchCsp(page);
  await signIn(page, ADMIN);
  await expect(page).toHaveURL(/\/account$/);
  await page.goto("/account/security");
  await page.getByRole("button", { name: "Set up an authenticator app" }).click();
  await expect(page.getByRole("img", { name: /QR code/ })).toBeVisible();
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

  await page.goto("/account/security");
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
