// SPDX-License-Identifier: Apache-2.0
import { createHmac } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import type { Page } from "@playwright/test";

export const PASSWORD = "Correct-horse-battery-9"; // meets the default rules: 12+ characters, a capital, a number, a symbol
export const SETUP_TOKEN = process.env.SETUP_TOKEN ?? "e2e-setup-token-0123456789abcdef0123";

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s), the same thing an authenticator app computes. */
export function totp(base32: string, atMs = Date.now()): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of base32.replace(/=+$/, "").toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(atMs / 1000 / 30)));
  const mac = createHmac("sha1", key).update(counter).digest();
  const offset = mac[mac.length - 1] & 0xf;
  const code = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return code.toString().padStart(6, "0");
}

/** Collect content-security-policy violations from the page; the tests expect none. */
export async function watchCsp(page: Page): Promise<string[]> {
  const violations: string[] = [];
  page.on("console", (m) => { if (/content security policy/i.test(m.text())) violations.push(m.text()); });
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => console.error(`Content Security Policy violation: ${e.violatedDirective} ${e.blockedURI}`));
  });
  return violations;
}

export async function signIn(page: Page, email: string, password = PASSWORD) {
  await page.goto("/login");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/** Sign in among the people of one app (the sign-in page an app sends people to). */
export async function signInAt(page: Page, email: string, clientId: string, password = PASSWORD) {
  await page.goto(`/login?client_id=${encodeURIComponent(clientId)}`);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

// TEST-310: what the tests hand on to each other (the authenticator's recovery codes) lives in a file, not in
// module variables, so a failed test (Playwright then starts a new worker) does not wipe it for the tests after it.
const STATE_FILE = process.env.E2E_STATE ?? ".e2e-state.json";
export type State = { recovery: string[] };
export function loadState(): State {
  try { return JSON.parse(readFileSync(STATE_FILE, "utf8")) as State; } catch { return { recovery: [] }; }
}
export function saveState(next: Partial<State>) { writeFileSync(STATE_FILE, JSON.stringify({ ...loadState(), ...next })); }
/** The next single-use recovery code of the administrator. */
export function nextRecovery(): string {
  const { recovery } = loadState();
  const code = recovery.shift();
  if (!code) throw new Error("out of recovery codes");
  saveState({ recovery });
  return code;
}

/** Pick an option in a dropdown the way a person does: open it, click the row. `id` is the id of the underlying select. */
export async function pick(page: Page, id: string, choice: { value: string } | { index: number }): Promise<void> {
  await page.locator(`.dd-trigger[data-for="${id}"]`).click();
  const rows = page.locator(`.dd-panel[data-for="${id}"] [role="option"]`);
  await (("value" in choice) ? rows.and(page.locator(`[data-value="${choice.value}"]`)) : rows.nth(choice.index)).click();
}
