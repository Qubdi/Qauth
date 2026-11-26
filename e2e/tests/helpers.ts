// SPDX-License-Identifier: Apache-2.0
import { createHmac } from "node:crypto";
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
