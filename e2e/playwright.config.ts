// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  timeout: 30_000,
  workers: 1, // the tests share one server and one database, in order
  fullyParallel: false,
  retries: 0,
  // TEST-007: a failure leaves a trace and an HTML report (scripts/e2e-ui.sh copies them to e2e/)
  reporter: [["list"], ["html", { open: "never" }]],
  use: { baseURL: process.env.BASE_URL ?? "http://localhost:8080", trace: "retain-on-failure", locale: "en-GB" },
  // TEST-010: E2E_BROWSERS=all adds Firefox and WebKit (the Playwright image has all three)
  projects: [
    { name: "chromium", use: { browserName: "chromium" } },
    ...(process.env.E2E_BROWSERS === "all"
      ? [{ name: "firefox", use: { browserName: "firefox" as const } }, { name: "webkit", use: { browserName: "webkit" as const } }]
      : []),
  ],
});
