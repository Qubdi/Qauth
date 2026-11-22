// SPDX-License-Identifier: Apache-2.0
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  timeout: 30_000,
  workers: 1, // the tests share one server and one database, in order
  fullyParallel: false,
  retries: 0,
  reporter: [["list"]],
  use: { baseURL: process.env.BASE_URL ?? "http://localhost:8080", trace: "off", locale: "en-GB" },
  projects: [{ name: "chromium", use: { browserName: "chromium" } }],
});
