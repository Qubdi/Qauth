// SPDX-License-Identifier: Apache-2.0
// Tokens made by the real qauth (Python) library, verified by this package.
// Regenerate with: scripts/gen_ts_fixtures.py (from the repository root).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { createVerifier, TokenError } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
// compiled into build-test/test, the fixtures stay beside the sources
const candidates = [join(here, "fixtures"), join(here, "..", "..", "test", "fixtures")];
const dir = candidates.find((d) => {
  try {
    readFileSync(join(d, "qauth-tokens.json"));
    return true;
  } catch {
    return false;
  }
}) as string;
const fx = JSON.parse(readFileSync(join(dir, "qauth-tokens.json"), "utf8"));

const verifier = createVerifier({
  jwksUrl: "https://qauth.example/auth/jwks",
  issuer: fx.issuer,
  now: () => fx.now * 1000,
  fetch: async () => ({ ok: true, status: 200, json: async () => fx.jwks, text: async () => JSON.stringify(fx.jwks) }) as never,
});

test("accepts an access token issued by the real qauth", async () => {
  const claims = await verifier.verify(fx.access);
  assert.equal(claims.sub, fx.subject);
  assert.equal(claims.typ, "access");
  assert.equal(claims.iss, "qauth");
  assert.ok(claims.sid && claims.jti);
});

test("passes the impersonation claim through", async () => {
  const claims = await verifier.verify(fx.impersonated);
  assert.equal(claims.imp, "00000000-0000-0000-0000-000000000001");
});

test("rejects the MFA ticket (same key, wrong type)", async () => {
  await assert.rejects(verifier.verify(fx.mfa_ticket), (e: unknown) => e instanceof TokenError && e.code === "invalid_token");
});

test("rejects an expired token with its own code", async () => {
  await assert.rejects(verifier.verify(fx.expired), (e: unknown) => e instanceof TokenError && e.code === "token_expired");
});

test("rejects a tampered token", async () => {
  const [h, p, s] = fx.access.split(".");
  const flipped = s.slice(0, -2) + (s.endsWith("AA") ? "BB" : "AA");
  await assert.rejects(verifier.verify(`${h}.${p}.${flipped}`), TokenError);
  const claims = JSON.parse(Buffer.from(p, "base64url").toString());
  claims.sub = "someone-else";
  const forged = Buffer.from(JSON.stringify(claims)).toString("base64url");
  await assert.rejects(verifier.verify(`${h}.${forged}.${s}`), TokenError);
});

test("rejects a token from a different issuer setting", async () => {
  const other = createVerifier({
    jwksUrl: "https://qauth.example/auth/jwks",
    issuer: "not-qauth",
    now: () => fx.now * 1000,
    fetch: async () => ({ ok: true, status: 200, json: async () => fx.jwks, text: async () => JSON.stringify(fx.jwks) }) as never,
  });
  await assert.rejects(other.verify(fx.access), TokenError);
});
