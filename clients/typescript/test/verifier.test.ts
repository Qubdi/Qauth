// SPDX-License-Identifier: Apache-2.0
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { SignJWT } from "jose";
import { TokenError, createVerifier, jwksUrlFor } from "../src/index.js";
import type { Verifier } from "../src/index.js";
import { b64url, makeIssuer, sign, startServer } from "./helpers.js";
import type { Issuer, TestServer } from "./helpers.js";

async function rejects(v: Verifier, token: string, code: "invalid_token" | "token_expired" = "invalid_token") {
  await assert.rejects(
    () => v.verify(token),
    (e: unknown) => {
      assert.ok(e instanceof TokenError);
      assert.equal(e.code, code);
      assert.equal(e.message, "Invalid access token");
      return true;
    },
  );
}

describe("verifier conformance (TOKEN-CONTRACT section 5)", () => {
  let issuer: Issuer;
  let other: Issuer;
  let srv: TestServer;
  const clock = { t: Date.now() };
  const now = () => clock.t;
  const mk = (extra: Record<string, unknown> = {}) =>
    createVerifier({ jwksUrl: srv.jwksUrl, issuer: "qauth", now, ...extra });

  before(async () => {
    issuer = await makeIssuer("k1");
    other = await makeIssuer("k1"); // same kid, different key
    srv = await startServer([issuer.publicJwk]);
  });
  after(() => srv.close());

  it("accepts a freshly issued token", async () => {
    const v = mk();
    const claims = await v.verify(await sign(issuer, now()));
    assert.equal(claims.typ, "access");
    assert.equal(claims.iss, "qauth");
    assert.equal(claims.sub, "0194aaaa-0000-7000-8000-000000000001");
    assert.equal(claims.sid, "sid-1");
    assert.equal(claims.sv, 1);
    assert.ok(claims.jti);
  });

  it("refuses to be created without an issuer", () => {
    for (const bad of [undefined, "", 5]) {
      assert.throws(() => mk({ issuer: bad }), /issuer must be a non-empty string/);
    }
  });

  it("rejects alg=none", async () => {
    const v = mk();
    const nowSec = Math.floor(now() / 1000);
    const token = `${b64url({ alg: "none", kid: "k1" })}.${b64url({ iss: "qauth", sub: "x", typ: "access", iat: nowSec, exp: nowSec + 600 })}.`;
    await rejects(v, token);
  });

  it("rejects HS256 signed with the public key bytes", async () => {
    const v = mk();
    const nowSec = Math.floor(now() / 1000);
    const secret = Buffer.from(issuer.publicJwk.x as string, "base64url");
    const token = await new SignJWT({ typ: "access", sid: "s", sv: 1, jti: "j" })
      .setProtectedHeader({ alg: "HS256", kid: "k1" })
      .setIssuer("qauth").setSubject("x").setIssuedAt(nowSec).setExpirationTime(nowSec + 600)
      .sign(secret);
    await rejects(v, token);
  });

  it("rejects an unknown kid after exactly one refetch", async () => {
    const v = mk();
    await v.verify(await sign(issuer, now())); // primes the cache
    const before = srv.jwksHits();
    await rejects(v, await sign(issuer, now(), { kid: "nope" }));
    assert.equal(srv.jwksHits() - before, 1);
  });

  it("rejects a bad signature", async () => {
    const v = mk();
    await rejects(v, await sign(other, now())); // right kid, wrong key
    const good = await sign(issuer, now());
    const [h, p, s] = good.split(".");
    const tampered = `${h}.${p}.${s!.slice(0, -2)}${s!.endsWith("AA") ? "BB" : "AA"}`;
    await rejects(v, tampered);
  });

  it("rejects the wrong iss", async () => {
    await rejects(mk(), await sign(issuer, now(), { iss: "someone-else" }));
  });

  it("builds the key set address of a pool, or of QAuth itself", () => {
    assert.equal(jwksUrlFor("https://qauth.example"), "https://qauth.example/auth/jwks");
    assert.equal(jwksUrlFor("https://qauth.example/"), "https://qauth.example/auth/jwks");
    assert.equal(
      jwksUrlFor("https://qauth.example", "9b8e81f4-6ae1-4802-a849-10906faa4dbf"),
      "https://qauth.example/auth/jwks/9b8e81f4-6ae1-4802-a849-10906faa4dbf",
    );
  });

  it("returns the pool a token belongs to, and checks it when realmId is set", async () => {
    const pool = "9b8e81f4-6ae1-4802-a849-10906faa4dbf";
    const claims = await mk({ realmId: pool }).verify(await sign(issuer, now(), { rlm: pool }));
    assert.equal(claims.rlm, pool);
    // a token of QAuth's own people has no pool: fine without realmId, refused with it
    assert.equal((await mk().verify(await sign(issuer, now()))).rlm, undefined);
    await rejects(mk({ realmId: pool }), await sign(issuer, now()));
    await rejects(mk({ realmId: pool }), await sign(issuer, now(), { rlm: "another-pool" }));
  });

  it("rejects typ other than access", async () => {
    await rejects(mk(), await sign(issuer, now(), { typ: "mfa" }));
  });

  it("rejects an expired token with code token_expired", async () => {
    const nowSec = Math.floor(now() / 1000);
    await rejects(mk(), await sign(issuer, now(), { iat: nowSec - 700, exp: nowSec - 100 }), "token_expired");
  });

  it("applies leeway to exp and iat", async () => {
    const nowSec = Math.floor(now() / 1000);
    const v = mk();
    await v.verify(await sign(issuer, now(), { iat: nowSec - 700, exp: nowSec - 10 })); // inside 30s leeway
    await v.verify(await sign(issuer, now(), { iat: nowSec + 20, exp: nowSec + 600 })); // inside 30s leeway
  });

  it("rejects a token issued in the future beyond leeway", async () => {
    const nowSec = Math.floor(now() / 1000);
    await rejects(mk(), await sign(issuer, now(), { iat: nowSec + 120, exp: nowSec + 900 }));
  });

  it("rejects a token without iat (section 5, step 5)", async () => {
    await rejects(mk(), await sign(issuer, now(), { noIat: true }));
  });

  it("rejects a token without sub", async () => {
    await rejects(mk(), await sign(issuer, now(), { sub: null }));
  });

  it("rejects garbage and empty input", async () => {
    const v = mk();
    await rejects(v, "");
    await rejects(v, "not-a-jwt");
    await rejects(v, "a.b.c");
  });

  it("follows a key rotation with exactly one extra fetch", async () => {
    const rotated = await makeIssuer("k2");
    const s = await startServer([issuer.publicJwk]);
    try {
      const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", now });
      await v.verify(await sign(issuer, now()));
      assert.equal(s.jwksHits(), 1);
      s.setKeys([issuer.publicJwk, rotated.publicJwk]);
      await v.verify(await sign(rotated, now()));
      assert.equal(s.jwksHits(), 2);
      await v.verify(await sign(rotated, now()));
      await v.verify(await sign(issuer, now()));
      assert.equal(s.jwksHits(), 2);
    } finally {
      await s.close();
    }
  });

  it("does not fetch the key set on every request", async () => {
    const s = await startServer([issuer.publicJwk]);
    try {
      const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", now });
      for (let i = 0; i < 25; i++) await v.verify(await sign(issuer, now()));
      assert.equal(s.jwksHits(), 1);
    } finally {
      await s.close();
    }
  });

  it("shares one fetch between concurrent first requests", async () => {
    const s = await startServer([issuer.publicJwk]);
    try {
      const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", now });
      const tokens = await Promise.all(Array.from({ length: 10 }, () => sign(issuer, now())));
      await Promise.all(tokens.map((t) => v.verify(t)));
      assert.equal(s.jwksHits(), 1);
    } finally {
      await s.close();
    }
  });

  it("refetches after cacheSeconds", async () => {
    const s = await startServer([issuer.publicJwk]);
    const c = { t: Date.now() };
    try {
      const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", cacheSeconds: 600, now: () => c.t });
      await v.verify(await sign(issuer, c.t));
      c.t += 599_000;
      await v.verify(await sign(issuer, c.t));
      assert.equal(s.jwksHits(), 1);
      c.t += 2_000;
      await v.verify(await sign(issuer, c.t));
      assert.equal(s.jwksHits(), 2);
    } finally {
      await s.close();
    }
  });

  it("never caches the key set longer than 600 seconds, whatever cacheSeconds says", async () => {
    const s = await startServer([issuer.publicJwk]);
    const c = { t: Date.now() };
    try {
      const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", cacheSeconds: 86_400, now: () => c.t });
      await v.verify(await sign(issuer, c.t));
      c.t += 601_000;
      await v.verify(await sign(issuer, c.t));
      assert.equal(s.jwksHits(), 2);
    } finally {
      await s.close();
    }
  });

  it("does not serve a stale key set when qauth is unreachable after the cache expired", async () => {
    const s = await startServer([issuer.publicJwk]);
    const c = { t: Date.now() };
    const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", now: () => c.t });
    await v.verify(await sign(issuer, c.t));
    await s.close();
    c.t += 601_000;
    await assert.rejects(
      async () => v.verify(await sign(issuer, c.t)),
      (e: unknown) => (e as Error).name === "KeySetError",
    );
  });

  it("answers an unknown kid with a token error, not an outage error, when the refetch fails", async () => {
    const s = await startServer([issuer.publicJwk]);
    const c = { t: Date.now() };
    const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", now: () => c.t });
    await v.verify(await sign(issuer, c.t)); // primes the cache
    await s.close();
    c.t += 6_000; // the cache is still fresh, and the refetch slot is free
    await rejects(v, await sign(issuer, c.t, { kid: "forged" }));
    await v.verify(await sign(issuer, c.t)); // known keys still work
  });

  it("rate-limits key-set refetches under a flood of unknown-kid tokens", async () => {
    const s = await startServer([issuer.publicJwk]);
    const c = { t: Date.now() };
    try {
      const v = createVerifier({ jwksUrl: s.jwksUrl, issuer: "qauth", now: () => c.t });
      await v.verify(await sign(issuer, c.t)); // 1 fetch
      for (let i = 0; i < 50; i++) await rejects(v, await sign(issuer, c.t, { kid: `bad-${i}` }));
      assert.equal(s.jwksHits(), 2); // one refetch, not fifty
      c.t += 4_000;
      await rejects(v, await sign(issuer, c.t, { kid: "bad-again" }));
      assert.equal(s.jwksHits(), 2);
      c.t += 1_500; // now more than 5s after the refetch
      await rejects(v, await sign(issuer, c.t, { kid: "bad-later" }));
      assert.equal(s.jwksHits(), 3);
    } finally {
      await s.close();
    }
  });

  it("surfaces a key-set outage as KeySetError, not a token error", async () => {
    const v = createVerifier({ jwksUrl: "http://127.0.0.1:1/auth/jwks", issuer: "qauth", now });
    await assert.rejects(() => v.verify("a.b.c"), (e: unknown) => e instanceof TokenError); // bad header first
    await assert.rejects(
      async () => v.verify(await sign(issuer, now())),
      (e: unknown) => (e as Error).name === "KeySetError",
    );
  });
});

describe("jwksUrl scheme (SEC-212)", () => {
  it("refuses http outside localhost unless allowInsecureHttp is set", () => {
    assert.throws(() => createVerifier({ jwksUrl: "http://qauth.example/auth/jwks", issuer: "qauth" }), /must be https/);
    assert.doesNotThrow(() => createVerifier({ jwksUrl: "http://qauth.example/auth/jwks", issuer: "qauth", allowInsecureHttp: true }));
    assert.doesNotThrow(() => createVerifier({ jwksUrl: "http://localhost:8080/auth/jwks", issuer: "qauth" }));
    assert.throws(() => createVerifier({ jwksUrl: "not a url", issuer: "qauth" }), /not a valid URL/);
  });
});
