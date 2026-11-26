// SPDX-License-Identifier: Apache-2.0
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { IntrospectionError, createIntrospector } from "../src/index.js";
import { startServer } from "./helpers.js";

const SECRET = "s3cr3t-introspection-value-xyz";

async function withServer(fn: (url: string, seen: { auth?: string; body?: string }) => Promise<void>) {
  const seen: { auth?: string; body?: string } = {};
  const s = await startServer([], (req, body) => {
    if (req.method !== "POST" || req.url !== "/auth/introspect") return undefined;
    seen.auth = req.headers.authorization;
    seen.body = body;
    if (req.headers.authorization !== `Bearer ${SECRET}`) {
      return { status: 401, json: { error: { code: "invalid_token" } } };
    }
    const { token } = JSON.parse(body) as { token: string };
    if (token === "good") {
      return {
        status: 200,
        json: {
          active: true, sub: "u1", token_type: "user", email: "ann@example.com",
          is_admin: false, restricted: false, sid: "s1",
          roles: [{ role: "member", scope_type: "workspace", scope_id: "w1" }],
        },
      };
    }
    if (token === "throttle") return { status: 429, headers: { "Retry-After": "7" }, json: { error: { code: "rate_limited" } } };
    return { status: 200, json: { active: false } };
  });
  try {
    await fn(`${s.url}/auth/introspect`, seen);
  } finally {
    await s.close();
  }
}

describe("introspector", () => {
  it("returns the active answer and sends secret and body as specified", async () => {
    await withServer(async (url, seen) => {
      const r = await createIntrospector({ url, secret: SECRET }).introspect("good");
      assert.ok(r.active);
      if (r.active) {
        assert.equal(r.sub, "u1");
        assert.equal(r.token_type, "user");
        assert.equal(r.roles?.[0]?.role, "member");
      }
      assert.equal(seen.auth, `Bearer ${SECRET}`);
      assert.deepEqual(JSON.parse(seen.body!), { token: "good" });
    });
  });

  it("returns exactly {active:false} for an inactive token", async () => {
    await withServer(async (url) => {
      const r = await createIntrospector({ url, secret: SECRET }).introspect("garbage");
      assert.deepEqual(r, { active: false });
    });
  });

  it("throws unauthorized on 401 and never leaks the secret", async () => {
    await withServer(async (url) => {
      await assert.rejects(
        () => createIntrospector({ url, secret: "wrong-" + SECRET }).introspect("good"),
        (e: unknown) => {
          assert.ok(e instanceof IntrospectionError);
          assert.equal(e.code, "unauthorized");
          assert.equal(e.status, 401);
          assert.ok(!e.message.includes("wrong-" + SECRET) && !e.message.includes(SECRET));
          assert.ok(!String(e.stack).includes(SECRET));
          return true;
        },
      );
    });
  });

  it("throws rate_limited on 429 with Retry-After", async () => {
    await withServer(async (url) => {
      await assert.rejects(
        () => createIntrospector({ url, secret: SECRET }).introspect("throttle"),
        (e: unknown) => e instanceof IntrospectionError && e.code === "rate_limited" && e.retryAfterSeconds === 7,
      );
    });
  });

  it("throws unavailable on network errors without echoing the underlying message or secret", async () => {
    const intro = createIntrospector({
      url: "https://x.invalid/auth/introspect",
      secret: SECRET,
      fetch: async () => {
        throw new Error(`connect failed, Authorization: Bearer ${SECRET}`);
      },
    });
    await assert.rejects(
      () => intro.introspect("t"),
      (e: unknown) => e instanceof IntrospectionError && e.code === "unavailable" && !e.message.includes(SECRET),
    );
  });

  it("refuses a plain http url, except for localhost or when explicitly allowed", () => {
    const fetch = async () => ({ status: 200, headers: { get: () => null }, json: async () => ({ active: false }) });
    assert.throws(() => createIntrospector({ url: "http://qauth.example/auth/introspect", secret: SECRET, fetch }), /https/);
    assert.throws(() => createIntrospector({ url: "not a url", secret: SECRET, fetch }));
    createIntrospector({ url: "http://localhost:8000/auth/introspect", secret: SECRET, fetch });
    createIntrospector({ url: "http://127.0.0.1:8000/auth/introspect", secret: SECRET, fetch });
    createIntrospector({ url: "http://[::1]:8000/auth/introspect", secret: SECRET, fetch });
    createIntrospector({ url: "http://qauth.internal/auth/introspect", secret: SECRET, fetch, allowInsecureHttp: true });
  });

  it("does not follow redirects and refuses an oversize answer", async () => {
    let init: { redirect?: string } | undefined;
    const intro = createIntrospector({
      url: "https://x/",
      secret: SECRET,
      fetch: async (_u, i) => {
        init = i;
        return { status: 200, headers: { get: (n: string) => (n === "content-length" ? "10000000" : null) }, json: async () => ({ active: false }) };
      },
    });
    await assert.rejects(() => intro.introspect("t"), (e: unknown) => e instanceof IntrospectionError && e.code === "bad_response");
    assert.equal(init?.redirect, "error");
  });

  it("refuses an oversize body stream even when no length was announced, and still accepts a small one", async () => {
    const stream = (chunks: string[]) => {
      const enc = new TextEncoder();
      let i = 0;
      return {
        getReader: () => ({
          read: async () => (i < chunks.length ? { done: false, value: enc.encode(chunks[i++]) } : { done: true }),
          cancel: async () => undefined,
        }),
      };
    };
    const make = (chunks: string[]) =>
      createIntrospector({
        url: "https://x/",
        secret: SECRET,
        fetch: async () => ({ status: 200, headers: { get: () => null }, body: stream(chunks), json: async () => ({ active: true }) }),
      });
    const big = "x".repeat(40 * 1024);
    await assert.rejects(
      () => make(['{"active":false,"pad":"', big, big, '"}']).introspect("t"),
      (e: unknown) => e instanceof IntrospectionError && e.code === "bad_response",
    );
    assert.deepEqual(await make(['{"active":', "false}"]).introspect("t"), { active: false });
  });

  it("throws bad_response on an unexpected shape", async () => {
    const intro = createIntrospector({
      url: "https://x/",
      secret: SECRET,
      fetch: async () => ({ status: 200, headers: { get: () => null }, json: async () => ({ active: "yes" }) }),
    });
    await assert.rejects(() => intro.introspect("t"), (e: unknown) => e instanceof IntrospectionError && e.code === "bad_response");
  });
});

describe("introspector with app credentials", () => {
  it("sends Basic with percent-encoded id and secret, and rejects ambiguous options", async () => {
    let auth: string | undefined;
    const s = await startServer([], (req) => {
      if (req.url !== "/auth/introspect") return undefined;
      auth = req.headers.authorization;
      return { status: 200, json: { active: false } };
    });
    try {
      const i = createIntrospector({ url: `${s.url}/auth/introspect`, clientId: "app:1", clientSecret: "p@ss word" });
      assert.deepEqual(await i.introspect("t"), { active: false });
      assert.equal(auth, `Basic ${Buffer.from("app%3A1:p%40ss%20word").toString("base64")}`);
    } finally {
      await s.close();
    }
    assert.throws(() => createIntrospector({ url: "https://x.example/i" }));
    assert.throws(() => createIntrospector({ url: "https://x.example/i", secret: "a", clientId: "b", clientSecret: "c" }));
    assert.throws(() => createIntrospector({ url: "https://x.example/i", clientId: "b" }));
  });
});

