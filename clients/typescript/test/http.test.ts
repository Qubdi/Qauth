// SPDX-License-Identifier: Apache-2.0
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { KeySetError, TokenError, bearerToken, expressMiddleware, fastifyPreHandler } from "../src/index.js";
import type { AccessClaims, Verifier } from "../src/index.js";

const claims: AccessClaims = { sub: "u", sid: "s", sv: 1, iss: "qauth", typ: "access", iat: 1, exp: 2, jti: "j" };
const verifier = (outcome: "ok" | "invalid" | "expired" | "boom"): Verifier => ({
  async verify(token) {
    assert.equal(token, "tok");
    if (outcome === "ok") return claims;
    if (outcome === "boom") throw new Error("outage");
    throw new TokenError(outcome === "expired" ? "token_expired" : "invalid_token");
  },
});

function fakeRes() {
  const r = { code: 0, headers: {} as Record<string, string>, body: undefined as unknown,
    status(c: number) { r.code = c; return r; },
    setHeader(n: string, v: string) { r.headers[n] = v; return r; },
    json(b: unknown) { r.body = b; return r; } };
  return r;
}

describe("bearerToken", () => {
  it("parses Bearer headers only", () => {
    assert.equal(bearerToken("Bearer abc.def.ghi"), "abc.def.ghi");
    assert.equal(bearerToken("bearer abc"), "abc");
    assert.equal(bearerToken("Basic abc"), undefined);
    assert.equal(bearerToken("Bearer"), undefined);
    assert.equal(bearerToken("Bearer a b"), undefined);
    assert.equal(bearerToken(undefined), undefined);
    assert.equal(bearerToken(["Bearer x"]), undefined);
  });
});

describe("expressMiddleware", () => {
  it("attaches claims and calls next on success", async () => {
    const req: { headers: Record<string, string>; auth?: AccessClaims } = { headers: { authorization: "Bearer tok" } };
    const res = fakeRes();
    let nexted: unknown = "unset";
    await expressMiddleware(verifier("ok"))(req, res, (e) => { nexted = e; });
    assert.deepEqual(req.auth, claims);
    assert.equal(nexted, undefined);
    assert.equal(res.code, 0);
  });

  for (const [outcome, code] of [["invalid", "invalid_token"], ["expired", "token_expired"]] as const) {
    it(`responds 401 ${code}`, async () => {
      const req = { headers: { authorization: "Bearer tok" } };
      const res = fakeRes();
      let called = false;
      await expressMiddleware(verifier(outcome))(req, res, () => { called = true; });
      assert.equal(res.code, 401);
      assert.equal(res.headers["WWW-Authenticate"], "Bearer");
      assert.deepEqual(res.body, { error: { code } });
      assert.equal(called, false);
    });
  }

  it("responds 401 invalid_token when the header is missing", async () => {
    const res = fakeRes();
    await expressMiddleware(verifier("ok"))({ headers: {} }, res, () => assert.fail("next"));
    assert.equal(res.code, 401);
    assert.deepEqual(res.body, { error: { code: "invalid_token" } });
  });

  it("passes non-token errors to next instead of answering 401", async () => {
    const res = fakeRes();
    let err: unknown;
    await expressMiddleware(verifier("boom"))({ headers: { authorization: "Bearer tok" } }, res, (e) => { err = e; });
    assert.equal((err as Error).message, "outage");
    assert.equal(res.code, 0);
  });
});

describe("fastifyPreHandler", () => {
  function fakeReply() {
    const r = { statusCode: 0, headers: {} as Record<string, string>, payload: undefined as unknown,
      code(c: number) { r.statusCode = c; return r; },
      header(n: string, v: string) { r.headers[n] = v; return r; },
      send(p?: unknown) { r.payload = p; return r; } };
    return r;
  }

  it("attaches claims on success", async () => {
    const request: { headers: Record<string, string>; auth?: AccessClaims } = { headers: { authorization: "Bearer tok" } };
    const reply = fakeReply();
    await fastifyPreHandler(verifier("ok"))(request, reply);
    assert.deepEqual(request.auth, claims);
    assert.equal(reply.statusCode, 0);
  });

  it("responds 401 with header and body, and returns the reply", async () => {
    const reply = fakeReply();
    const ret = await fastifyPreHandler(verifier("expired"))({ headers: { authorization: "Bearer tok" } }, reply);
    assert.equal(ret, reply);
    assert.equal(reply.statusCode, 401);
    assert.equal(reply.headers["WWW-Authenticate"], "Bearer");
    assert.deepEqual(reply.payload, { error: { code: "token_expired" } });
  });

  it("rethrows a key set outage instead of answering 401", async () => {
    const outage = { verify: async () => { throw new KeySetError(); } } as unknown as Verifier;
    await assert.rejects(
      fastifyPreHandler(outage)({ headers: { authorization: "Bearer tok" } }, fakeReply()),
      (e: unknown) => e instanceof KeySetError,
    );
  });
});
