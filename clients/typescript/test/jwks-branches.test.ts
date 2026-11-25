// SPDX-License-Identifier: Apache-2.0
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { SignJWT } from "jose";
import { TokenError, createVerifier } from "../src/index.js";
import type { FetchLike } from "../src/types.js";
import { makeIssuer, sign } from "./helpers.js";
import type { Issuer } from "./helpers.js";

const now = () => Date.now();

/** A fetch that answers every call with the given status, headers and body text. */
function answering(status: number, body: string, headers: Record<string, string> = {}): FetchLike {
  return (async () =>
    new Response(body, { status, headers: { "content-type": "application/json", ...headers } })) as unknown as FetchLike;
}

function verifierWith(fetch: FetchLike) {
  return createVerifier({ jwksUrl: "https://qauth.test/auth/jwks", issuer: "qauth", now, fetch });
}

async function keySetError(promise: Promise<unknown>) {
  await assert.rejects(promise, (e: unknown) => (e as Error).name === "KeySetError");
}

describe("key set and header branches of the verifier", () => {
  let issuer: Issuer;
  const token = async () => {
    issuer ??= await makeIssuer("k1");
    return sign(issuer, now());
  };
  const jwks = async (patch: Record<string, unknown> = {}) => {
    issuer ??= await makeIssuer("k1");
    return JSON.stringify({ keys: [{ ...issuer.publicJwk, ...patch }] });
  };

  it("treats a non-200 key set answer as an outage", async () => {
    const v = verifierWith(answering(503, "{}"));
    await keySetError(token().then((t) => v.verify(t)));
  });

  it("treats a redirect (the fetch refuses to follow) as an outage", async () => {
    const v = verifierWith((async () => {
      throw new TypeError("redirect mode is set to error");
    }) as unknown as FetchLike);
    await keySetError(token().then((t) => v.verify(t)));
  });

  it("refuses a key set that announces too large a body", async () => {
    const v = verifierWith(answering(200, await jwks(), { "content-length": String(10 * 1024 * 1024) }));
    await keySetError(token().then((t) => v.verify(t)));
  });

  it("refuses a key set body that is larger than the limit", async () => {
    const v = verifierWith(answering(200, JSON.stringify({ keys: [], pad: "x".repeat(2 * 1024 * 1024) })));
    await keySetError(token().then((t) => v.verify(t)));
  });

  it("refuses a key set that is not JSON with a keys list", async () => {
    await keySetError(token().then((t) => verifierWith(answering(200, "not json")).verify(t)));
    await keySetError(token().then((t) => verifierWith(answering(200, "{}")).verify(t)));
  });

  it("ignores keys that are not Ed25519 signing keys", async () => {
    for (const patch of [{ crv: "Ed448" }, { kty: "RSA" }, { alg: "RS256" }, { use: "enc" }]) {
      const v = verifierWith(answering(200, await jwks(patch)));
      await assert.rejects(
        token().then((t) => v.verify(t)),
        (e: unknown) => e instanceof TokenError && e.code === "invalid_token",
        JSON.stringify(patch),
      );
    }
  });

  it("rejects a token with no kid in its header", async () => {
    issuer ??= await makeIssuer("k1");
    const unsigned = await new SignJWT({ typ: "access" })
      .setProtectedHeader({ alg: "EdDSA" })
      .setIssuer("qauth")
      .setSubject("s")
      .setIssuedAt()
      .setExpirationTime("10m")
      .sign(issuer.privateKey);
    const v = verifierWith(answering(200, await jwks()));
    await assert.rejects(v.verify(unsigned), (e: unknown) => e instanceof TokenError && e.code === "invalid_token");
  });

  it("rejects a token without exp", async () => {
    issuer ??= await makeIssuer("k1");
    const noExp = await new SignJWT({ typ: "access" })
      .setProtectedHeader({ alg: "EdDSA", kid: "k1" })
      .setIssuer("qauth")
      .setSubject("s")
      .setIssuedAt()
      .sign(issuer.privateKey);
    const v = verifierWith(answering(200, await jwks()));
    await assert.rejects(v.verify(noExp), (e: unknown) => e instanceof TokenError && e.code === "invalid_token");
  });

  it("accepts a good token from a good key set", async () => {
    const v = verifierWith(answering(200, await jwks()));
    assert.equal((await v.verify(await token())).typ, "access");
  });
});
