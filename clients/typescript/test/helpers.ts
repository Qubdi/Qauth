// SPDX-License-Identifier: Apache-2.0
import { createServer } from "node:http";
import type { IncomingMessage, Server } from "node:http";
import type { AddressInfo } from "node:net";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import type { JWK, CryptoKey } from "jose";

export interface Issuer {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JWK;
}

export async function makeIssuer(kid: string): Promise<Issuer> {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { extractable: true });
  const pub = await exportJWK(publicKey);
  return { kid, privateKey, publicJwk: { ...pub, alg: "EdDSA", use: "sig", kid } };
}

export interface TestServer {
  url: string;
  jwksUrl: string;
  jwksHits: () => number;
  setKeys: (keys: JWK[]) => void;
  close: () => Promise<void>;
  server: Server;
}

/** A tiny qauth stand-in: GET /auth/jwks, plus a hook for other routes. */
export async function startServer(
  keys: JWK[],
  extra?: (req: IncomingMessage, body: string) => { status: number; headers?: Record<string, string>; json?: unknown } | undefined,
): Promise<TestServer> {
  let current = keys;
  let hits = 0;
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      if (req.method === "GET" && req.url === "/auth/jwks") {
        hits++;
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ keys: current }));
        return;
      }
      const r = extra?.(req, body);
      if (r) {
        res.statusCode = r.status;
        res.setHeader("content-type", "application/json");
        for (const [k, v] of Object.entries(r.headers ?? {})) res.setHeader(k, v);
        res.end(JSON.stringify(r.json ?? {}));
        return;
      }
      res.statusCode = 404;
      res.end("{}");
    });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    url,
    jwksUrl: `${url}/auth/jwks`,
    jwksHits: () => hits,
    setKeys: (k) => {
      current = k;
    },
    close: () => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }),
    server,
  };
}

export interface SignOptions {
  iss?: string;
  typ?: string;
  sub?: string | null;
  iat?: number;
  exp?: number;
  kid?: string;
  /** Leave `iat` out of the token. */
  noIat?: boolean;
  /** The pool the person belongs to (the `rlm` claim). */
  rlm?: string;
}

export async function sign(issuer: Issuer, nowMs: number, o: SignOptions = {}): Promise<string> {
  const nowSec = Math.floor(nowMs / 1000);
  const claims: Record<string, unknown> = {
    typ: o.typ ?? "access",
    sid: "sid-1",
    sv: 1,
    jti: crypto.randomUUID(),
    ...(o.rlm ? { rlm: o.rlm } : {}),
  };
  const jwt = new SignJWT(claims)
    .setProtectedHeader({ alg: "EdDSA", kid: o.kid ?? issuer.kid })
    .setIssuer(o.iss ?? "qauth")
    .setExpirationTime(o.exp ?? nowSec + 600);
  if (!o.noIat) jwt.setIssuedAt(o.iat ?? nowSec);
  if (o.sub !== null) jwt.setSubject(o.sub ?? "0194aaaa-0000-7000-8000-000000000001");
  return jwt.sign(issuer.privateKey);
}

export const b64url = (v: unknown): string =>
  Buffer.from(typeof v === "string" ? v : JSON.stringify(v)).toString("base64url");
