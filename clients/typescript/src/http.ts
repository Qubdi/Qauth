// SPDX-License-Identifier: Apache-2.0
import { TokenError } from "./errors.js";
import type { AccessClaims } from "./types.js";
import type { Verifier } from "./verifier.js";

/** Extract the token from an `Authorization` header value; undefined if not a Bearer header. */
export function bearerToken(headerValue: string | string[] | undefined | null): string | undefined {
  if (typeof headerValue !== "string") return undefined;
  const m = /^Bearer +([^\s]+)$/i.exec(headerValue.trim());
  return m?.[1];
}

function failureBody(code: string): { error: { code: string } } {
  return { error: { code } };
}

// Structural types: compile without express or fastify installed.

interface ExpressLikeRequest {
  headers: Record<string, string | string[] | undefined>;
  auth?: AccessClaims;
}
interface ExpressLikeResponse {
  status(code: number): unknown;
  setHeader(name: string, value: string): unknown;
  json(body: unknown): unknown;
}
type NextFunction = (err?: unknown) => void;

export function expressMiddleware(verifier: Verifier) {
  return async function qauthAuth(
    req: ExpressLikeRequest,
    res: ExpressLikeResponse,
    next: NextFunction,
  ): Promise<void> {
    try {
      const token = bearerToken(req.headers["authorization"]);
      if (!token) throw new TokenError("invalid_token");
      req.auth = await verifier.verify(token);
    } catch (e) {
      if (e instanceof TokenError) {
        res.setHeader("WWW-Authenticate", "Bearer");
        res.status(401);
        res.json(failureBody(e.code));
        return;
      }
      next(e); // e.g. KeySetError: an outage is not a 401
      return;
    }
    next();
  };
}

interface FastifyLikeRequest {
  headers: Record<string, string | string[] | undefined>;
  auth?: AccessClaims;
}
interface FastifyLikeReply {
  code(statusCode: number): FastifyLikeReply;
  header(name: string, value: string): FastifyLikeReply;
  send(payload?: unknown): unknown;
}

export function fastifyPreHandler(verifier: Verifier) {
  return async function qauthAuth(
    request: FastifyLikeRequest,
    reply: FastifyLikeReply,
  ): Promise<unknown> {
    try {
      const token = bearerToken(request.headers["authorization"]);
      if (!token) throw new TokenError("invalid_token");
      request.auth = await verifier.verify(token);
    } catch (e) {
      if (e instanceof TokenError) {
        return reply.code(401).header("WWW-Authenticate", "Bearer").send(failureBody(e.code));
      }
      throw e;
    }
    return undefined;
  };
}
