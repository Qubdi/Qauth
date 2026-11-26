// SPDX-License-Identifier: Apache-2.0
import { readJson } from "./body.js";
import { IntrospectionError } from "./errors.js";
import type { FetchLike, Introspection } from "./types.js";

export interface IntrospectorOptions {
  /** `https://qauth.example/auth/introspect` */
  url: string;
  /** The instance's `introspection_secret`. Give this, or `clientId` and `clientSecret`, not both. */
  secret?: string;
  /** An app's own credentials (sent as Basic): the answer covers that app's members only. Preferred over the instance secret. */
  clientId?: string;
  clientSecret?: string;
  /** Defaults to the global `fetch`. */
  fetch?: FetchLike;
  /** The secret is sent with every call, so `http:` is refused except for localhost. Set this to allow it on a trusted private network. */
  allowInsecureHttp?: boolean;
}

export interface Introspector {
  introspect(token: string): Promise<Introspection>;
}

const TIMEOUT_MS = 10_000;
const MAX_BODY_BYTES = 64 * 1024;

export function isLocalhost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]" || hostname.endsWith(".localhost");
}

export function createIntrospector(options: IntrospectorOptions): Introspector {
  const { url } = options;
  const hasApp = options.clientId !== undefined || options.clientSecret !== undefined;
  if (hasApp && (!options.clientId || !options.clientSecret)) throw new Error("Give both clientId and clientSecret");
  if (hasApp === (options.secret !== undefined)) throw new Error("Give either secret, or clientId and clientSecret");
  const authorization = hasApp
    ? `Basic ${Buffer.from(`${encodeURIComponent(options.clientId!)}:${encodeURIComponent(options.clientSecret!)}`).toString("base64")}`
    : `Bearer ${options.secret}`;
  const doFetch: FetchLike | undefined =
    options.fetch ?? (globalThis.fetch as unknown as FetchLike | undefined);
  if (!doFetch) throw new Error("No fetch implementation available; pass options.fetch");
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("Introspection url is not a valid URL");
  }
  if (parsed.protocol !== "https:" && !(options.allowInsecureHttp || (parsed.protocol === "http:" && isLocalhost(parsed.hostname)))) {
    throw new Error("Introspection url must be https (the secret is sent with every call); http is allowed only for localhost");
  }

  async function introspect(token: string): Promise<Introspection> {
    let res;
    try {
      res = await doFetch!(url, {
        method: "POST",
        headers: {
          Authorization: authorization,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ token }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
        redirect: "error",
      });
    } catch {
      // The underlying error is not forwarded: keep messages free of anything sensitive.
      throw new IntrospectionError("unavailable", "Introspection request failed (network error)");
    }

    if (res.status === 401) {
      throw new IntrospectionError("unauthorized", "Introspection rejected the secret (401)", {
        status: 401,
      });
    }
    if (res.status === 429) {
      const ra = Number(res.headers?.get("retry-after"));
      throw new IntrospectionError("rate_limited", "Introspection is rate limited (429)", {
        status: 429,
        ...(Number.isFinite(ra) && ra >= 0 ? { retryAfterSeconds: ra } : {}),
      });
    }
    if (res.status === 404) {
      throw new IntrospectionError("disabled", "Introspection is not enabled on this instance (404)", {
        status: 404,
      });
    }
    if (res.status !== 200) {
      throw new IntrospectionError("unavailable", `Introspection failed with status ${res.status}`, {
        status: res.status,
      });
    }

    const announced = Number(res.headers?.get("content-length"));
    if (Number.isFinite(announced) && announced > MAX_BODY_BYTES) {
      throw new IntrospectionError("bad_response", "Introspection answer is too large", { status: 200 });
    }
    let body: unknown;
    try {
      body = await readJson(res, MAX_BODY_BYTES);
    } catch {
      throw new IntrospectionError("bad_response", "Introspection answer is not JSON", { status: 200 });
    }
    return parse(body);
  }

  return { introspect };
}

function parse(body: unknown): Introspection {
  const bad = () =>
    new IntrospectionError("bad_response", "Introspection answer has an unexpected shape", {
      status: 200,
    });
  if (typeof body !== "object" || body === null) throw bad();
  const b = body as Record<string, unknown>;
  if (b.active === false) return { active: false };
  if (
    b.active !== true ||
    typeof b.sub !== "string" ||
    (b.token_type !== "user" && b.token_type !== "token") ||
    typeof b.is_admin !== "boolean" ||
    typeof b.restricted !== "boolean" ||
    (b.roles !== undefined && !Array.isArray(b.roles))
  ) {
    throw bad();
  }
  return body as Introspection;
}
