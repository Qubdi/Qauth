// SPDX-License-Identifier: Apache-2.0
import { IntrospectionError } from "./errors.js";
import type { FetchLike, Introspection } from "./types.js";

export interface IntrospectorOptions {
  /** `https://qauth.example/auth/introspect` */
  url: string;
  /** The instance's `introspection_secret`. */
  secret: string;
  /** Defaults to the global `fetch`. */
  fetch?: FetchLike;
}

export interface Introspector {
  introspect(token: string): Promise<Introspection>;
}

const TIMEOUT_MS = 10_000;

export function createIntrospector(options: IntrospectorOptions): Introspector {
  const { url, secret } = options;
  const doFetch: FetchLike | undefined =
    options.fetch ?? (globalThis.fetch as unknown as FetchLike | undefined);
  if (!doFetch) throw new Error("No fetch implementation available; pass options.fetch");

  async function introspect(token: string): Promise<Introspection> {
    let res;
    try {
      res = await doFetch!(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${secret}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ token }),
        signal: AbortSignal.timeout(TIMEOUT_MS),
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
      const ra = Number(res.headers.get("retry-after"));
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

    let body: unknown;
    try {
      body = await res.json();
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
    !Array.isArray(b.roles)
  ) {
    throw bad();
  }
  return body as Introspection;
}
