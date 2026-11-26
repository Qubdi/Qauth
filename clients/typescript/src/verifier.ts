// SPDX-License-Identifier: Apache-2.0
import { decodeProtectedHeader, errors, importJWK, jwtVerify } from "jose";
import type { JWK, CryptoKey } from "jose";
import { readJson } from "./body.js";
import { KeySetError, TokenError } from "./errors.js";
import { isLocalhost } from "./introspect.js";
import type { AccessClaims, FetchLike } from "./types.js";

/**
 * The key set of one pool of people: `https://qauth.example/auth/jwks/<realm id>`. Without a realm
 * id it is QAuth's own key set (`/auth/jwks`). An app whose people live in their own pool or group
 * uses its pool's address (shown on the app's Connection tab).
 */
export function jwksUrlFor(baseUrl: string, realmId?: string): string {
  const base = baseUrl.replace(/\/+$/, "");
  return realmId ? `${base}/auth/jwks/${encodeURIComponent(realmId)}` : `${base}/auth/jwks`;
}

export interface VerifierOptions {
  /** `https://qauth.example/auth/jwks`, or your pool's `.../auth/jwks/<realm id>` (see `jwksUrlFor`). */
  jwksUrl: string;
  /**
   * The id of your pool of people. When set, a token must carry `rlm` equal to it. The key set
   * already refuses another pool's tokens (each pool has its own keys); this is a second check, for
   * the case that the wrong key set is configured by mistake.
   */
  realmId?: string;
  /** Expected `iss` (the qauth instance's `issuer` setting, default `qauth`). */
  issuer: string;
  /** Clock leeway for exp/iat. Default 30. */
  leewaySeconds?: number;
  /** How long the key set is cached. Default 600, which is also the most allowed (the contract's maximum). */
  cacheSeconds?: number;
  /** Defaults to the global `fetch`. */
  fetch?: FetchLike;
  /** Allow an `http://` `jwksUrl` that is not on localhost. A key set fetched over plain http can be swapped on the way, which lets anyone mint tokens; leave off. */
  allowInsecureHttp?: boolean;
  /** Clock in milliseconds, for tests. Defaults to `Date.now`. */
  now?: () => number;
}

export interface Verifier {
  verify(token: string): Promise<AccessClaims>;
}

/** At most one forced key-set refetch per this many milliseconds (unknown `kid` flood guard). */
export const REFETCH_MIN_INTERVAL_MS = 5000;
const FETCH_TIMEOUT_MS = 10_000;
/** A key set of a few keys is under 1 KB; refuse an answer that announces more than this. */
const MAX_JWKS_BYTES = 256 * 1024;
/** The contract: never serve a key set older than 10 minutes. */
const MAX_CACHE_SECONDS = 600;

interface KeySet {
  fetchedAt: number;
  keys: Map<string, JWK>;
}

export function createVerifier(options: VerifierOptions): Verifier {
  const { jwksUrl, issuer, realmId } = options;
  if (typeof issuer !== "string" || issuer === "") {
    throw new Error("createVerifier: issuer must be a non-empty string");
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(jwksUrl);
  } catch {
    throw new Error("createVerifier: jwksUrl is not a valid URL");
  }
  if (parsedUrl.protocol !== "https:" && !(options.allowInsecureHttp || (parsedUrl.protocol === "http:" && isLocalhost(parsedUrl.hostname)))) {
    throw new Error("createVerifier: jwksUrl must be https (a key set over http can be replaced on the way); http is allowed only for localhost");
  }
  const leeway = options.leewaySeconds ?? 30;
  const requested = options.cacheSeconds ?? MAX_CACHE_SECONDS;
  // NaN would slip through Math.min and make the key set never expire; fall back to the maximum.
  const cacheSeconds = Number.isFinite(requested) ? Math.min(Math.max(requested, 0), MAX_CACHE_SECONDS) : MAX_CACHE_SECONDS;
  const cacheMs = cacheSeconds * 1000;
  const doFetch: FetchLike | undefined =
    options.fetch ?? (globalThis.fetch as unknown as FetchLike | undefined);
  const now = options.now ?? Date.now;
  if (!doFetch) throw new Error("No fetch implementation available; pass options.fetch");

  let keySet: KeySet | undefined;
  let inflight: Promise<KeySet> | undefined;
  let lastRefetchAt = Number.NEGATIVE_INFINITY;
  const keyObjects = new WeakMap<JWK, CryptoKey | Uint8Array>();

  async function load(): Promise<KeySet> {
    let res;
    try {
      res = await doFetch!(jwksUrl, {
        method: "GET",
        headers: { Accept: "application/json" },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        redirect: "error",
      });
    } catch {
      throw new KeySetError();
    }
    if (res.status !== 200) throw new KeySetError();
    const announced = Number(res.headers?.get("content-length"));
    if (Number.isFinite(announced) && announced > MAX_JWKS_BYTES) throw new KeySetError();
    let body: unknown;
    try {
      body = await readJson(res, MAX_JWKS_BYTES);
    } catch {
      throw new KeySetError();
    }
    const list = (body as { keys?: unknown } | null)?.keys;
    if (!Array.isArray(list)) throw new KeySetError();
    const keys = new Map<string, JWK>();
    for (const k of list as JWK[]) {
      if (
        k &&
        k.kty === "OKP" &&
        k.crv === "Ed25519" &&
        typeof k.kid === "string" &&
        typeof k.x === "string" &&
        (k.alg === undefined || k.alg === "EdDSA") &&
        (k.use === undefined || k.use === "sig")
      ) {
        keys.set(k.kid, k);
      }
    }
    return { fetchedAt: now(), keys };
  }

  /** Fetch the key set, sharing one request between concurrent callers. */
  function refresh(): Promise<KeySet> {
    if (!inflight) {
      inflight = load()
        .then((ks) => {
          keySet = ks;
          return ks;
        })
        .finally(() => {
          inflight = undefined;
        });
    }
    return inflight;
  }

  async function findKey(kid: string): Promise<JWK | undefined> {
    let loadedNow = false;
    let ks = keySet;
    if (!ks || now() - ks.fetchedAt >= cacheMs) {
      ks = await refresh();
      loadedNow = true;
    }
    const hit = ks.keys.get(kid);
    if (hit) return hit;
    // Unknown kid: keys may have rotated. One refetch, rate limited, and never
    // right after we just loaded the set for this very call.
    if (!loadedNow && now() - lastRefetchAt >= REFETCH_MIN_INTERVAL_MS) {
      lastRefetchAt = now(); // spent even if the refetch fails: an outage must not turn into a request flood
      try {
        ks = await refresh();
      } catch {
        return undefined; // a token we cannot match to a key is a 401, whether or not qauth answered just now
      }
      return ks.keys.get(kid);
    }
    // Another caller is already refetching (or just did): wait for that instead of failing with a 401.
    if (!loadedNow && inflight) {
      try {
        return (await inflight).keys.get(kid);
      } catch {
        return undefined;
      }
    }
    return undefined;
  }

  async function verify(token: string): Promise<AccessClaims> {
    if (typeof token !== "string" || token.length === 0) throw new TokenError("invalid_token");

    let kid: unknown;
    try {
      const header = decodeProtectedHeader(token);
      if (header.alg !== "EdDSA") throw new TokenError("invalid_token");
      kid = header.kid;
    } catch {
      throw new TokenError("invalid_token");
    }
    if (typeof kid !== "string" || kid.length === 0) throw new TokenError("invalid_token");

    const jwk = await findKey(kid); // KeySetError (outage) propagates as itself
    if (!jwk) throw new TokenError("invalid_token");

    let payload;
    try {
      let key = keyObjects.get(jwk);
      if (!key) {
        key = await importJWK(jwk, "EdDSA");
        keyObjects.set(jwk, key);
      }
      ({ payload } = await jwtVerify(token, key, {
        algorithms: ["EdDSA"],
        issuer,
        clockTolerance: leeway,
        currentDate: new Date(now()),
        requiredClaims: ["exp"],
      }));
    } catch (e) {
      if (e instanceof errors.JWTExpired) throw new TokenError("token_expired");
      throw new TokenError("invalid_token");
    }

    const nowSec = Math.floor(now() / 1000);
    if (
      payload.typ !== "access" ||
      typeof payload.sub !== "string" ||
      payload.sub.length === 0 ||
      typeof payload.iat !== "number" ||
      payload.iat > nowSec + leeway ||
      typeof payload.sid !== "string" ||
      typeof payload.jti !== "string"
    ) {
      throw new TokenError("invalid_token");
    }
    if (realmId !== undefined && payload.rlm !== realmId) throw new TokenError("invalid_token");
    return payload as unknown as AccessClaims;
  }

  return { verify };
}
