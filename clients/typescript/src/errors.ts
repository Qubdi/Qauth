// SPDX-License-Identifier: Apache-2.0

export type TokenErrorCode = "invalid_token" | "token_expired";

/**
 * Thrown by `verify`. The message is deliberately the same for every failed
 * check; only `code` distinguishes an expired token from any other problem.
 */
export class TokenError extends Error {
  readonly code: TokenErrorCode;
  constructor(code: TokenErrorCode) {
    super("Invalid access token");
    this.name = "TokenError";
    this.code = code;
  }
}

/** The key set could not be fetched or parsed (an outage, not a bad token). */
export class KeySetError extends Error {
  constructor(message = "Could not load the qauth key set") {
    super(message);
    this.name = "KeySetError";
  }
}

export type IntrospectionErrorCode =
  | "unauthorized" // 401: wrong or missing introspection secret
  | "rate_limited" // 429
  | "disabled" // 404: introspection is not enabled on the instance
  | "unavailable" // network error, timeout, 5xx or other status
  | "bad_response"; // answer is not the documented shape

export class IntrospectionError extends Error {
  readonly code: IntrospectionErrorCode;
  readonly status: number | undefined;
  /** Seconds from a `Retry-After` header on a 429, when present. */
  readonly retryAfterSeconds: number | undefined;
  constructor(
    code: IntrospectionErrorCode,
    message: string,
    extra: { status?: number; retryAfterSeconds?: number } = {},
  ) {
    super(message);
    this.name = "IntrospectionError";
    this.code = code;
    this.status = extra.status;
    this.retryAfterSeconds = extra.retryAfterSeconds;
  }
}
