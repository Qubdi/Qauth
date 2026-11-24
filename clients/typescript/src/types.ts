// SPDX-License-Identifier: Apache-2.0

/** Claims of a qauth access token (see docs/TOKEN-CONTRACT.md, section 1). */
export interface AccessClaims {
  /** The person's id (a UUID). */
  sub: string;
  /** The session id. */
  sid: string;
  /** The session version (informational). */
  sv: number;
  iss: string;
  typ: "access";
  /** Seconds since the epoch. */
  iat: number;
  exp: number;
  /** Unique token id. */
  jti: string;
  /** Only during support impersonation: the administrator acting as this person. */
  imp?: string;
  /**
   * The pool of people (an app's own, or a group's) the person belongs to. Absent for QAuth's own
   * people. Every pool signs with its own keys, so this always matches the key set it was
   * verified with.
   */
  rlm?: string;
}

/** The subset of `fetch` this package needs, so any implementation can be injected. */
export type FetchLike = (
  input: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    signal?: AbortSignal;
    /** The client sets "error": an answer that redirects is a failure, never followed. */
    redirect?: "error" | "follow" | "manual";
  },
) => Promise<{
  status: number;
  /** Optional: a minimal fetch stand-in without headers is accepted (no size announcement is then checked). */
  headers?: { get(name: string): string | null };
  /**
   * Optional: the body as a stream (a real `Response` has one). When present it is read in pieces and
   * refused past the size limit even if the answer announced no length; a stand-in without it is
   * read with `json()`.
   */
  body?: {
    getReader(): { read(): Promise<{ done: boolean; value?: Uint8Array }>; cancel(): Promise<unknown> | void };
  } | null;
  json(): Promise<unknown>;
}>;

export interface RoleGrant {
  role: string;
  scope_type: string;
  scope_id: string;
}

export interface BoundScope {
  type: string;
  id: string;
}

export interface InactiveIntrospection {
  active: false;
}

export interface ActiveIntrospection {
  active: true;
  sub: string;
  token_type: "user" | "token";
  email?: string;
  is_admin: boolean;
  /** True while the person still owes MFA enrollment: signed in, but allowed to do nothing else. */
  restricted: boolean;
  /** QAuth's own roles. Absent when asked as an app: an app keeps its own roles, keyed on `sub`. */
  roles?: RoleGrant[];
  /** Absent for API tokens. */
  sid?: string;
  /** Only during impersonation. */
  imp?: string;
  /** API tokens only. */
  token_id?: string;
  scopes?: string[];
  bound_scope?: BoundScope;
}

export type Introspection = ActiveIntrospection | InactiveIntrospection;
