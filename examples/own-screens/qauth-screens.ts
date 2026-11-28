// SPDX-License-Identifier: Apache-2.0
// A small, typed wrapper around the calls an app's own sign-in screens make to QAuth's REST API.
// It is the code the guide docs/OWN-SCREENS.md walks through, and it is type-checked in CI.
// Browser or Node 20+ (global fetch). No dependencies.

export interface Tokens {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  must_change_password: boolean;
  mfa_enrollment_required: boolean;
  /** only when the QAuth deployment returns it in the body (QAUTH_REFRESH_IN_BODY=true) */
  refresh_token?: string | null;
  /** keep it per browser or device and send it back at the next sign-in (see `login`) */
  device_id?: string | null;
}

export interface MfaRequired {
  status: "mfa_required";
  mfa_ticket: string;
  /** "totp", "webauthn" and/or "recovery"; or just "email": a code was sent to the person's email
   * because this sign-in came from a new device or country (see docs/RISK.md) */
  methods: string[];
  webauthn_options?: Record<string, unknown> | null;
}

export interface Config {
  signup_mode: "invite_only" | "open" | "closed";
  password_login: boolean;
  passkeys: boolean;
  email: boolean;
  password_reset: boolean;
  password_rules: { min_length: number; capital: boolean; number: boolean; symbol: boolean; common: boolean };
  /** the app's name, when `client_id` was sent */
  project: string | null;
  sso_providers: { slug: string; label: string }[];
}

export interface Person {
  id: string;
  email: string;
  display_name: string;
  email_verified: boolean;
  mfa_enabled: boolean;
}

/** What QAuth answers when it refuses: `{"error": {"code": "...", ...}}`. */
export class QauthError extends Error {
  status: number;
  code: string;
  /** seconds to wait (lockouts and throttling), from `Retry-After` */
  retryAfter?: number;
  /** extra fields: `rules` for `weak_password` */
  extra: Record<string, unknown>;

  constructor(status: number, code: string, retryAfter?: number, extra: Record<string, unknown> = {}) {
    super(`QAuth ${status} ${code}`);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
    this.extra = extra;
  }
}

export function createScreens(options: { baseUrl: string; clientId: string; fetch?: typeof fetch }) {
  const base = options.baseUrl.replace(/\/+$/, "") + "/auth";
  const doFetch = options.fetch ?? fetch;

  async function call<T>(method: string, path: string, body?: unknown, bearer?: string): Promise<T> {
    let response: Response;
    try {
      response = await doFetch(base + path, {
        method,
        headers: {
          accept: "application/json",
          ...(body === undefined ? {} : { "content-type": "application/json" }),
          ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
    } catch {
      // The browser's own wording ("Failed to fetch") means nothing to a person: say it was the network.
      throw new QauthError(0, "network");
    }
    if (response.status === 204) return undefined as T;
    const text = await response.text();
    let data: Record<string, unknown> = {};
    try {
      data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
    } catch {
      // A proxy error page (502 and the like) is not JSON: keep the status, drop the body.
      if (response.ok) throw new QauthError(response.status, "invalid_response");
    }
    if (!response.ok) {
      const { code = "error", ...extra } = (data.error ?? {}) as { code?: string } & Record<string, unknown>;
      const retry = Number(response.headers.get("retry-after"));
      throw new QauthError(response.status, code, Number.isFinite(retry) && retry > 0 ? retry : undefined, extra);
    }
    return data as T;
  }

  const id = options.clientId;
  return {
    /** What the sign-in page should show for this app: password sign-in on or off, sign-up, email. */
    config: () => call<Config>("GET", `/config?client_id=${encodeURIComponent(id)}`),

    /**
     * Sign in. Answers `Tokens`, or `MfaRequired` when the person has a second step: ask for the
     * code and call `verifyMfa`. A wrong password, an unknown address, a disabled or a locked
     * account all give `invalid_credentials` (honour `retryAfter`).
     */
    login: (email: string, password: string, deviceId?: string) =>
      call<Tokens | MfaRequired>("POST", "/login", { email, password, client_id: id, device_id: deviceId }),
    verifyMfa: (ticket: string, code: string, deviceId?: string) =>
      call<Tokens | MfaRequired>("POST", "/mfa/verify", { ticket, code, device_id: deviceId }),

    /** Trade the refresh token for new tokens (and a new refresh token: keep the new one). */
    refresh: (refreshToken: string) => call<Tokens>("POST", "/refresh", { refresh_token: refreshToken }),
    logout: (accessToken: string) => call<void>("POST", "/logout", undefined, accessToken),
    me: (accessToken: string) => call<{ user: Person }>("GET", "/me", undefined, accessToken),

    /** Create an account from an invitation link (`token`), or by open sign-up when the app allows it. */
    register: (input: { email: string; password: string; token?: string; displayName?: string }) =>
      call<{ id: string; email: string }>("POST", "/register", {
        email: input.email,
        password: input.password,
        token: input.token,
        display_name: input.displayName,
        client_id: id,
      }),

    /** The page the verification link in the mail opens: it hands the token over. */
    verifyEmail: (token: string) => call<void>("POST", "/verify-email", { token }),
    /** Always answers the same, whether or not the address has an account. */
    forgotPassword: (email: string) => call<unknown>("POST", "/forgot-password", { email, client_id: id }),
    resetPassword: (token: string, newPassword: string) =>
      call<void>("POST", "/reset-password", { token, new_password: newPassword }),
    confirmEmailChange: (token: string) => call<void>("POST", "/confirm-email-change", { token }),

    changePassword: (accessToken: string, currentPassword: string, newPassword: string, mfaCode?: string) =>
      call<void>("POST", "/change-password", { current_password: currentPassword, new_password: newPassword, mfa_code: mfaCode }, accessToken),
    /** Confirm the person's password (and code) before something sensitive; good for a few minutes. */
    stepUp: (accessToken: string, password: string, mfaCode?: string) =>
      call<unknown>("POST", "/step-up", { password, mfa_code: mfaCode }, accessToken),
  };
}
