// SPDX-License-Identifier: Apache-2.0
// Talks to the JSON API. The access token lives in memory only; the refresh token is an HttpOnly cookie.
export const prefix = document.querySelector('meta[name="qauth-prefix"]')?.content || "/auth";
let access = null;
let refreshing = null;

export class ApiError extends Error {
  constructor(status, body) {
    const code = body?.error?.code || "error";
    super(code);
    this.status = status; this.code = code; this.extra = body?.error || {};
  }
}
// The shell registers what to do when a session cannot be renewed (clear state, go to sign-in).
let onSessionLost = () => {};
export const setSessionLostHandler = (fn) => { onSessionLost = fn; };
// A support session (an administrator acting as someone) has no refresh token of its own: when it
// expires, the refresh cookie belongs to the administrator, so the page must stop showing the other person.
let impersonating = false;
let onImpersonationEnded = () => {};
export const setImpersonationEndedHandler = (fn) => { onImpersonationEnded = fn; };
export const setToken = (value, { impersonated = false } = {}) => { access = value; impersonating = impersonated; };

function csrf() {
  const match = document.cookie.split("; ").find((c) => c.startsWith("qauth_csrf=") || c.startsWith("__Host-qauth_csrf="));
  return match ? decodeURIComponent(match.split("=")[1]) : "";
}

// CLI-300: only a 401 means the session is gone. A 5xx, 429 or a network failure leaves the state as it
// is (the person stays in the view and can try again) and is flagged here.
let refreshUnavailable = false;

export async function refresh() {
  refreshing ??= (async () => {
    refreshUnavailable = false;
    try {
      const r = await fetch(`${prefix}/refresh`, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf() } });
      if (!r.ok) {
        if (r.status === 401) access = null; else refreshUnavailable = true;
        return false;
      }
      access = (await r.json()).access_token;
      if (impersonating) { impersonating = false; setTimeout(onImpersonationEnded, 0); }
      return true;
    } catch { refreshUnavailable = true; return false; } finally { setTimeout(() => { refreshing = null; }, 0); }
  })();
  return refreshing;
}

async function send(path, method, body, auth, extra) {
  const headers = { Accept: "application/json", ...(extra || {}) };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth && access) headers.Authorization = `Bearer ${access}`;
  // endpoints that act on the refresh cookie (logout, refresh) demand this header, so a page on
  // another site cannot trigger them; sending it everywhere is harmless
  if (method !== "GET") headers["X-CSRF-Token"] = csrf();
  try {
    return await fetch(path.startsWith("/_ui") ? path : prefix + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin" });
  } catch (err) {
    // the browser's own wording ("Failed to fetch") means nothing to a person: say it was the network
    if (err instanceof TypeError) throw new ApiError(0, { error: { code: "network" } });
    throw err;
  }
}

export async function api(path, { method = "GET", body, auth = true, raw = false, headers } = {}) {
  let r = await send(path, method, body, auth, headers);
  if (r.status === 401 && auth && !path.startsWith("/refresh")) {
    const code = (await r.clone().json().catch(() => ({})))?.error?.code;
    if (code === "invalid_token" || code === "token_expired") {
      if (await refresh()) r = await send(path, method, body, auth, headers);
      else if (!refreshUnavailable) onSessionLost();
    }
  }
  if (raw && r.ok) return r;
  let data = null;
  if (r.status !== 204) data = await r.json().catch(() => null);
  if (!r.ok) {
    const err = new ApiError(r.status, data);
    err.retryAfter = r.headers.get("Retry-After");
    throw err;
  }
  return data;
}
