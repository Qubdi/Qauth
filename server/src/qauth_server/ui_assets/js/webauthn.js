// SPDX-License-Identifier: Apache-2.0
import { S } from "./strings.js";
// Browser side of security keys: the API speaks base64url strings, the browser wants ArrayBuffers.
const toBuf = (s) => { const p = s.replace(/-/g, "+").replace(/_/g, "/"); const b = atob(p + "=".repeat((4 - (p.length % 4)) % 4)); return Uint8Array.from(b, (c) => c.charCodeAt(0)).buffer; };
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export const supported = () => !!(window.PublicKeyCredential && navigator.credentials);

// CLI-078: the browser's own JSON helpers do the base64url work where they exist; the hand-written
// conversion below stays as the fallback for older browsers.
function prepare(options, kind) {
  const parse = window.PublicKeyCredential?.[kind === "create" ? "parseCreationOptionsFromJSON" : "parseRequestOptionsFromJSON"];
  if (typeof parse === "function") {
    try { return parse.call(PublicKeyCredential, options); } catch { /* fall through to the manual conversion */ }
  }
  const o = structuredClone(options);
  o.challenge = toBuf(o.challenge);
  if (o.user) o.user.id = toBuf(o.user.id);
  for (const key of ["excludeCredentials", "allowCredentials"]) if (o[key]) o[key] = o[key].map((c) => ({ ...c, id: toBuf(c.id) }));
  return o;
}
/** A failure from the browser's key prompt, with wording a person can act on. */
export class KeyError extends Error {}
async function ask(call) {
  try { return await call(); } catch (err) {
    throw new KeyError(S.webauthn[err?.name] || S.webauthn.default);
  }
}
export async function create(options) {
  const cred = await ask(() => navigator.credentials.create({ publicKey: prepare(options, "create") }));
  return {
    id: cred.id, rawId: toB64(cred.rawId), type: cred.type,
    response: { clientDataJSON: toB64(cred.response.clientDataJSON), attestationObject: toB64(cred.response.attestationObject), transports: cred.response.getTransports?.() || [] },
  };
}
/** Can the browser offer passkeys in the autofill list of a text field (conditional mediation)? */
export async function conditionalAvailable() {
  try { return supported() && !!PublicKeyCredential.isConditionalMediationAvailable && (await PublicKeyCredential.isConditionalMediationAvailable()); } catch { return false; }
}
/** `conditional`: wait quietly until the person picks a passkey from the autofill list; `signal` ends the wait. */
export async function get(options, { conditional = false, signal } = {}) {
  const cred = await ask(() => navigator.credentials.get({ publicKey: prepare(options, "get"), ...(conditional ? { mediation: "conditional" } : {}), ...(signal ? { signal } : {}) }));
  const r = cred.response;
  return {
    id: cred.id, rawId: toB64(cred.rawId), type: cred.type,
    response: { clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData), signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : null },
  };
}
/** CLI-079: tell the password manager that a passkey it offered is not known here (removed or never ours),
 *  so it stops offering it. Where the browser has no Signal API this does nothing. */
export async function signalUnknown(credentialId) {
  try {
    if (window.PublicKeyCredential?.signalUnknownCredential) {
      await PublicKeyCredential.signalUnknownCredential({ rpId: location.hostname, credentialId });
    }
  } catch { /* a hint only */ }
}
