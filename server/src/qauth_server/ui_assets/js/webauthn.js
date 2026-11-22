// SPDX-License-Identifier: Apache-2.0
// Browser side of security keys: the API speaks base64url strings, the browser wants ArrayBuffers.
const toBuf = (s) => { const p = s.replace(/-/g, "+").replace(/_/g, "/"); const b = atob(p + "=".repeat((4 - (p.length % 4)) % 4)); return Uint8Array.from(b, (c) => c.charCodeAt(0)).buffer; };
const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export const supported = () => !!(window.PublicKeyCredential && navigator.credentials);

function prepare(options) {
  const o = structuredClone(options);
  o.challenge = toBuf(o.challenge);
  if (o.user) o.user.id = toBuf(o.user.id);
  for (const key of ["excludeCredentials", "allowCredentials"]) if (o[key]) o[key] = o[key].map((c) => ({ ...c, id: toBuf(c.id) }));
  return o;
}
export async function create(options) {
  const cred = await navigator.credentials.create({ publicKey: prepare(options) });
  return {
    id: cred.id, rawId: toB64(cred.rawId), type: cred.type,
    response: { clientDataJSON: toB64(cred.response.clientDataJSON), attestationObject: toB64(cred.response.attestationObject), transports: cred.response.getTransports?.() || [] },
  };
}
export async function get(options) {
  const cred = await navigator.credentials.get({ publicKey: prepare(options) });
  const r = cred.response;
  return {
    id: cred.id, rawId: toB64(cred.rawId), type: cred.type,
    response: { clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData), signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : null },
  };
}
