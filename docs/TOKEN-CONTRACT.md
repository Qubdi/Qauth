<!-- SPDX-License-Identifier: Apache-2.0 -->
# Token contract

How an app written in any language checks who is calling it. Two ways, and you can use both:

1. **Verify the access token yourself** with qauth's public keys. Fast, offline, but a revoked token keeps working until it expires (10 minutes by default).
2. **Ask qauth** (`POST /auth/introspect`). One extra request, but revocation is seen at once, and you also get who the person is.

## 1. The access token

A JWT (RFC 7519) signed with **EdDSA (Ed25519)**. Sent by clients as `Authorization: Bearer <token>`.

Header:

| Field | Value |
|---|---|
| `alg` | `EdDSA`. Anything else must be rejected (`none`, `HS*`, `RS*`, `ES*`) |
| `kid` | Key id, used to pick the public key from the JWKS |
| `typ` | not used (the *claim* `typ` in the payload, below, is what matters) |

Claims:

| Claim | Meaning |
|---|---|
| `iss` | The issuer. Equals the `issuer` setting of the qauth instance (default `qauth`) |
| `sub` | The person's id (a UUID) |
| `typ` | Always `access`. Tokens with another `typ` (for example the MFA ticket) are **not** access tokens and must be rejected |
| `rlm` | Only on tokens of an app or group of people (not QAuth's own): the id of that pool. It must match the pool of the key that signed the token; reject a token whose `rlm` is not the pool you expect |
| `sid` | The session id |
| `sv` | The session version (informational) |
| `iat`, `exp` | Issue and expiry time, seconds since the epoch |
| `jti` | Unique token id |
| `imp` | Only during support impersonation: the id of the administrator acting as this person. Show a banner |

There are no roles, e-mail or permissions in the token, because they change while the token lives. Ask qauth for those (section 3), or call `GET /auth/me` with the token.

### The key set

`GET <qauth>/auth/jwks` (public, no authentication) returns the JWKS of QAuth's own people. **An app whose people live in their own people or group uses that app or group's key set: `GET <qauth>/auth/jwks/{realm_id}`** (the address is on the app's Connection tab). Tokens of a set of people are signed only by that app or group's keys and carry `rlm` (its people id), so another app or group's tokens do not verify. The JWKS looks like this:

```json
{"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "9f3a…", "x": "<base64url of the 32-byte public key>"}]}
```

### What a verifier must do

1. Split the token; read the header. Reject unless `alg` is exactly `EdDSA`.
2. Look up `kid` in the cached key set. If it is not there, fetch the key set again **once** (keys rotate) and look again; if it is still missing, reject. Limit forced refetches to **one every 5 seconds**, so a flood of tokens with random `kid`s cannot make you hammer qauth.
3. Verify the signature.
4. Check `iss` equals the expected issuer, `typ` equals `access`, and `sub` is present. (`sid`, `sv` and `jti` are always there but a verifier need not check them.)
5. Check `exp` is in the future and `iat` is present and not in the future, with at most **30 seconds** of clock leeway. A token without `iat` is rejected.
6. Cache the key set for at most 10 minutes, and never serve a key set older than that, even if qauth is unreachable.
7. If the key set cannot be fetched at all, **fail closed** but report it as a server-side problem (`503`/`500`), not as `401`: the caller's token may be fine, and answering `401` would hide an outage and make clients sign out.

Reject on any failure. Return the same `401` for all of them: do not tell the caller which check failed.

### API tokens

Tokens beginning with `q_` (or the configured prefix) are not JWTs. They are long-lived keys for scripts. Only qauth can check them: send them to introspection (section 3).

## 2. Revocation: what the 10 minutes mean

Verifying a JWT locally cannot see that a session was revoked, a person was disabled, or a password was changed. Such a token is accepted for at most `access_ttl` seconds longer. If your app cannot accept that for an action (deleting data, paying, changing permissions), either introspect for that action, or require a recent step-up, or shorten `access_ttl`.

## 3. Introspection

Enable by setting `introspection_secret` (a long random string) in qauth and giving the same secret to your app. Without it the instance secret is off: the endpoint answers `404` to it (an app with its own client credentials, below, is still answered).

```http
POST /auth/introspect
Authorization: Bearer <introspection secret>
Content-Type: application/json

{"token": "<access token or q_… API token>"}
```

**One app, not the whole instance.** An app that is registered as an app (an OIDC client with a secret) can authenticate with `Authorization: Basic base64(client_id:client_secret)` instead. It then gets `{"active": false}` for anyone who is not a member of its app, and the answer has no `roles` (an app keeps its own). Prefer this over the instance-wide secret for every app that is not part of the same trust boundary as qauth itself. Wrong credentials are throttled like a wrong shared secret. The TypeScript client takes `clientId` and `clientSecret` for this.

Answer for a valid token:

```json
{
  "active": true,
  "sub": "0194…",
  "token_type": "user",
  "email": "ann@example.com",
  "is_admin": false,
  "restricted": false,
  "roles": [{"role": "member", "scope_type": "workspace", "scope_id": "w1"}],
  "sid": "0194…",
  "imp": "0194…"
}
```

- `token_type` is `user` or `token`. For an API token the answer also has `token_id`, `scopes` (the permissions the token may use) and, if it is limited to one place, `bound_scope: {"type": …, "id": …}`; there is no `sid`.
- `restricted` is `true` when the person still owes MFA enrollment: treat them as signed in but not allowed to do anything else.
- `imp` appears only during impersonation.
- Answer for anything not valid right now (expired, revoked, owner disabled, wrong type, garbage, a refresh token): exactly `{"active": false}` with status `200`. No reason is ever given.

Status codes: `200` (valid or `active:false`), `401` wrong or missing secret (`{"error": {"code": "invalid_token"}}`), `404` introspection is not enabled on this instance, `429` too many wrong secrets from one address (with `Retry-After`). Treat any other status or a malformed body as "qauth is unavailable" and fail closed. Never put the secret in a log line or an error message.

Roles and permissions: for a registered app (an app), qauth owns identity only. **Your app** keeps its own roles and permissions, keyed on `sub`. The `roles` list in the answer is present only for the instance-wide secret, for apps built on the library that use qauth's own roles.

## 4. Errors a client may see

All qauth responses use `{"error": {"code": "…"}}` (see [ERRORS.md](ERRORS.md)). For token problems: `401` with `WWW-Authenticate: Bearer` and code `invalid_token` or `token_expired`.

## 5. Conformance checklist for a verifier

A verifier library should have a test for each of these:

- accepts a freshly issued token;
- rejects: `alg=none`; `HS256` signed with the public key bytes; an unknown `kid` (after one refresh); a bad signature; wrong `iss`; `typ` other than `access`; expired; issued in the future beyond leeway; missing `sub`;
- follows a key rotation (new `kid` appears) with one extra fetch;
- does not fetch the key set on every request;
- limits forced refetches under a flood of unknown `kid`s;
- reports an unreachable key set as an outage, not as `401`.

The TypeScript package in `clients/typescript` passes all of these, including a test that verifies tokens made by the real qauth library (`scripts/gen_ts_fixtures.py` regenerates those fixtures).
