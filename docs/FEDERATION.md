<!-- SPDX-License-Identifier: Apache-2.0 -->
# One login for several products (optional)

By default every product has its own accounts. If you want people to sign in once and reach several products, make **one** qauth instance the central one and have the others sign in through it. This is off unless you turn it on, and nothing is shared otherwise.

```
   browser ── product A ─┐
   browser ── product B ─┼──> central qauth (the OpenID Connect provider)
   browser ── product C ─┘     one set of accounts, MFA, security log
```

Each product keeps its **own** sessions, its own roles and its own data. The central instance only proves who the person is (and tells the product which roles they hold there, if the product asks).

## Turn it on at the central instance

```
QAUTH_OIDC_PROVIDER_ENABLED=true
QAUTH_PUBLIC_URL=https://id.example.com
```

Register each product (administration, needs a fresh step-up; the secret is shown once):

```bash
curl -X POST https://id.example.com/auth/admin/oidc-clients -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name": "Shop", "redirect_uris": ["https://shop.example.com/auth/sso/central/callback"],
       "scopes": ["openid", "profile", "email", "roles"],
       "backchannel_logout_uri": "https://shop.example.com/auth/sso/central/backchannel-logout"}'
```

- Redirect addresses must match **exactly** and be `https` (or `http://localhost` for development).
- PKCE (S256) is required for every client. A client with `"public": true` has no secret and relies on PKCE alone (for apps that cannot keep a secret).

## Connect a product

**If the product is a qauth too**, add the central instance as a single sign-on provider (see [INTEGRATION.md](INTEGRATION.md)):

```bash
curl -X POST https://shop.example.com/auth/admin/sso-providers ... \
  -d '{"slug": "central", "label": "Company login", "issuer": "https://id.example.com/auth/oidc",
       "client_id": "<client id>", "client_secret": "<secret>", "scopes": "openid email profile roles"}'
```

**Any other product** uses a standard OpenID Connect library. Discovery is at `https://id.example.com/auth/oidc/.well-known/openid-configuration`. Two things to know: ID tokens are signed with **EdDSA** (Ed25519), so the library must support it (Authlib, `openid-client` 5+ and `jose` do), and there are **no refresh tokens**: the product verifies the ID token, then opens its own session.

## What the product receives

The ID token has `iss`, `sub` (the person's id), `aud`, `iat`, `exp`, `auth_time`, `nonce`, and `sid`. With scope `email`: `email`, `email_verified`. With `profile`: `name`. With `roles`: a `roles` list such as `[{"role": "member", "scope_type": "workspace", "scope_id": "w1"}]`. The product decides what each role may do in its own world. `GET /auth/oidc/userinfo` returns the same claims for the access token.

## Signing out

When someone signs out at the central instance (or their session ends), it sends an OpenID Connect **back-channel logout** to every product that signed them in and registered a `backchannel_logout_uri`. A product that is a qauth ends the matching sessions automatically. Delivery is best effort and recorded in the security log; products should also keep their own sessions short.

## Telling an app about its people

An app that keeps its own data about a person (roles, files, settings keyed on `sub`) needs to know when that person is **created**, can **no longer sign in** (disabled), can sign in **again** (enabled) or is **gone** (deleted). Give the app a `lifecycle_uri` (administration: when registering it, or `PATCH /auth/admin/oidc-clients/{client_id}` with `{"lifecycle_uri": "https://shop.example.com/qauth/events"}`; `""` turns it off). Every app in a pool is told about the people of that pool; QAuth's own people have no apps to tell.

Each event is a signed Security Event Token (RFC 8417), pushed as in RFC 8935: the request body is the token, `Content-Type: application/secevent+jwt`, and any `2xx` answer means "received". Verify it like an ID token: EdDSA, `iss` is the pool's issuer, `aud` is your client id, and the key is in the pool's key set (`/auth/jwks/{realm_id}`). `jti` is unique per event, so a repeat can be ignored.

```json
{"iss": "https://id.example.com/auth/oidc/realms/<realm>", "aud": "<client id>", "iat": 1760000000, "jti": "…",
 "events": {"urn:qauth:events:user-created": {
   "subject": {"format": "iss_sub", "iss": "https://id.example.com/auth/oidc/realms/<realm>", "sub": "<user id>"},
   "email": "ann@example.com", "name": "Ann"}}}
```

The four events are `urn:qauth:events:user-created` (with `email`, and `name` if given), `user-disabled`, `user-enabled` and `user-deleted` (the `sub` only: nothing else about the person is kept or sent). "Created" is sent when the account is made, which for self sign-up is before the address is verified.

Delivery is reliable, not instant: events are queued in the same transaction as the change and sent from the queue, in order for one app. An answer of `5xx`, a timeout or no answer is retried after 1 minute, 5 minutes, 30 minutes, 2 hours, 12 hours and then daily (8 attempts in all); `400`, `401`, `403`, `404`, `405`, `410`, `413` and `422` are final. A retry holds back the events after it for that app, so your app sees them in the order they happened. The Connection page of an app shows how many are waiting, delivered or given up on. The server delivers every 15 seconds; with several replicas this is safe. Without the server's background jobs, run `qauth deliver-app-events` every minute.

## Safety notes

- The central instance is the single point of trust: whoever controls it can sign in as anyone at every product. Protect it accordingly (MFA for administrators, an external review, backups).
- Each product keeps its own accounts, and a person's account there is created only if they were invited or already have one (qauth products stay invite-only).
- If the central instance is down, people cannot start a new sign-in at any product, but existing product sessions keep working until they end.
