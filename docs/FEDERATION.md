<!-- SPDX-License-Identifier: Apache-2.0 -->
# One login for several products (optional)

By default every product has its own accounts. If you want people to sign in once and reach several products, make **one** qauth instance the central one and have the others sign in through it. This is off unless you turn it on, and nothing is shared otherwise.

```
   browser ── product A ─┐
   browser ── product B ─┼──> central qauth (the OpenID Connect provider)
   browser ── product C ─┘     one set of accounts, MFA, security log
```

Each product keeps its **own** sessions, its own roles and its own data. The central instance only proves who the person is (it never says what they may do: that is the product's own business, keyed on `sub`).

## Turn it on at the central instance

```
QAUTH_OIDC_PROVIDER_ENABLED=true
QAUTH_PUBLIC_URL=https://id.example.com
```

Register each product (administration, needs a fresh step-up; the secret is shown once):

```bash
curl -X POST https://id.example.com/auth/admin/oidc-clients -H "Authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name": "Shop", "redirect_uris": ["https://shop.example.com/auth/sso/central/callback"],
       "scopes": ["openid", "profile", "email"],
       "backchannel_logout_uri": "https://shop.example.com/auth/sso/central/backchannel-logout"}'
```

- Redirect addresses must match **exactly** and be `https` (or `http://localhost` for development).
- PKCE (S256) is required for every client. A client with `"public": true` has no secret and relies on PKCE alone (for apps that cannot keep a secret).

## Connect a product

**If the product is a qauth too**, add the central instance as a single sign-on provider (see [INTEGRATION.md](INTEGRATION.md)):

```bash
curl -X POST https://shop.example.com/auth/admin/sso-providers ... \
  -d '{"slug": "central", "label": "Company login", "issuer": "https://id.example.com/auth/oidc",
       "client_id": "<client id>", "client_secret": "<secret>", "scopes": "openid email profile"}'
```

**Any other product** uses a standard OpenID Connect library. Discovery is at `https://id.example.com/auth/oidc/.well-known/openid-configuration`. Things to know: ID tokens are signed with **EdDSA** (Ed25519), so the library must support it (Authlib, `openid-client` 5+ and `jose` do); and the product verifies the ID token, then opens its own session. A product that wants to stay signed in past the short access token asks for `offline_access` (see "Staying signed in").

## What the product receives

The ID token has `iss`, `sub` (the person's id), `aud`, `iat`, `exp`, `auth_time`, `nonce`, and `sid`. With scope `email`: `email`, `email_verified`. With `profile`: `name`. There is no `roles` claim: the product decides what a person may do in its own world, keyed on `sub`. (The `roles` scope was removed; asking for it is ignored.) `GET /auth/oidc/userinfo` returns the same claims for the access token.

## Staying signed in: refresh tokens

An app registered with the `offline_access` scope (tick "stay signed in" when adding it, or "Allow refresh tokens" on its Connection page) that asks for `offline_access` at the authorization endpoint gets a `refresh_token` next to the access token. Trade it at the token endpoint:

```
POST /auth/oidc/token   grant_type=refresh_token&refresh_token=qor_…&client_id=…&client_secret=…   (optional: scope=<a subset>)
```

The answer has a new access token, a new ID token (no `nonce`, the same `auth_time` and `sid`) and a **new refresh token**; keep the new one, the old one is spent. Rules:
- **Bound to the sign-in it came from.** It works while that session lives and using it counts as activity, so an app that keeps refreshing keeps the person signed in (until the session's absolute limit, `session_max_age`). It stops when the person signs out, changes or resets their password, is disabled or deleted, or the session is revoked; and an unused token expires after `oidc_refresh_ttl` (30 days).
- **The app's rules apply again** each time: if the app became members-only or demands two-step and this sign-in does not meet it, the answer is `invalid_grant` and the person signs in again.
- **Copies are caught.** A spent token presented again after a short grace window (`refresh_grace`, for a retry after a lost answer) withdraws everything the app holds for that sign-in (`oidc.refresh_reuse` in the log).
- A narrower `scope` is allowed, a wider one is `invalid_scope`. Public clients (PKCE only) get refresh tokens too; for them the token is the only credential, so keep it out of reach of scripts.

## Withdrawing a token (revocation)

`POST /auth/oidc/revoke` with `token=<refresh token>` and the client's credentials (RFC 7009) withdraws it and everything else the app holds for that sign-in. The answer is `200` also for a token that is not known. An access token cannot be withdrawn on its own (`unsupported_token_type`): it expires in ten minutes and stops working at once when the session ends.

## Ending the session from the app (RP-initiated logout)

An app sends the browser to the `end_session_endpoint` (`/auth/oidc/logout`, in discovery) to sign the person out here:

```
GET /auth/oidc/logout?id_token_hint=<the ID token>&post_logout_redirect_uri=https://shop.example.com/signed-out&state=abc
```

- `id_token_hint` is required: it proves which app and which sign-in, so nobody can be signed out by a link. An expired ID token is fine; a token that is not ours is `invalid_request`.
- The sign-in named by the hint ends, and so does the browser's own sign-in if it is the same person; every app that signed in through them is told by back-channel logout, and their refresh tokens stop.
- `post_logout_redirect_uri` must be one of the addresses registered for the app (`post_logout_redirect_uris`, set when adding it or on its Connection page); anything else is refused, never redirected to. `state` is passed back. Without an address the browser goes to QAuth's sign-in page.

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
