<!-- SPDX-License-Identifier: Apache-2.0 -->
# @qubdi/qauth-client

Verify qauth access tokens (EdDSA JWTs) in a Node.js product, and call qauth's introspection endpoint. One runtime dependency: [`jose`](https://github.com/panva/jose). Node >= 20, ES modules.

It implements [docs/TOKEN-CONTRACT.md](../../docs/TOKEN-CONTRACT.md) and nothing looser: only `EdDSA` is accepted, the key is chosen by `kid`, and `iss`, `typ === "access"`, `sub`, `exp` and `iat` are checked (30 s leeway by default).

## Install

```sh
npm install @qubdi/qauth-client
```

## Which key set: QAuth's own, or your pool's

qauth keeps separate **pools of people**, and each pool signs with its own keys. If your product's people are QAuth's own, use `https://qauth.example/auth/jwks`. If your product is an app (or a group of apps) with its own people, use **its pool's key set** (the address is on the app's Connection tab in qauth): a token of another pool then fails to verify.

```ts
import { createVerifier, jwksUrlFor } from "@qubdi/qauth-client";

const verifier = createVerifier({
  jwksUrl: jwksUrlFor("https://qauth.example", "<your realm id>"),   // .../auth/jwks/<realm id>
  issuer: "qauth",
  realmId: "<your realm id>",   // optional second check: the token's `rlm` must be this pool
});
```

Tokens of a pool carry `rlm` (the pool id); `claims.rlm` is absent for QAuth's own people. With `realmId` set, a token without that exact `rlm` is refused even if the wrong key set was configured by mistake.

## Express

```ts
import express from "express";
import { createVerifier, expressMiddleware } from "@qubdi/qauth-client";

const verifier = createVerifier({ jwksUrl: "https://qauth.example/auth/jwks", issuer: "qauth" });
const app = express();
app.use("/api", expressMiddleware(verifier));
app.get("/api/me", (req, res) => res.json({ id: req.auth.sub }));   // req.auth: AccessClaims
app.listen(3000);
```

(In TypeScript, declare `auth?: AccessClaims` on `Express.Request` to type `req.auth`.)

## Fastify

```ts
import Fastify from "fastify";
import { createVerifier, fastifyPreHandler } from "@qubdi/qauth-client";

const verifier = createVerifier({ jwksUrl: "https://qauth.example/auth/jwks", issuer: "qauth" });
const app = Fastify();
app.get("/me", { preHandler: fastifyPreHandler(verifier) }, async (request) => ({ id: request.auth.sub }));
```

On any failure both helpers answer `401` with `WWW-Authenticate: Bearer` and `{"error":{"code":"invalid_token"}}` (or `token_expired`). If the key set cannot be fetched (an outage, not a bad token) they do not answer 401: Express calls `next(err)`, Fastify throws, with a `KeySetError`.

## Without a framework

```ts
import { bearerToken, TokenError } from "@qubdi/qauth-client";

try {
  const claims = await verifier.verify(bearerToken(req.headers.authorization) ?? "");
} catch (e) {
  if (e instanceof TokenError) { /* e.code is "invalid_token" or "token_expired"; message never says why */ }
}
```

`createVerifier` options: `jwksUrl`, `issuer`, `realmId`, `leewaySeconds` (30), `cacheSeconds` (600, and never more than 600), `fetch`. Redirects are not followed and a key set that announces more than 256 KB is refused. The key set is cached; an unknown `kid` triggers one refetch (at most one per 5 seconds, so a flood of bad tokens cannot hammer qauth) and is then rejected.

## Strict revocation with introspection

A locally verified token cannot see a revoked session. For actions that cannot wait, ask qauth (needs `introspection_secret` configured on qauth):

```ts
import { createIntrospector, IntrospectionError } from "@qubdi/qauth-client";

const introspector = createIntrospector({
  url: "https://qauth.example/auth/introspect",
  secret: process.env.QAUTH_INTROSPECTION_SECRET!,
});

const result = await introspector.introspect(token);   // also accepts q_... API tokens
if (!result.active) throw new Error("not signed in");
console.log(result.roles, result.is_admin, result.restricted);
```

For an app registered as an OIDC client, prefer its own credentials: pass `clientId` and `clientSecret` instead of `secret`. They are sent as Basic, and the answer is `{active: false}` for anyone who is not a member of that app.

`createIntrospector` refuses an `http:` url (the secret goes with every call) except for localhost; pass `allowInsecureHttp: true` on a trusted private network. Redirects are not followed.

`IntrospectionError.code` is `unauthorized` (401), `rate_limited` (429, see `retryAfterSeconds`), `disabled` (404), `unavailable` (network, 5xx) or `bad_response`. Messages never contain the secret. Roles are resolved by your product, keyed on `sub`. For an app registered as a project the answer has no `roles`; QAuth only says who the person is.

## The 10-minute caveat

Verifying a JWT locally cannot notice that a session was revoked, a person disabled or a password changed. Such a token stays accepted for up to `access_ttl` (10 minutes by default). If your product cannot accept that for an action (deleting data, paying, changing permissions), introspect for that action, require a recent step-up, or shorten `access_ttl`. See [docs/TOKEN-CONTRACT.md](../../docs/TOKEN-CONTRACT.md), section 2.

## License

Apache-2.0.
