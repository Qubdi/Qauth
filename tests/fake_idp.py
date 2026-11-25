# SPDX-License-Identifier: Apache-2.0
"""A tiny OpenID Connect provider for tests: discovery, keys, and the token endpoint.

It checks what a real provider checks (client secret, redirect URI, PKCE verifier, one-use codes),
so a bug in qauth's requests shows up as a failed exchange.
"""

import base64
import hashlib
import json
import secrets
import time
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

_KEYS: dict[str, Any] = {}


def rsa_key(name: str) -> Any:
    if name not in _KEYS:
        _KEYS[name] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return _KEYS[name]


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class FakeIdp:
    issuer = "https://idp.example.com"

    def __init__(
        self, client_id: str = "qauth-client", client_secret: str = "idp-client-secret"
    ) -> None:
        self.client_id, self.client_secret = client_id, client_secret
        self.kid, self.key = "key-1", rsa_key("idp-1")
        self.codes: dict[str, dict[str, Any]] = {}
        self.tokens_issued = 0
        self.jwks_fetches = 0
        self.fail_token_endpoint = False
        self.basic_auth_only = False  # advertise (and require) client_secret_basic
        self.now = time.time()  # tests that move qauth's clock set this to the same moment

    # ---- keys ----

    def jwk(self, key: Any = None, kid: str | None = None) -> dict[str, Any]:
        public = (key or self.key).public_key().public_numbers()
        size = (public.n.bit_length() + 7) // 8
        return {
            "kty": "RSA",
            "use": "sig",
            "alg": "RS256",
            "kid": kid or self.kid,
            "n": b64(public.n.to_bytes(size, "big")),
            "e": b64(public.e.to_bytes(3, "big")),
        }

    def rotate_key(self) -> None:
        self.kid, self.key = "key-2", rsa_key("idp-2")

    # ---- the browser step ----

    def authorize(
        self, url: str, *, sub: str, email: str | None, verified: bool = True, **extra: Any
    ) -> str:
        """What the provider does after the person logs in: remember the request, hand back a code."""
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert query["response_type"] == "code" and query["client_id"] == self.client_id
        assert query["code_challenge_method"] == "S256" and query["state"] and query["nonce"]
        code = secrets.token_urlsafe(16)
        self.codes[code] = {
            "query": query,
            "sub": sub,
            "email": email,
            "verified": verified,
            **extra,
        }
        return code

    # ---- tokens ----

    def make_token(
        self,
        claims: dict[str, Any],
        *,
        alg: str = "RS256",
        key: Any = None,
        kid: str | None = None,
        secret: str | None = None,
    ) -> str:
        headers = {"kid": kid or self.kid}
        if alg == "none":
            header = b64(json.dumps({"alg": "none", "typ": "JWT"}).encode())
            return f"{header}.{b64(json.dumps(claims).encode())}."
        if alg.startswith("HS"):
            return jwt.encode(claims, secret or self.client_secret, algorithm=alg, headers=headers)
        return jwt.encode(claims, key or self.key, algorithm=alg, headers=headers)

    def id_claims(self, entry: dict[str, Any], **overrides: Any) -> dict[str, Any]:
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "aud": self.client_id,
            "sub": entry["sub"],
            "iat": int(self.now),
            "auth_time": int(self.now),
            "exp": int(self.now) + 300,
            "nonce": entry["query"]["nonce"],
            "sid": entry.get("sid", f"idp-session-{entry['sub']}"),
        }
        if entry["email"] is not None:
            claims["email"], claims["email_verified"] = entry["email"], entry["verified"]
        claims.update(entry.get("name") and {"name": entry["name"]} or {})
        claims.update(entry.get("claims", {}))
        claims.update(overrides)
        return {k: v for k, v in claims.items() if v is not None}

    def logout_token(self, **overrides: Any) -> str:
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "aud": self.client_id,
            "iat": int(self.now),
            "jti": secrets.token_hex(8),
            "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        }
        claims.update(overrides)
        return self.make_token({k: v for k, v in claims.items() if v is not None})

    # ---- the server ----

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json={
                    "issuer": self.issuer,
                    "authorization_endpoint": f"{self.issuer}/authorize",
                    "token_endpoint": f"{self.issuer}/token",
                    "jwks_uri": f"{self.issuer}/jwks",
                    **(
                        {"token_endpoint_auth_methods_supported": ["client_secret_basic"]}
                        if self.basic_auth_only
                        else {}
                    ),
                },
            )
        if path == "/jwks":
            self.jwks_fetches += 1
            return httpx.Response(200, json={"keys": [self.jwk()]})
        if path == "/token" and request.method == "POST":
            if self.fail_token_endpoint:
                return httpx.Response(500)
            form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
            entry = self.codes.pop(form.get("code", ""), None)  # a code works once
            if self.basic_auth_only:
                import base64

                got = request.headers.get("authorization", "")
                want = base64.b64encode(f"{self.client_id}:{self.client_secret}".encode()).decode()
                if got != f"Basic {want}" or "client_secret" in form:
                    return httpx.Response(401, json={"error": "invalid_client"})
                form["client_secret"] = self.client_secret
            if entry is None or form.get("client_secret") != self.client_secret:
                return httpx.Response(400, json={"error": "invalid_grant"})
            challenge = b64(hashlib.sha256(form.get("code_verifier", "").encode()).digest())
            if (
                challenge != entry["query"]["code_challenge"]
                or form.get("redirect_uri") != entry["query"]["redirect_uri"]
            ):
                return httpx.Response(400, json={"error": "invalid_grant"})
            self.tokens_issued += 1
            make = entry.get("make_token")
            token = make(self, entry) if make else self.make_token(self.id_claims(entry))
            return httpx.Response(
                200, json={"id_token": token, "access_token": "unused", "token_type": "Bearer"}
            )
        return httpx.Response(404)
