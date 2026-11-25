# SPDX-License-Identifier: Apache-2.0
"""Helpers several test files share: an OpenID Connect client's side of the flow, apps and groups, the first
administrator of a pool, one-time codes, and passkey registration. Plain functions, so a test file imports what it
needs. (Fixtures live in conftest.py; the HTTP helpers in http_helpers.py.)"""

import base64
import hashlib
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pyotp

from http_helpers import PW, bearer, group_id, make_user, pool_user, signed_in
from qauth import RequestContext
from virtual_authenticator import VirtualAuthenticator

HOME = RequestContext(ip="198.51.100.1")


ISSUER_HOST = "https://id.example.com"
ISSUER = f"{ISSUER_HOST}/auth/oidc"
REDIRECT = "https://shop.example.com/callback"
VERIFIER = "v" * 64


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


CHALLENGE = b64(hashlib.sha256(VERIFIER.encode()).digest())


def authorize_params(client_id: str, **kw: str) -> dict[str, str]:
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "scope": "openid email",
        "state": "st-1",
        "nonce": "no-1",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }
    params.update(kw)
    return {k: v for k, v in params.items() if v is not None}


def location(response: httpx.Response) -> tuple[str, dict[str, str]]:
    parts = urlsplit(response.headers["location"])
    return f"{parts.scheme}://{parts.netloc}{parts.path}", {
        k: v[0] for k, v in parse_qs(parts.query).items()
    }


async def get_code(idp, client_id: str, **kw: str) -> str:  # type: ignore[no-untyped-def]
    r = await idp.get("/auth/oidc/authorize", params=authorize_params(client_id, **kw))
    assert r.status_code == 302, r.text
    url, query = location(r)
    assert url == REDIRECT and query["state"] == "st-1"
    return query["code"]


async def token(idp, client, secret, code, **kw):  # type: ignore[no-untyped-def]
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": REDIRECT,
        "code_verifier": VERIFIER,
        **kw,
    }
    if secret is not None and "client_secret" not in kw:
        form["client_secret"] = secret
    form["client_id"] = client.client_id
    return await idp.post("/auth/oidc/token", data=form)


def issuer_for(realm_id):  # type: ignore[no-untyped-def]
    """The issuer a pool's tokens carry (QAuth's own pool uses the plain one)."""
    from qauth.models import INSTANCE_REALM_ID

    return ISSUER if realm_id == INSTANCE_REALM_ID else f"{ISSUER}/realms/{realm_id}"


def verify_id_token(idp, token_str: str, client_id: str) -> dict:  # type: ignore[no-untyped-def,type-arg]
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    kid = jwt.get_unverified_header(token_str)["kid"]
    realm_id = idp.q.keys._kid_realm[kid]  # the pool whose key signed it
    key = idp.q.keys._rings[realm_id].keys[kid].public_key()
    assert isinstance(key, Ed25519PublicKey)
    return jwt.decode(
        token_str,
        key,
        algorithms=["EdDSA"],
        audience=client_id,
        issuer=issuer_for(realm_id),  # each pool is its own issuer
        options={"verify_exp": False, "verify_iat": False},
    )


async def register(idp, **kw):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        args = {
            "name": "Shop",
            "redirect_uris": [REDIRECT],
            "scopes": ["openid", "profile", "email"],
        }
        made = await idp.q.oidc.create_client(
            s, **{**args, "realm_id": await group_id(idp), **kw}
        )
        # most of these tests are about the protocol, not membership: let everyone in
        await idp.q.projects.update(s, made[0].client_id, access="everyone")
        idp.last_client = made[0].client_id  # people sign in among its pool
        return made


async def sign_in_here(idp, email="ann@example.com", *, verified=False):  # type: ignore[no-untyped-def]
    # with an app registered the person belongs to its pool; without one, to QAuth's own
    make = pool_user if getattr(idp, "last_client", None) else make_user
    user = await make(idp, email, must_change_password=False)
    if verified:  # what the central instance vouches for in its ID tokens
        async with idp.factory() as s:
            await idp.q.recovery.admin_mark_verified(s, user.id)
    r = await idp.post(
        "/auth/login",
        json={"email": email, "password": PW, "client_id": getattr(idp, "last_client", None)},
    )
    assert r.status_code == 200, r.text
    return user


async def app_in(idp, name, realm_id=None):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        client, _ = await idp.q.oidc.create_client(
            s, name=name, redirect_uris=[REDIRECT], scopes=["openid", "email"], realm_id=realm_id
        )
        await idp.q.projects.update(s, client.client_id, access="everyone")
        return client


async def group(idp, name="Suite"):  # type: ignore[no-untyped-def]
    async with idp.factory() as s:
        return (await idp.q.realms.create_group(s, name)).id


async def person(idp, email, realm_id, **kw):  # type: ignore[no-untyped-def]
    return await make_user(idp, email, realm_id=realm_id, must_change_password=False, **kw)


async def pool_boss(idp, shop):  # type: ignore[no-untyped-def]
    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    inv = await idp.post(
        f"/auth/admin/projects/{shop.client_id}/first-admin",
        headers=bearer(root),
        json={"email": "boss@shop.example.com"},
    )
    await idp.post(
        "/auth/register",
        json={"token": inv.json()["token"], "email": "boss@shop.example.com", "password": PW},
    )
    boss = await signed_in(idp, "boss@shop.example.com", shop.client_id)
    await idp.post("/auth/step-up", headers=bearer(boss), json={"password": PW})
    return root, boss


async def project_admin(idp, *clients):  # type: ignore[no-untyped-def]
    """Dana: an administrator of the given projects only. Not an instance administrator."""
    dana = await pool_user(idp, "dana@example.com", must_change_password=False)
    async with idp.factory() as s:
        for c in clients:
            await idp.q.projects.add_member(s, c.client_id, dana.id, administrator=True)
    return dana, await signed_in(idp, "dana@example.com", idp.last_client)


def code_at(secret: str, clock, offset: int = 0) -> str:  # type: ignore[no-untyped-def]
    return pyotp.TOTP(secret).at(int(clock().timestamp()) + offset * 30)


async def add_key(q, s, principal, authenticator=None, name="YubiKey"):  # type: ignore[no-untyped-def]
    authenticator = authenticator or VirtualAuthenticator()
    options, state = await q.passkeys.registration_options(s, principal)
    done = await q.passkeys.register(
        s, principal, state=state, credential=authenticator.create(options), name=name
    )
    return authenticator, done


async def service_signed_in(q, s, email="ann@example.com", step_up=True, **kw):  # type: ignore[no-untyped-def]
    user = await q.accounts.create_user(
        s, email=email, password=PW, must_change_password=False, send_verification=False, **kw
    )
    login = await q.sessions.login(s, email=email, password=PW, ctx=HOME)
    principal = await q.sessions.authenticate(s, login.tokens.access_token)
    if step_up:
        await q.stepup.perform(s, principal, password=PW)
        principal = await q.sessions.authenticate(s, login.tokens.access_token)
    return user, principal, login.tokens
