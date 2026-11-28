# SPDX-License-Identifier: Apache-2.0
"""TEST-317: the TypeScript client's interop fixtures still match what the Python library issues now.

The signing key and the token ids are random, so a regenerated file never matches byte for byte. What must
match is the shape (headers and claims) and that the committed tokens verify with the committed key set.
"""

import asyncio
import base64
import importlib.util
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "gen_ts_fixtures", ROOT / "scripts" / "gen_ts_fixtures.py"
)
gen = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
spec.loader.exec_module(gen)  # type: ignore[union-attr]
COMMITTED = json.loads((ROOT / "clients/typescript/test/fixtures/qauth-tokens.json").read_text())
TOKENS = ("access", "mfa_ticket", "expired", "impersonated")


def b64(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def parts(token: str) -> tuple[dict, dict]:
    head, body, _ = token.split(".")
    return json.loads(b64(head)), json.loads(b64(body))


def test_the_committed_fixtures_have_the_shape_the_library_issues_now() -> None:
    fresh = asyncio.run(gen.build())
    assert fresh.keys() == COMMITTED.keys()
    assert fresh["now"] == COMMITTED["now"] and fresh["issuer"] == COMMITTED["issuer"]
    for name in TOKENS:
        (fh, fc), (ch, cc) = parts(fresh[name]), parts(COMMITTED[name])
        assert fh.keys() == ch.keys() and fh["alg"] == ch["alg"] == "EdDSA", name
        assert fc.keys() == cc.keys(), name
        for stable in ("iss", "typ", "sv", "imp"):
            assert fc.get(stable) == cc.get(stable), (name, stable)
        assert fc["exp"] - fc["iat"] == cc["exp"] - cc["iat"], name
    assert [k.keys() for k in fresh["jwks"]["keys"]] == [
        k.keys() for k in COMMITTED["jwks"]["keys"]
    ]


def test_the_committed_tokens_verify_with_the_committed_key_set() -> None:
    keys = {k["kid"]: k for k in COMMITTED["jwks"]["keys"]}
    for name in TOKENS:
        token = COMMITTED[name]
        head, body, sig = token.split(".")
        jwk = keys[parts(token)[0]["kid"]]
        Ed25519PublicKey.from_public_bytes(b64(jwk["x"])).verify(
            b64(sig), f"{head}.{body}".encode()
        )
