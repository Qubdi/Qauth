# SPDX-License-Identifier: Apache-2.0
import pytest

from qauth.audit import redact
from qauth.config import QauthConfig


def test_short_setup_token_and_password_minimum_are_refused() -> None:
    base = {"secret_key": "k" * 32}
    with pytest.raises(ValueError, match="setup_token"):
        QauthConfig(**base, setup_token="short")
    with pytest.raises(ValueError, match="password_min_length"):
        QauthConfig(**base, password_min_length=1)
    assert QauthConfig(**base, setup_token="s" * 32).setup_token == "s" * 32


def test_redact_keeps_harmless_counters_but_blanks_credentials() -> None:
    out = redact({"api_tokens_revoked": 3, "passkey": "abc", "password": "x", "api_token": "y"})
    assert out["api_tokens_revoked"] == 3 and out["passkey"] == "abc"
    assert out["password"] == out["api_token"] == "[redacted]"


async def test_no_store_covers_responses_a_route_built_itself() -> None:
    from qauth.fastapi.net import NoStore

    async def app(scope, receive, send):  # type: ignore[no-untyped-def]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    sent: list[dict] = []  # type: ignore[type-arg]

    async def send(m):  # type: ignore[no-untyped-def]
        sent.append(m)

    async def receive():  # type: ignore[no-untyped-def]
        return {"type": "http.request"}

    mw = NoStore(app, prefix="/auth")
    await mw({"type": "http", "path": "/auth/x"}, receive, send)
    await mw({"type": "http", "path": "/other"}, receive, send)
    assert (b"cache-control", b"no-store") in sent[0]["headers"]
    assert sent[2]["headers"] == []
