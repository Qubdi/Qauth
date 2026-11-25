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
