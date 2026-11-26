# SPDX-License-Identifier: Apache-2.0
"""Audit Low fix SRV-067: a provider that is down is not asked again for a few seconds."""

from types import SimpleNamespace

import pytest


async def test_discovery_failures_are_remembered_briefly(q) -> None:  # type: ignore[no-untyped-def]
    calls = 0

    async def down(url: str):  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        raise ValueError("connection refused")

    q.sso._get_json = down
    provider = SimpleNamespace(issuer="https://idp.example.com")
    for _ in range(5):
        with pytest.raises(ValueError):
            await q.sso.discovery(provider)
    assert calls == 1  # the other four did not touch the network
    with pytest.raises(ValueError):
        await q.sso.discovery(provider, fresh=True)  # the admin's test button always asks
    assert calls == 2
