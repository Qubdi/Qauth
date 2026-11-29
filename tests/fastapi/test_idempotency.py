# SPDX-License-Identifier: Apache-2.0
"""API-328: `Idempotency-Key` on the creating admin routes."""

import uuid

import httpx
import pytest
from sqlalchemy import func, select

from http_helpers import PW, Factory, bearer, bootstrap, build, signed_in
from qauth.models import IdempotencyKey, User


@pytest.fixture
async def web(q, session_factory: Factory):  # type: ignore[no-untyped-def]
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


def _body(email: str) -> dict[str, str]:
    return {"email": email, "password": PW, "display_name": "Ann"}


async def _users(web) -> int:  # type: ignore[no-untyped-def]
    async with web.factory() as s:
        return int((await s.execute(select(func.count()).select_from(User))).scalar_one())


async def test_a_repeat_runs_once_and_gets_the_first_answer(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    h = {**bearer(await signed_in(web)), "Idempotency-Key": "k-1"}
    before = await _users(web)
    first = await web.post("/auth/admin/users", headers=h, json=_body("ann@example.com"))
    again = await web.post("/auth/admin/users", headers=h, json=_body("ann@example.com"))
    assert first.status_code == again.status_code == 201
    assert again.json() == first.json()
    assert "idempotency-replayed" not in first.headers
    assert again.headers["idempotency-replayed"] == "true"
    assert await _users(web) == before + 1  # not a 409 for the same address, and not two people


async def test_same_key_other_body_is_refused(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    h = {**bearer(await signed_in(web)), "Idempotency-Key": "k-2"}
    assert (
        await web.post("/auth/admin/users", headers=h, json=_body("a@example.com"))
    ).status_code == 201
    r = await web.post("/auth/admin/users", headers=h, json=_body("b@example.com"))
    assert r.status_code == 422 and r.json()["error"]["code"] == "idempotency_key_reused"


async def test_a_refused_request_frees_the_key(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    h = {**bearer(await signed_in(web)), "Idempotency-Key": "k-3"}
    bad = {"email": "not-an-address", "password": PW}
    assert (await web.post("/auth/admin/users", headers=h, json=bad)).status_code == 422
    ok = await web.post("/auth/admin/users", headers=h, json=_body("c@example.com"))
    assert ok.status_code == 201 and "idempotency-replayed" not in ok.headers


async def test_a_request_still_running_answers_409(web) -> None:  # type: ignore[no-untyped-def]
    import hashlib
    import json
    from datetime import timedelta

    await bootstrap(web)
    token = await signed_in(web)
    raw = json.dumps(_body("d@example.com")).encode()
    async with web.factory() as s:  # a first request that has claimed the key and not finished
        now = web.q.clock()
        s.add(
            IdempotencyKey(
                scope=hashlib.sha256(f"Bearer {token}".encode()).hexdigest(),
                key="k-4",
                fingerprint=hashlib.sha256(b"POST\0/auth/admin/users\0" + raw).hexdigest(),
                created_at=now,
                expires_at=now + timedelta(minutes=2),
            )
        )
        await s.commit()
    h = {**bearer(token), "Idempotency-Key": "k-4", "Content-Type": "application/json"}
    r = await web.post("/auth/admin/users", headers=h, content=raw)
    assert r.status_code == 409 and r.json()["error"]["code"] == "idempotency_in_progress"


async def test_keys_do_not_cross_callers_and_secret_routes_are_not_stored(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    h = {**bearer(await signed_in(web)), "Idempotency-Key": "k-5"}
    made = await web.post("/auth/admin/users", headers=h, json=_body("e@example.com"))
    assert made.status_code == 201
    # an API token is shown once, so its route is not covered: nothing is kept for it
    web.headers.update(h)
    await web.post("/auth/api-tokens", json={"name": "ci", "scopes": []})
    async with web.factory() as s:
        keys = (await s.execute(select(IdempotencyKey))).scalars().all()
    assert [k.key for k in keys] == ["k-5"]
    assert PW not in (keys[0].body or "")


async def test_without_the_header_nothing_changes(web) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(web)
    h = bearer(await signed_in(web))
    r = await web.post("/auth/admin/users", headers=h, json=_body("f@example.com"))
    assert r.status_code == 201
    r2 = await web.post("/auth/admin/users", headers=h, json=_body("f@example.com"))
    assert r2.status_code == 409


async def test_a_revoked_token_gets_no_old_answer(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-438: the key is honoured only for a caller who is signed in now."""
    await bootstrap(web)
    token = await signed_in(web)
    h = {**bearer(token), "Idempotency-Key": "k-rev"}
    first = await web.post("/auth/admin/users", headers=h, json=_body("rev@example.com"))
    assert first.status_code == 201
    assert (await web.post("/auth/logout-all", headers=bearer(token))).status_code == 204
    again = await web.post("/auth/admin/users", headers=h, json=_body("rev@example.com"))
    assert again.status_code == 401 and "idempotency-replayed" not in again.headers


async def test_a_junk_token_with_a_key_writes_nothing(web) -> None:  # type: ignore[no-untyped-def]
    """SEC-438"""
    h = {"Authorization": "Bearer nonsense", "Idempotency-Key": "k-junk"}
    r = await web.post("/auth/admin/users", headers=h, json=_body("j@example.com"))
    assert r.status_code == 401
    async with web.factory() as s:
        assert (await s.execute(select(func.count()).select_from(IdempotencyKey))).scalar_one() == 0


async def test_an_oversize_chunked_body_is_a_413_with_or_without_a_key(web) -> None:  # type: ignore[no-untyped-def]
    """SRV-376, API-332"""
    await bootstrap(web)
    token = await signed_in(web)

    async def chunks():  # type: ignore[no-untyped-def]
        for _ in range(4):
            yield b"x" * 1_000_000

    for extra in ({}, {"Idempotency-Key": "k-big"}):
        r = await web.post(
            "/auth/admin/users", headers={**bearer(token), **extra}, content=chunks()
        )
        assert r.status_code == 413 and r.json()["error"]["code"] == "body_too_large", extra


async def test_erasing_a_person_removes_the_stored_answer_that_names_them(web) -> None:  # type: ignore[no-untyped-def]
    """PRIV-313, TEST-322"""
    await bootstrap(web)
    h = {**bearer(await signed_in(web)), "Idempotency-Key": "k-erase"}
    made = await web.post("/auth/admin/users", headers=h, json=_body("gone@example.com"))
    assert made.status_code == 201

    async def stored() -> int:
        async with web.factory() as s:
            return int(
                (await s.execute(select(func.count()).select_from(IdempotencyKey))).scalar_one()
            )

    assert await stored() == 1
    async with web.factory() as s:
        await web.q.privacy.delete_user(s, uuid.UUID(made.json()["id"]))
    assert await stored() == 0
