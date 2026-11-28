# SPDX-License-Identifier: Apache-2.0
"""The example app, driven exactly as the documentation describes it."""

import importlib.util
from pathlib import Path

import httpx
import pytest

from http_helpers import PW, bearer

SPEC = importlib.util.spec_from_file_location(
    "example_app", Path(__file__).resolve().parents[2] / "examples" / "app.py"
)
example = importlib.util.module_from_spec(SPEC)  # type: ignore[arg-type]
SPEC.loader.exec_module(example)  # type: ignore[union-attr]


@pytest.fixture
async def client(tmp_path):  # type: ignore[no-untyped-def]
    app = example.create_app(
        f"sqlite+aiosqlite:///{tmp_path}/example.db",
        "k" * 32,
        setup_token="setup-secret-0123456789abcdef0123456789",
        cookie_secure=False,
    )
    transport = httpx.ASGITransport(app=app)
    # the lifespan runs the migration, as at real startup
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as c,
    ):
        yield c


async def sign_in(c, email):  # type: ignore[no-untyped-def]
    r = await c.post("/auth/login", json={"email": email, "password": PW})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


async def test_the_documented_flow_works_end_to_end(client) -> None:  # type: ignore[no-untyped-def]
    # first administrator, protected by the setup token
    denied = await client.post(
        "/auth/bootstrap", json={"email": "root@example.com", "password": PW}
    )
    assert denied.status_code == 403 and denied.json()["error"]["code"] == "setup_token_invalid"
    created = await client.post(
        "/auth/bootstrap",
        json={
            "email": "root@example.com",
            "password": PW,
            "setup_token": "setup-secret-0123456789abcdef0123456789",
        },
    )
    assert created.status_code == 201

    admin = await sign_in(client, "root@example.com")
    assert (await client.get("/whoami", headers=bearer(admin))).json() == {
        "email": "root@example.com",
        "kind": "user",
    }

    # the admin invites a member of workspace w1 (a role by link needs a fresh step-up)
    inviter = await sign_in(
        client, "root@example.com"
    )  # its own session, so `admin` below is not yet stepped up
    await client.post("/auth/step-up", headers=bearer(inviter), json={"password": PW})
    invite = await client.post(
        "/auth/invitations",
        headers=bearer(inviter),
        json={"role": "member", "scope_type": "workspace", "scope_id": "w1"},
    )
    token = invite.json()["token"]
    client.cookies.clear()
    reg = await client.post(
        "/auth/register", json={"token": token, "email": "ann@example.com", "password": PW}
    )
    assert reg.status_code == 201

    ann = await sign_in(client, "ann@example.com")
    note = await client.post("/w/w1/notes", headers=bearer(ann), json={"text": "hello"})
    assert note.status_code == 201 and note.json()["by"] == "ann@example.com"
    assert len((await client.get("/w/w1/notes", headers=bearer(ann))).json()) == 1
    assert (
        await client.get("/w/w2/notes", headers=bearer(ann))
    ).status_code == 403  # not her workspace
    assert (
        await client.post("/w/w2/notes", headers=bearer(ann), json={"text": "x"})
    ).status_code == 403

    # a member cannot delete (no permission), the admin can only after a step-up
    nid = note.json()["id"]
    assert (await client.delete(f"/w/w1/notes/{nid}", headers=bearer(ann))).status_code == 403
    first = await client.delete(f"/w/w1/notes/{nid}", headers=bearer(admin))
    assert first.status_code == 403 and first.json()["error"]["code"] == "step_up_required"
    assert (
        await client.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    ).status_code == 200
    assert (await client.delete(f"/w/w1/notes/{nid}", headers=bearer(admin))).status_code == 204
    assert (await client.get("/w/w1/notes", headers=bearer(admin))).json() == []


async def test_the_event_hook_fires(client, capsys) -> None:  # type: ignore[no-untyped-def]
    await client.post(
        "/auth/bootstrap",
        json={
            "email": "root@example.com",
            "password": PW,
            "setup_token": "setup-secret-0123456789abcdef0123456789",
        },
    )
    token = await sign_in(client, "root@example.com")
    capsys.readouterr()  # drop anything printed so far
    assert (await client.post("/auth/logout-all", headers=bearer(token))).status_code == 204
    printed = capsys.readouterr().out
    assert "ended for" in printed and "logout_all" in printed


def test_importing_the_example_needs_no_database() -> None:
    assert callable(example.create_app)
    assert not hasattr(example, "app")  # only created when DATABASE_URL is set
