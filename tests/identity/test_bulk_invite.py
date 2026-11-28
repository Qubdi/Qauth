# SPDX-License-Identifier: Apache-2.0
"""Bulk invitation: a list or a CSV of addresses, one single-use link for each."""

import httpx
import pytest

from flows import ISSUER_HOST, project_admin, register
from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in
from qauth.identity.accounts import BULK_INVITE_MAX, parse_invite_csv


@pytest.fixture
async def c(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST)
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST
    ) as client:
        client.q, client.factory = q, session_factory  # type: ignore[attr-defined]
        yield client


def test_the_csv_is_read_by_its_email_column_or_its_first_column() -> None:
    assert parse_invite_csv("name,Email\nAnn,ann@example.com\nBo,bo@example.com\n") == [
        "ann@example.com",
        "bo@example.com",
    ]
    assert parse_invite_csv("﻿ann@example.com\n\n  bo@example.com  \n") == [
        "ann@example.com",
        "bo@example.com",
    ]
    assert parse_invite_csv("") == []


async def test_a_list_is_invited_and_the_odd_rows_are_reported(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    await make_user(c, "has@example.com")
    first = await c.post(
        "/auth/invitations", headers=bearer(root), json={"email": "twice@example.com"}
    )
    assert first.status_code == 201
    body = {
        "emails": [
            "new@example.com",
            "NEW@example.com",
            "not-an-address",
            "has@example.com",
            "twice@example.com",
        ],
        "csv": "email\nfrom-csv@example.com\n",
    }
    r = await c.post("/auth/invitations/bulk", headers=bearer(root), json=body)
    assert r.status_code == 201, r.text
    out = r.json()
    by = {x["email"]: x for x in reversed(out["results"])}  # the first row of an address wins
    assert by["new@example.com"]["status"] == "invited" and by["new@example.com"]["token"]
    assert by["from-csv@example.com"]["status"] == "invited"
    assert by["not-an-address"] == {
        **by["not-an-address"],
        "status": "failed",
        "reason": "invalid_email",
    }
    assert by["has@example.com"]["reason"] == "already_has_account"
    assert by["twice@example.com"]["reason"] == "already_invited"
    assert [x["reason"] for x in out["results"] if x["email"] == "new@example.com"] == [
        None,
        "duplicate_in_list",
    ]
    assert (out["invited"], out["skipped"], out["failed"]) == (2, 3, 1)
    # the link works, bound to its address
    token = by["new@example.com"]["token"]
    ok = await c.post(
        "/auth/register",
        json={"token": token, "email": "new@example.com", "password": PW, "display_name": "N"},
    )
    assert ok.status_code == 201, ok.text
    again = await c.post(
        "/auth/invitations/bulk", headers=bearer(root), json={"emails": ["new@example.com"]}
    )
    assert again.json()["results"][0]["reason"] == "already_has_account"


async def test_too_many_rows_and_unknown_roles_are_refused(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    many = [f"u{i}@example.com" for i in range(BULK_INVITE_MAX + 1)]
    r = await c.post("/auth/invitations/bulk", headers=bearer(root), json={"csv": "\n".join(many)})
    assert r.status_code == 422 and r.json()["error"]["code"] == "too_many_rows"
    r = await c.post(
        "/auth/invitations/bulk",
        headers=bearer(root),
        json={"emails": ["a@example.com"], "role": "nope"},
    )
    assert r.status_code == 403 or r.json()["results"][0]["reason"] == "unknown_role"
    # an app is not invited through the instance's list
    r = await c.post(
        "/auth/invitations/bulk",
        headers=bearer(root),
        json={"emails": ["a@example.com"], "scope_type": "project"},
    )
    assert r.status_code == 422


async def test_an_app_invites_its_own_people_in_bulk_and_never_administrators(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    root = await signed_in(c)
    client, _ = await register(c)
    _, admin = await project_admin(c, client)
    path = f"/auth/admin/projects/{client.client_id}/invitations/bulk"
    await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    assert (
        await c.post(path, headers=bearer(root), json={"emails": ["a@example.com"]})
    ).status_code == 403
    assert (
        await c.post(
            path, headers=bearer(admin), json={"emails": ["a@example.com"], "role": "member"}
        )
    ).status_code == 422
    r = await c.post(
        path, headers=bearer(admin), json={"csv": "email\nann@shop.example\nbo@shop.example\n"}
    )
    assert r.status_code == 201, r.text
    assert r.json()["invited"] == 2
    listed = await c.get(
        f"/auth/admin/projects/{client.client_id}/invitations", headers=bearer(admin)
    )
    mine = [i for i in listed.json() if i["email"] in ("ann@shop.example", "bo@shop.example")]
    assert len(mine) == 2 and not any(i["administrator"] or i["make_admin"] for i in mine)
    # the same list again changes nothing
    again = await c.post(path, headers=bearer(admin), json={"emails": ["ann@shop.example"]})
    assert again.json()["results"][0]["reason"] == "already_invited"


async def test_invitation_lists_can_be_paged_and_filtered_in_sql(c) -> None:  # type: ignore[no-untyped-def]
    """SRV-035, SRV-051: limit/offset and the project filter happen in the query."""
    await bootstrap(c)
    admin = await signed_in(c)
    async with c.factory() as s:
        for i in range(5):
            await c.q.invitations.create(s, email=f"p{i}@example.com")
        assert len(await c.q.invitations.list(s)) == 5
        first = await c.q.invitations.list(s, limit=2)
        rest = await c.q.invitations.list(s, limit=2, offset=2)
        assert (
            len(first) == 2 and len(rest) == 2 and not {i.id for i in first} & {i.id for i in rest}
        )
        assert await c.q.invitations.list(s, project="c_nope") == []
        assert await c.q.invitations.redemptions(s, first[0].id, limit=1) == []
    page = await c.get("/auth/invitations?limit=2&offset=4", headers=bearer(admin))
    assert page.status_code == 200 and len(page.json()) == 1
    assert (await c.get("/auth/invitations?limit=0", headers=bearer(admin))).status_code == 422


async def test_a_bulk_invitation_that_names_a_role_needs_a_fresh_step_up(c) -> None:  # type: ignore[no-untyped-def]
    """SEC-141: as for a single invitation, handing out a role by link asks for a step-up."""
    await bootstrap(c)
    root = await signed_in(c)
    body = {
        "emails": ["r1@example.com"],
        "role": "member",
        "scope_type": "workspace",
        "scope_id": "w1",
    }
    r = await c.post("/auth/invitations/bulk", headers=bearer(root), json=body)
    assert r.status_code == 403 and r.json()["error"]["code"] == "step_up_required"
    # without a role nothing weighty is handed out: no step-up needed
    plain = await c.post(
        "/auth/invitations/bulk", headers=bearer(root), json={"emails": ["r2@example.com"]}
    )
    assert plain.status_code == 201
    await c.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    ok = await c.post("/auth/invitations/bulk", headers=bearer(root), json=body)
    assert ok.status_code == 201 and ok.json()["invited"] == 1, ok.text
