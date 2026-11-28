# SPDX-License-Identifier: Apache-2.0
"""Administrator reports: counts computed from users, sessions and the audit log."""

import csv
import io

import httpx
import pytest

from http_helpers import PW, Factory, bearer, bootstrap, build, make_user, signed_in


@pytest.fixture
async def c(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth()
    app, _kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c:
        c.q, c.factory = q, session_factory  # type: ignore[attr-defined]
        yield c


async def test_the_overview_counts_people_sign_ins_and_assurance(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    await make_user(c, "ann@example.com", must_change_password=False)
    await make_user(c, "bob@example.com", must_change_password=False)
    admin = await signed_in(c)
    await signed_in(c, "ann@example.com")
    await c.post(
        "/auth/login", json={"email": "bob@example.com", "password": "wrong password here"}
    )

    r = await c.get("/auth/admin/reports?days=7", headers=bearer(admin))
    assert r.status_code == 200, r.text
    rep = r.json()
    assert rep["days"] == 7 and set(rep) >= {
        "people",
        "sign_ins",
        "assurance",
        "registration",
        "apps",
        "roles",
        "events",
    }
    people = rep["people"]
    assert people["total"] == 3 and people["active"] == 3 and people["admins"] == 1
    assert people["with_2fa"] == 0 and people["signed_in"] == 2 and people["inactive"] == 1
    s = rep["sign_ins"]
    assert s["ok"] == 2 and s["failed"] == 1 and s["failed_percent"] == 33
    assert len(s["by_day"]) == 8 and sum(d["ok"] for d in s["by_day"]) == 2
    assert s["by_method"] == [{"method": "password", "count": 2}]
    assert rep["assurance"]["aal1"] == 2 and rep["assurance"]["aal2"] == 0
    assert rep["registration"]["mode"] == "invite_only"
    assert any(e["event"] == "auth.sign_in" and e["ok"] == 2 for e in rep["events"])


async def test_the_period_is_limited(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    for days in (0, 91, -3):
        r = await c.get(f"/auth/admin/reports?days={days}", headers=bearer(admin))
        assert r.status_code == 422 and r.json()["error"]["code"] in (
            "invalid_request",
            "invalid_report_period",
        )


async def test_reports_download_as_spreadsheets_without_formula_injection(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    await make_user(c, "evil@example.com", display_name="=HYPERLINK(1)", must_change_password=False)
    admin = await signed_in(c)
    await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    for kind in ("sign_ins", "people", "apps", "events"):
        r = await c.get(f"/auth/admin/reports/export?kind={kind}&days=30", headers=bearer(admin))
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv"), kind
        assert f"qauth-{kind}.csv" in r.headers["content-disposition"]
    rows = list(
        csv.reader(
            io.StringIO(
                (await c.get("/auth/admin/reports/export?kind=people", headers=bearer(admin))).text
            )
        )
    )
    assert rows[0][0] == "email" and len(rows) == 3
    assert any(row[1] == "'=HYPERLINK(1)" for row in rows)  # a spreadsheet will not run it
    assert (
        await c.get("/auth/admin/reports/export?kind=nope", headers=bearer(admin))
    ).status_code == 404


async def test_reports_need_the_audit_permission(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    await make_user(c, "plain@example.com", must_change_password=False)
    plain = await signed_in(c, "plain@example.com")
    for path in ("/auth/admin/reports", "/auth/admin/reports/export?kind=people"):
        assert (await c.get(path, headers=bearer(plain))).status_code == 403
        assert (await c.get(path)).status_code == 401
    assert PW  # the helpers sign in with the shared test password


async def test_the_people_export_needs_user_management_and_every_export_is_recorded(c) -> None:  # type: ignore[no-untyped-def]
    from sqlalchemy import select

    from qauth.models import AuditLog

    await bootstrap(c)
    ann = await make_user(c, "ann@example.com", must_change_password=False)
    admin = await signed_in(c)
    c.q.registry.set_role("auditor", ["qauth.audit.read"])
    aud = await make_user(c, "aud@example.com", must_change_password=False)
    async with c.factory() as s:
        await c.q.rbac.assign(s, aud.id, "auditor")
    auditor = await signed_in(c, "aud@example.com")
    await c.post("/auth/step-up", headers=bearer(auditor), json={"password": PW})
    await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    # reading the audit log does not reach the list of people and the administrator flag
    assert (
        await c.get("/auth/admin/reports/export?kind=people", headers=bearer(auditor))
    ).status_code == 403
    assert (
        await c.get("/auth/admin/reports/export?kind=events", headers=bearer(auditor))
    ).status_code == 200
    assert (
        await c.get("/auth/admin/reports/export?kind=people", headers=bearer(admin))
    ).status_code == 200
    await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    assert (
        await c.get(f"/auth/admin/users/{ann.id}/export", headers=bearer(admin))
    ).status_code == 200
    assert (await c.get("/auth/admin/audit/export", headers=bearer(admin))).status_code == 200
    async with c.factory() as s:
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "data.exported")))
            .scalars()
            .all()
        )
    kinds = sorted(r.details["kind"] for r in rows)
    assert kinds == ["audit", "report:events", "report:people", "user_data"]
    assert [r.target_id for r in rows if r.details["kind"] == "user_data"] == [str(ann.id)]


async def test_exports_are_not_cached(c) -> None:  # type: ignore[no-untyped-def]
    await bootstrap(c)
    admin = await signed_in(c)
    r = await c.get("/auth/admin/reports/export?kind=events", headers=bearer(admin))
    assert r.headers["cache-control"] == "no-store"


async def test_a_cut_people_export_says_so(c, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """SRV-105: past the row cap the file ends with a note instead of silently stopping."""
    from qauth.operations import reports

    await bootstrap(c)
    await make_user(c, "b@example.com", must_change_password=False)
    admin = await signed_in(c)
    await c.post("/auth/step-up", headers=bearer(admin), json={"password": PW})
    monkeypatch.setattr(reports, "MAX_ROWS", 1)
    text = (await c.get("/auth/admin/reports/export?kind=people", headers=bearer(admin))).text
    rows = list(csv.reader(io.StringIO(text)))
    assert len(rows) == 3 and rows[-1][0].startswith("# truncated")
    monkeypatch.setattr(reports, "MAX_ROWS", 100)
    full = list(
        csv.reader(
            io.StringIO(
                (await c.get("/auth/admin/reports/export?kind=people", headers=bearer(admin))).text
            )
        )
    )
    assert not full[-1][0].startswith("# truncated")
