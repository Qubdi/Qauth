# SPDX-License-Identifier: Apache-2.0
"""Email domains a pool lists count only once their owner has proved them with a DNS record."""

import struct

import httpx
import pytest
from sqlalchemy import select

from flows import ISSUER_HOST, app_in, group, pool_boss
from http_helpers import PW, Factory, bearer, bootstrap, build
from qauth.email import MemoryMailer
from qauth.errors import AuthError, Conflict
from qauth.federation import dns
from qauth.models import INSTANCE_REALM_ID, AuditLog


@pytest.fixture
async def idp(make_qauth, session_factory: Factory):  # type: ignore[no-untyped-def]
    q = make_qauth(oidc_provider_enabled=True, public_url=ISSUER_HOST, mailer=MemoryMailer())
    app, kit = build(q, session_factory)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER_HOST) as c:
        c.q, c.factory, c.kit = q, session_factory, kit  # type: ignore[attr-defined]
        yield c


class FakeDns:
    """What the world publishes: `{name: [values]}`; `broken` makes every lookup fail."""

    def __init__(self) -> None:
        self.records: dict[str, list[str]] = {}
        self.broken = False

    async def __call__(self, name: str) -> list[str]:
        if self.broken:
            raise dns.DnsError("no resolver")
        return list(self.records.get(name, []))


async def setup(idp):  # type: ignore[no-untyped-def]
    await bootstrap(idp)
    realm = await group(idp)
    one = await app_in(idp, "One", realm)
    _, boss = await pool_boss(idp, one)
    fake = FakeDns()
    idp.q.domains.lookup = fake
    return realm, one, boss, fake


async def listed(idp, one, boss):  # type: ignore[no-untyped-def]
    r = await idp.get(f"/auth/admin/projects/{one.client_id}/domains", headers=bearer(boss))
    assert r.status_code == 200
    return {d["domain"]: d for d in r.json()}


async def open_signup(idp, one, boss, domains):  # type: ignore[no-untyped-def]
    mailer_ok = await idp.put(
        f"/auth/admin/projects/{one.client_id}/signup",
        headers=bearer(boss),
        json={"mode": "open", "domains": domains},
    )
    return mailer_ok


async def test_a_listed_domain_is_not_verified_until_its_record_is_published(idp) -> None:  # type: ignore[no-untyped-def]
    realm, one, boss, fake = await setup(idp)
    assert await listed(idp, one, boss) == {}
    # email has to work before sign-up can be opened; the domain list is kept either way
    async with idp.factory() as s:
        await idp.q.signup.update_pool(
            s, realm, one.client_id, mode="invite_only", domains=["Acme.com"]
        )
    d = (await listed(idp, one, boss))["acme.com"]
    assert d["verified"] is False and d["used_for"] == ["sign-up"]
    assert d["record_name"] == "_qauth-challenge.acme.com"
    assert d["record_value"].startswith("qauth-verification=")
    base = f"/auth/admin/projects/{one.client_id}/domains/acme.com/verify"
    r = await idp.post(base, headers=bearer(boss))
    assert r.status_code == 409 and r.json()["error"]["code"] == "domain_not_verified"
    fake.records[d["record_name"]] = ['"' + d["record_value"] + '"', "v=spf1 -all"]
    ok = await idp.post(base, headers=bearer(boss))
    assert ok.status_code == 200 and ok.json()["verified"] is True and ok.json()["verified_at"]
    assert (await listed(idp, one, boss))["acme.com"]["verified"] is True
    async with idp.factory() as s:
        events = (await s.execute(select(AuditLog.event, AuditLog.realm_id))).all()
    assert ("domain.verified", realm) in events


async def test_a_domain_the_pool_does_not_list_cannot_be_verified(idp) -> None:  # type: ignore[no-untyped-def]
    _, one, boss, _fake = await setup(idp)
    r = await idp.post(
        f"/auth/admin/projects/{one.client_id}/domains/other.com/verify", headers=bearer(boss)
    )
    assert r.status_code == 404
    assert (await idp.get(f"/auth/admin/projects/{one.client_id}/domains")).status_code == 401


async def test_only_the_pools_own_administrators_see_or_verify_domains(idp) -> None:  # type: ignore[no-untyped-def]
    _, one, _boss, _fake = await setup(idp)
    from http_helpers import signed_in

    root = await signed_in(idp)
    await idp.post("/auth/step-up", headers=bearer(root), json={"password": PW})
    base = f"/auth/admin/projects/{one.client_id}/domains"
    assert (await idp.get(base, headers=bearer(root))).status_code == 403
    assert (await idp.post(f"{base}/acme.com/verify", headers=bearer(root))).status_code == 403


async def test_dns_that_cannot_be_asked_is_not_a_no(idp) -> None:  # type: ignore[no-untyped-def]
    realm, one, boss, fake = await setup(idp)
    async with idp.factory() as s:
        await idp.q.signup.update_pool(
            s, realm, one.client_id, mode="invite_only", domains=["acme.com"]
        )
    fake.broken = True
    r = await idp.post(
        f"/auth/admin/projects/{one.client_id}/domains/acme.com/verify", headers=bearer(boss)
    )
    assert r.status_code == 503 and r.json()["error"]["code"] == "dns_unavailable"


async def test_sign_up_by_domain_counts_only_verified_domains(idp) -> None:  # type: ignore[no-untyped-def]
    realm, one, boss, fake = await setup(idp)
    async with idp.factory() as s:
        await idp.q.signup.update_pool(
            s, realm, one.client_id, mode="invite_only", domains=["acme.com", "other.org"]
        )
        assert (
            await idp.q.domains.effective(s, realm, ["acme.com", "other.org"]) == []
        )  # nobody yet
        assert await idp.q.domains.effective(s, realm, []) is None  # nothing listed: no rule
    d = (await listed(idp, one, boss))["acme.com"]
    fake.records[d["record_name"]] = [d["record_value"]]
    await idp.post(
        f"/auth/admin/projects/{one.client_id}/domains/acme.com/verify", headers=bearer(boss)
    )
    async with idp.factory() as s:
        assert await idp.q.domains.effective(s, realm, ["acme.com", "other.org"]) == ["acme.com"]
        # QAuth's own pool is not subject to it
        assert await idp.q.domains.effective(s, INSTANCE_REALM_ID, ["x.io"]) == ["x.io"]


async def test_a_provider_accepts_only_verified_domains_of_its_pool(idp) -> None:  # type: ignore[no-untyped-def]
    realm, one, boss, fake = await setup(idp)
    from qauth.models import SsoProvider

    async with idp.factory() as s:
        p = SsoProvider(
            realm_id=realm,
            slug="acme-sso",
            label="Acme",
            issuer="https://idp.example.com",
            client_id="c",
            client_secret_enc="x",
            allowed_domains=["acme.com"],
            created_at=idp.q.clock(),
        )
        s.add(p)
        await s.flush()
        await idp.q.domains.track(s, realm, p.allowed_domains)
        await s.commit()
        assert not await idp.q.sso._domain_ok(s, p, "ann@acme.com")  # listed, not proved
    d = (await listed(idp, one, boss))["acme.com"]
    assert d["used_for"] == ["provider:acme-sso"]
    fake.records[d["record_name"]] = [d["record_value"]]
    await idp.post(
        f"/auth/admin/projects/{one.client_id}/domains/acme.com/verify", headers=bearer(boss)
    )
    async with idp.factory() as s:
        p = (await s.execute(select(SsoProvider))).scalar_one()
        assert await idp.q.sso._domain_ok(s, p, "ann@acme.com")
        assert not await idp.q.sso._domain_ok(s, p, "ann@evil.com")


async def test_a_domain_that_stops_being_verified_is_noticed_and_logged(idp) -> None:  # type: ignore[no-untyped-def]
    from datetime import timedelta

    realm, one, boss, fake = await setup(idp)
    async with idp.factory() as s:
        await idp.q.signup.update_pool(
            s, realm, one.client_id, mode="invite_only", domains=["acme.com"]
        )
    d = (await listed(idp, one, boss))["acme.com"]
    fake.records[d["record_name"]] = [d["record_value"]]
    await idp.post(
        f"/auth/admin/projects/{one.client_id}/domains/acme.com/verify", headers=bearer(boss)
    )
    # not due yet: nothing is looked at
    fake.records.clear()
    async with idp.factory() as s:
        assert await idp.q.domains.recheck(s) == 0
    # a day later the record is gone, so it is not verified any more
    idp.q.clock = lambda c=idp.q.clock: c() + timedelta(hours=25)
    fake.broken = True  # a failing lookup changes nothing
    async with idp.factory() as s:
        assert await idp.q.domains.recheck(s) == 0
        assert await idp.q.domains.verified(s, realm) == {"acme.com"}
    fake.broken = False
    async with idp.factory() as s:
        assert await idp.q.domains.recheck(s) == 1
        assert await idp.q.domains.verified(s, realm) == set()
        rows = (
            (await s.execute(select(AuditLog).where(AuditLog.event == "domain.unverified")))
            .scalars()
            .all()
        )
    assert [(r.realm_id, r.target_id, r.outcome) for r in rows] == [(realm, "acme.com", "failure")]
    assert (await listed(idp, one, boss))["acme.com"]["verified"] is False


async def test_a_domain_no_list_names_any_more_is_dropped_by_the_recheck(idp) -> None:  # type: ignore[no-untyped-def]
    from datetime import timedelta

    from qauth.models import PoolDomain

    realm, one, boss, fake = await setup(idp)
    async with idp.factory() as s:
        await idp.q.signup.update_pool(
            s, realm, one.client_id, mode="invite_only", domains=["acme.com"]
        )
    d = (await listed(idp, one, boss))["acme.com"]
    fake.records[d["record_name"]] = [d["record_value"]]
    await idp.post(
        f"/auth/admin/projects/{one.client_id}/domains/acme.com/verify", headers=bearer(boss)
    )
    async with idp.factory() as s:
        await idp.q.signup.update_pool(s, realm, one.client_id, mode="invite_only", domains=[])
        assert (await s.execute(select(PoolDomain))).scalars().all()  # still tracked
    idp.q.clock = lambda c=idp.q.clock: c() + timedelta(hours=25)
    async with idp.factory() as s:
        await idp.q.domains.recheck(s)
        assert (await s.execute(select(PoolDomain))).scalars().all() == []


async def test_a_bad_domain_name_is_refused() -> None:
    from qauth.federation.domains import clean_domain

    assert clean_domain(" @Acme.COM. ") == "acme.com"
    for bad in ("", "acme", "a b.com", "x@acme.com", ".com"):
        with pytest.raises(AuthError):
            clean_domain(bad)
    assert Conflict  # (409 is what a missing record answers; see above)


def test_the_dns_answer_is_read_correctly() -> None:
    qid = 0x1234
    name = b"\x04test\x03com\x00"
    header = struct.pack("!HHHHHH", qid, 0x8180, 1, 2, 0, 0)
    question = name + struct.pack("!HH", 16, 1)
    txt1 = b"\x0bhello world"
    txt2 = b"\x03abc\x03def"  # one record made of two strings
    answers = b"".join(
        b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(t)) + t for t in (txt1, txt2)
    )
    records, truncated = dns.parse_txt(header + question + answers, qid)
    assert records == ["hello world", "abcdef"] and truncated is False
    assert dns.parse_txt(struct.pack("!HHHHHH", qid, 0x8183, 0, 0, 0, 0), qid) == (
        [],
        False,
    )  # no such name
    with pytest.raises(dns.DnsError):
        dns.parse_txt(header + question + answers, qid + 1)  # someone else's answer
    query = dns.build_query("_qauth-challenge.acme.com", qid)
    assert query[:2] == struct.pack("!H", qid) and query.endswith(struct.pack("!HH", 16, 1))
