# SPDX-License-Identifier: Apache-2.0
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import inspect
from sqlalchemy.ext.asyncio import AsyncEngine

from qauth.migrations import downgrade, head_revision, migrate, upgrade
from qauth.models import Base

EXPECTED = {t.name for t in Base.metadata.sorted_tables}


def _tables(conn) -> set[str]:  # type: ignore[no-untyped-def]
    return set(inspect(conn).get_table_names())


async def test_migration_creates_every_model_table(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        tables = await conn.run_sync(_tables)
    assert EXPECTED <= tables
    assert "qauth_alembic_version" in tables


async def test_models_and_migration_have_no_drift(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)

    def diff(conn) -> list:  # type: ignore[no-untyped-def]
        ctx = MigrationContext.configure(
            conn,
            opts={
                "compare_type": True,
                "version_table": "qauth_alembic_version",
                "include_object": lambda o, n, t, r, c: (
                    not (t == "table" and not (n or "").startswith("qauth_"))
                    # DB-073: the monthly partitions of the audit log (and their indexes) are not models
                    and not (n or "").endswith(
                        "_trgm"
                    )  # 0022's GIN indexes are made by hand, not by a model
                    and not (
                        getattr(o if t == "table" else getattr(o, "table", None), "name", "") or ""
                    ).startswith("qauth_audit_log_")
                ),
            },
        )
        return compare_metadata(ctx, Base.metadata)

    async with raw_engine.connect() as conn:
        assert await conn.run_sync(diff) == []


async def test_migrate_twice_is_a_noop(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        before = await conn.run_sync(_tables)
        versions = (
            await conn.exec_driver_sql("SELECT version_num FROM qauth_alembic_version")
        ).all()
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        assert await conn.run_sync(_tables) == before
        assert (
            await conn.exec_driver_sql("SELECT version_num FROM qauth_alembic_version")
        ).all() == versions
    assert len(versions) == 1


async def test_downgrade_removes_tables(raw_engine: AsyncEngine) -> None:
    await migrate(raw_engine)
    async with raw_engine.begin() as conn:
        await conn.run_sync(lambda c: downgrade(c, "base", allow_data_loss=True))
    async with raw_engine.connect() as conn:
        assert not (EXPECTED & await conn.run_sync(_tables))


async def test_migration_leaves_foreign_tables_alone(raw_engine: AsyncEngine) -> None:
    async with raw_engine.begin() as conn:
        await conn.exec_driver_sql("CREATE TABLE product_things (id integer primary key)")
    await migrate(raw_engine)
    async with raw_engine.begin() as conn:
        await conn.run_sync(lambda c: downgrade(c, "base", allow_data_loss=True))
        assert "product_things" in await conn.run_sync(_tables)


async def test_upgrade_helper_usable_inside_a_product_transaction(
    raw_engine: AsyncEngine,
) -> None:
    async with raw_engine.begin() as conn:
        await conn.run_sync(upgrade)
    async with raw_engine.connect() as conn:
        assert EXPECTED <= await conn.run_sync(_tables)


async def test_batched_purge_removes_everything_across_slices(raw_engine: AsyncEngine) -> None:
    from datetime import UTC, datetime

    from sqlalchemy import func, select
    from sqlalchemy.ext.asyncio import async_sessionmaker

    from qauth.batching import delete_batched
    from qauth.models import EphemeralKey

    await migrate(raw_engine)
    factory = async_sessionmaker(raw_engine, expire_on_commit=False)
    past = datetime(2020, 1, 1, tzinfo=UTC)
    async with factory() as s:
        s.add_all([EphemeralKey(key=f"k{i}", expires_at=past) for i in range(7)])
        await s.commit()
        assert await delete_batched(s, EphemeralKey, EphemeralKey.key, batch=3) == 7
        assert (await s.execute(select(func.count()).select_from(EphemeralKey))).scalar_one() == 0


async def test_migration_0010_turns_app_administrators_into_the_flag_and_drops_other_roles(
    raw_engine: AsyncEngine,
) -> None:
    import json
    import uuid
    from datetime import UTC, datetime

    from sqlalchemy import text

    now = datetime.now(UTC)
    realm, boss, viewer, plain = (uuid.uuid4() for _ in range(4))
    uid = lambda u: u.hex if raw_engine.dialect.name == "sqlite" else u
    async with raw_engine.begin() as conn:
        await conn.run_sync(upgrade, "0009")
        await conn.execute(
            text(
                "INSERT INTO qauth_realms (id, slug, name, kind, created_at, password_rules) "
                "VALUES (:i, 'shop', 'Shop', 'standalone', :c, '{}')"
            ),
            {"i": uid(realm), "c": now},
        )
        for u, email in ((boss, "boss@x.io"), (viewer, "viewer@x.io"), (plain, "plain@x.io")):
            await conn.execute(
                text(
                    "INSERT INTO qauth_users (id, realm_id, email, display_name, status, is_admin, "
                    "must_change_password, email_verified, session_version, mfa_enabled, "
                    "mfa_last_step, created_at, self_registered) VALUES (:i, :r, :e, '', 'active', "
                    ":f, :f, :f, 0, :f, 0, :c, :f)"
                ),
                {"i": uid(u), "r": uid(realm), "e": email, "c": now, "f": False},
            )
        await conn.execute(
            text(
                "INSERT INTO qauth_oidc_clients (id, client_id, realm_id, name, redirect_uris, "
                "scopes, enabled, created_at, policy) VALUES (:i, 'c1', :r, 'Shop', '[]', :s, :t, "
                ":c, '{}')"
            ),
            {
                "i": uid(uuid.uuid4()),
                "r": uid(realm),
                "s": json.dumps(["openid", "roles"]),
                "t": True,
                "c": now,
            },
        )
        await conn.execute(
            text(
                "INSERT INTO qauth_project_members (user_id, client_id, created_at) "
                "VALUES (:u, 'c1', :c)"
            ),
            {"u": uid(viewer), "c": now},
        )
        for user, role in ((boss, "admin"), (viewer, "viewer"), (plain, "owner")):
            await conn.execute(
                text(
                    "INSERT INTO qauth_role_assignments (id, user_id, role, scope_type, scope_id) "
                    "VALUES (:i, :u, :r, 'project', 'c1')"
                ),
                {"i": uid(uuid.uuid4()), "u": uid(user), "r": role},
            )
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        members = {
            r[0]: r[1]
            for r in (
                await conn.execute(text("SELECT user_id, is_admin FROM qauth_project_members"))
            ).all()
        }
        left = (
            await conn.execute(text("SELECT count(*) FROM qauth_role_assignments"))
        ).scalar_one()
        scopes = (await conn.execute(text("SELECT scopes FROM qauth_oidc_clients"))).scalar_one()
    flags = {str(k).replace("-", ""): bool(v) for k, v in members.items()}
    assert flags == {boss.hex: True, viewer.hex: False, plain.hex: True}
    assert left == 0  # the viewer role is dropped, the rest became the flag
    assert "roles" not in (json.loads(scopes) if isinstance(scopes, str) else scopes)
    async with raw_engine.begin() as conn:
        await conn.run_sync(lambda c: downgrade(c, "0009", allow_data_loss=True))


async def test_0018_downgrades_and_upgrades_again(raw_engine: AsyncEngine) -> None:
    """The additive indexes and columns of 0018 come off and go back on cleanly."""
    from sqlalchemy import inspect as sa_inspect

    await migrate(raw_engine)
    async with raw_engine.begin() as conn:
        await conn.run_sync(downgrade, "0017")
    async with raw_engine.connect() as conn:
        cols = await conn.run_sync(
            lambda c: {x["name"] for x in sa_inspect(c).get_columns("qauth_users")}
        )
        assert "disabled_by_directory" not in cols
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        idx = await conn.run_sync(
            lambda c: {x["name"] for x in sa_inspect(c).get_indexes("qauth_invitations")}
        )
    assert {"ix_qauth_invitations_email", "ix_qauth_invitations_project"} <= idx


async def test_downgrade_through_0004_then_upgrade_again(raw_engine: AsyncEngine) -> None:
    """DB-047: the original email constraint name comes back, so re-upgrading works on Postgres."""
    await migrate(raw_engine)
    async with raw_engine.begin() as conn:
        await conn.run_sync(lambda c: downgrade(c, "0003", allow_data_loss=True))
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        assert EXPECTED <= await conn.run_sync(_tables)


async def _pool_with_data(raw_engine: AsyncEngine, *, provider: bool, key: bool) -> None:
    import uuid
    from datetime import UTC, datetime

    from sqlalchemy.ext.asyncio import async_sessionmaker

    from qauth.models import Realm, SigningKey, SsoProvider

    await migrate(raw_engine)
    realm = uuid.uuid4()
    now = datetime.now(UTC)
    async with async_sessionmaker(raw_engine, expire_on_commit=False)() as s:
        s.add(Realm(id=realm, slug="shop", name="Shop", kind="standalone", created_at=now))
        await s.flush()
        if provider:
            s.add(
                SsoProvider(
                    realm_id=realm,
                    slug="idp",
                    label="IdP",
                    issuer="https://i.example",
                    client_id="c",
                    client_secret_enc="x",
                    created_at=now,
                )
            )
        if key:
            s.add(
                SigningKey(
                    kid="poolkey", realm_id=realm, private_enc="x", active=True, created_at=now
                )
            )
        await s.commit()


async def test_downgrade_refuses_to_delete_pool_providers(raw_engine: AsyncEngine) -> None:
    """DB-050."""
    import pytest

    await _pool_with_data(raw_engine, provider=True, key=False)
    with pytest.raises(RuntimeError, match="0007"):
        async with raw_engine.begin() as conn:
            await conn.run_sync(lambda c: downgrade(c, "0006", allow_data_loss=True))


async def test_downgrade_refuses_while_pools_hold_signing_keys(raw_engine: AsyncEngine) -> None:
    """DB-049."""
    import pytest

    await _pool_with_data(raw_engine, provider=False, key=True)
    with pytest.raises(RuntimeError, match="0006"):
        async with raw_engine.begin() as conn:
            await conn.run_sync(lambda c: downgrade(c, "0005", allow_data_loss=True))


async def test_migration_gives_up_waiting_for_a_table_lock_and_retries(
    raw_engine: AsyncEngine, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    """DB-065: queued DDL times out instead of blocking the table's traffic, and succeeds when
    the lock is released."""
    import asyncio

    import pytest
    from sqlalchemy.exc import DBAPIError

    from qauth import migrations

    if raw_engine.dialect.name != "postgresql":
        pytest.skip("lock_timeout is a Postgres setting")
    await migrate(raw_engine)
    async with raw_engine.begin() as conn:
        await conn.run_sync(downgrade, "0017")
    monkeypatch.setattr(migrations, "LOCK_TIMEOUT", "200ms")
    monkeypatch.setattr(migrations, "LOCK_ATTEMPTS", 2)
    holder = await raw_engine.connect()
    await holder.exec_driver_sql("BEGIN")
    await holder.exec_driver_sql("LOCK TABLE qauth_users IN ACCESS EXCLUSIVE MODE")
    try:
        with pytest.raises(DBAPIError):
            await migrate(raw_engine)
    finally:
        await holder.rollback()
        await holder.close()
    await asyncio.sleep(0)
    await migrate(raw_engine)


async def test_0019_check_constraints_refuse_bad_new_rows_on_postgres(
    raw_engine: AsyncEngine,
) -> None:
    """DB-069: state columns and counters reject values the application never writes."""
    import pytest
    from sqlalchemy import text
    from sqlalchemy.exc import IntegrityError

    if raw_engine.dialect.name != "postgresql":
        pytest.skip("CHECK constraints are added on Postgres only")
    await migrate(raw_engine)
    with pytest.raises(IntegrityError):
        async with raw_engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO qauth_throttle_counters (key, count, window_start) "
                    "VALUES ('k', -1, now())"
                )
            )
    async with raw_engine.begin() as conn:
        await conn.run_sync(downgrade, "0018")
        await conn.execute(
            text(
                "INSERT INTO qauth_throttle_counters (key, count, window_start) VALUES ('k', -1, now())"
            )
        )


async def test_migration_0020_fills_the_audit_identifier_column_and_is_reversible(
    raw_engine: AsyncEngine,
) -> None:
    import json
    from datetime import UTC, datetime

    from sqlalchemy import text

    now = datetime.now(UTC)
    async with raw_engine.begin() as conn:
        await conn.run_sync(upgrade, "0019")
        for i, details in enumerate(({"identifier_hash": "abc"}, {"x": 1}), start=1):
            await conn.execute(
                text(
                    "INSERT INTO qauth_audit_log (id, occurred_at, event, outcome, product, scope_type,"
                    " scope_id, actor_type, actor_id, actor_email, target_type, target_id, ip,"
                    " user_agent, request_id, details, realm_id) VALUES (:i, :n, 'e', 'failure', '',"
                    " '', '', '', '', '', '', '', '', '', '', :d, :r)"
                ),
                {
                    "i": i,
                    "n": now,
                    "d": json.dumps(details),
                    "r": "0" * 31 + "1"
                    if raw_engine.dialect.name == "sqlite"
                    else __import__("uuid").UUID(int=1),
                },
            )
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        rows = (
            await conn.execute(text("SELECT id, identifier_hash FROM qauth_audit_log ORDER BY id"))
        ).all()
    assert [tuple(r) for r in rows] == [(1, "abc"), (2, None)]
    async with raw_engine.begin() as conn:
        await conn.run_sync(downgrade, "0019")
    async with raw_engine.connect() as conn:
        cols = {
            c["name"]
            for c in await conn.run_sync(lambda c: inspect(c).get_columns("qauth_audit_log"))
        }
    assert "identifier_hash" not in cols


async def test_downgrade_through_a_destructive_migration_needs_consent(
    raw_engine: AsyncEngine,
) -> None:
    """DB-051: 0010 and 0002 deleted rows on the way up; going back down is refused without it."""
    import pytest

    await migrate(raw_engine)
    with pytest.raises(Exception, match="allow_data_loss"):
        async with raw_engine.begin() as conn:
            await conn.run_sync(downgrade, "0009")
    async with raw_engine.connect() as conn:  # nothing happened
        version = (
            await conn.exec_driver_sql("SELECT version_num FROM qauth_alembic_version")
        ).scalar_one()
    assert version == head_revision()


async def test_foreign_keys_of_0002_are_validated_after_the_migration(
    raw_engine: AsyncEngine,
) -> None:
    """DB-048 (Postgres): added NOT VALID inside the migration, validated outside it."""
    from sqlalchemy import text

    from qauth.migrations import VALIDATE_AFTER, validate_constraints

    async with raw_engine.begin() as conn:
        await conn.run_sync(upgrade, "0002")
    if raw_engine.dialect.name == "postgresql":
        async with raw_engine.connect() as conn:
            rows = (
                await conn.execute(text("SELECT conname FROM pg_constraint WHERE NOT convalidated"))
            ).all()
        assert {r[0] for r in rows} >= {name for _, name in VALIDATE_AFTER}  # left pending by 0002
    await migrate(raw_engine)
    async with raw_engine.connect() as conn:
        if raw_engine.dialect.name == "postgresql":
            pending = (
                await conn.execute(
                    text(
                        "SELECT conname FROM pg_constraint WHERE NOT convalidated AND conname LIKE 'fk_%'"
                    )
                )
            ).all()
            assert pending == []
        assert await conn.run_sync(validate_constraints) == []
