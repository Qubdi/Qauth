# SPDX-License-Identifier: Apache-2.0
"""The FastAPI application: the qauth API, the web UI, security headers and background workers."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import re
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlsplit

from fastapi.responses import JSONResponse
from sqlalchemy import event
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from starlette.types import ASGIApp

from fastapi import FastAPI, Request, Response
from qauth import Qauth
from qauth.fastapi import AuthKit
from qauth.fastapi.cors import OriginsMiddleware
from qauth.fastapi.net import BodyLimit
from qauth.migrations import head_revision, migrate, schema_current, schema_state

from .background import Workers
from .dbinit import provision as provision_database
from .dbinit import wanted as db_provision_wanted
from .headers import SecurityHeadersMiddleware
from .replica import ReplicaMonitor
from .seed import apply as apply_init
from .seed import wanted as init_wanted
from .settings import Settings


def engine_options(settings: Settings, *, read_only: bool = False) -> dict[str, Any]:
    """Pool and timeout settings. They only apply to Postgres: SQLite (tests, tiny setups) has
    its own pool rules and no network to wait on. `read_only` (the replica's engine) makes every
    transaction read-only, so a write sent there by mistake fails instead of changing anything."""
    # hide_parameters: an error's message and traceback never carry the SQL parameters (PRIV-302:
    # addresses, ids, token hashes would reach the logs)
    options: dict[str, Any] = {"pool_pre_ping": True, "hide_parameters": True}
    if settings.database_url.startswith("postgresql"):
        connect_args: dict[str, Any] = {
            "timeout": settings.db_connect_timeout,  # asyncpg, seconds
            "statement_cache_size": settings.db_statement_cache_size,
        }
        server_settings: dict[str, str] = {
            "statement_timeout": str(settings.db_statement_timeout * 1000),  # DB-027, milliseconds
            "idle_in_transaction_session_timeout": str(
                settings.db_idle_in_transaction_timeout * 1000
            ),
        }
        if read_only:
            server_settings["default_transaction_read_only"] = "on"
        connect_args["server_settings"] = server_settings
        options.update(
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_recycle=settings.db_pool_recycle,
            pool_timeout=settings.db_pool_timeout,
            connect_args=connect_args,
        )
    return options


def sqlite_foreign_keys(engine: Any) -> Any:
    """SQLite ignores foreign keys (and so every ON DELETE CASCADE) unless asked on each
    connection. Postgres needs nothing. Returns the engine."""
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine.sync_engine, "connect")
        def _on_connect(dbapi_connection: Any, _record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


def _install_metrics(app: FastAPI, q: Qauth, factory: Any, token: str) -> None:
    """`GET /metrics` for Prometheus, answered only to the configured bearer token. Without a
    token in the settings the page does not exist."""
    expected = token.encode()

    @app.get("/metrics", include_in_schema=False)
    async def metrics(request: Request) -> Response:
        header = request.headers.get("authorization", "")
        given = header[7:].encode() if header[:7].lower() == "bearer " else b""
        if not hmac.compare_digest(given, expected):
            return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
        async with factory() as session:
            body = await q.ops.metrics(session)
        return Response(
            body, media_type="text/plain; version=0.0.4", headers={"Cache-Control": "no-store"}
        )


def _install_csp_reports(app: FastAPI, path: str) -> None:
    """SEC-252: `POST <prefix>/csp-report` takes the browser's policy-violation reports and logs
    one line each (the directive and the blocked origin only, never the page address, which can
    carry a secret). Anyone can post, so it keeps nothing but the log line, answers 204, and logs
    at most 30 a minute."""
    window: list[float] = [0.0, 0.0]  # start of the minute, reports logged in it

    @app.post(path, include_in_schema=False, status_code=204)
    async def csp_report(request: Request) -> Response:
        now = time.monotonic()
        if now - window[0] >= 60:
            window[:] = [now, 0.0]
        if window[1] < 30:
            window[1] += 1
            try:
                raw = (await request.body())[:16384]
                data = json.loads(raw)
                item = (
                    data[0].get("body", {})
                    if isinstance(data, list) and data
                    else data.get("csp-report", {})
                )
                directive = str(
                    item.get("effectiveDirective") or item.get("effective-directive") or ""
                )[:60]
                blocked = urlsplit(str(item.get("blockedURL") or item.get("blocked-uri") or ""))
                where = (
                    f"{blocked.scheme}://{blocked.netloc}"
                    if blocked.netloc
                    else blocked.scheme[:20]
                )
                logging.getLogger("qauth.csp").warning(
                    "csp violation: %s blocked %s", directive, where[:100]
                )
            except (ValueError, AttributeError, TypeError, IndexError):
                pass  # not a report: nothing to say
        return Response(status_code=204)


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry)


class _HideLogoutHint(logging.Filter):
    """PRIV-011: `GET /oidc/logout?id_token_hint=...` is how an app ends a sign-in (the spec
    requires GET), and the hint is an ID token with the person's address and name. Keep it out of
    the access log."""

    _HINT = re.compile(r"(id_token_hint=)[^&\s\"]*")

    def filter(self, record: logging.LogRecord) -> bool:
        if (
            isinstance(record.args, tuple)
            and len(record.args) >= 3
            and isinstance(record.args[2], str)
        ):
            args = list(record.args)
            args[2] = self._HINT.sub(r"\1[removed]", args[2])
            record.args = tuple(args)
        return True


def configure_logging(settings: Settings) -> None:
    logging.basicConfig(level=settings.log_level.upper())
    logging.getLogger("uvicorn.access").addFilter(_HideLogoutHint())
    # SEC-411: httpx logs every outbound URL at INFO; webhook paths can carry a secret and the
    # breach check sends a hash prefix in its path
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
    if settings.log_format == "json":
        for handler in logging.getLogger().handlers:
            handler.setFormatter(_JsonFormatter())


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    configure_logging(settings)
    engine = sqlite_foreign_keys(
        create_async_engine(settings.database_url, **engine_options(settings))
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    q = Qauth(settings.config)
    maintenance_engine = None
    if settings.maintenance_database_url:
        maintenance_engine = sqlite_foreign_keys(
            create_async_engine(
                settings.maintenance_database_url,
                pool_pre_ping=True,
                pool_size=2,
                max_overflow=0,
                hide_parameters=True,
            )
            if settings.maintenance_database_url.startswith("postgresql")
            else create_async_engine(settings.maintenance_database_url, hide_parameters=True)
        )
        q.audit.maintenance_factory = async_sessionmaker(maintenance_engine, expire_on_commit=False)

    async def get_session() -> AsyncIterator[object]:
        async with factory() as session:
            yield session

    # an optional read replica for the heavy read-only admin queries (docs/SCALING.md): used only while its
    # heartbeat is fresh, else the primary answers
    monitor: ReplicaMonitor | None = None
    replica_engine = None
    if settings.replica_database_url:
        replica_engine = create_async_engine(
            settings.replica_database_url, **engine_options(settings, read_only=True)
        )
        monitor = ReplicaMonitor(
            q,
            factory,
            async_sessionmaker(replica_engine, expire_on_commit=False),
            max_lag=settings.replica_max_lag,
            take_turns=settings.replicated,
        )
        q.replica_status = monitor.status

    async def get_read_session() -> AsyncIterator[object]:
        async with (monitor.factory() if monitor is not None else factory)() as session:
            yield session

    kit = AuthKit(
        q,
        get_session,
        prefix=settings.prefix,
        cookie_secure=settings.cookie_secure,
        refresh_in_body=settings.refresh_in_body,
        get_read_session=get_read_session if monitor is not None else None,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # QAUTH_DB_PROVISION: make the login and the database this server runs as, before anything connects to them. A
        # failure (the admin login cannot connect, or may not make them) stops the start with the reason
        if db_provision_wanted(settings):
            await provision_database(settings)
        elif settings.db_admin_url:
            logging.getLogger("qauth.dbinit").warning(
                "QAUTH_DB_ADMIN_URL is set but QAUTH_DB_PROVISION is not true: it is not used. Remove it, so "
                "that a privileged login is not kept in this container's environment for nothing"
            )
        if settings.auto_migrate:
            async with factory() as session:
                state = await schema_state(session)
            if state == "ahead":  # SRV-364: an older copy (rolling update, rollback) must not crash
                logging.getLogger("qauth.migrations").warning(
                    "the database is at a newer revision than %s: not migrating", head_revision()
                )
            else:
                await migrate(engine)
        else:  # OPS-008: say so at once when the schema is not the one this version expects
            async with factory() as session:
                if not await schema_current(session):
                    logging.getLogger("qauth.migrations").critical(
                        "the database schema is not at revision %s: run `qauth migrate` "
                        "(this copy answers /ready with 503 until it is)",
                        head_revision(),
                    )
        # QAUTH_INIT_*: make the administrator and the app a deployment asked for, once the tables are there
        if init_wanted(settings):
            async with factory() as session:
                ready = await schema_current(session)
            if ready:
                await apply_init(q, factory, settings)
            else:
                logging.getLogger("qauth.seed").error(
                    "QAUTH_INIT_* is set but the schema is not current: run `qauth migrate` (or set "
                    "QAUTH_AUTO_MIGRATE=true) and restart; nothing was made"
                )
        # every copy listens for changes the others announce (allowed websites, roles, signing keys), whatever
        # QAUTH_BACKGROUND says: it is about the requests this copy serves, not about jobs
        listener = (
            asyncio.create_task(q.invalidation.listen(), name="invalidation")
            if q.stores.bus
            else None
        )
        workers = Workers(q, factory, take_turns=settings.replicated)
        if settings.background:
            workers.start()
        if monitor is not None:
            monitor.start()
        yield
        if monitor is not None:
            await monitor.stop()
        await workers.stop()
        if listener is not None:
            listener.cancel()
            await asyncio.gather(listener, return_exceptions=True)
        await engine.dispose()
        if replica_engine is not None:
            await replica_engine.dispose()
        if maintenance_engine is not None:
            await maintenance_engine.dispose()

    app = FastAPI(
        title="qauth",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,  # a redirect would be built from the Host header and the http scheme
    )
    # outermost, so that Starlette's own 500 answer carries the security headers too
    build = app.build_middleware_stack

    def build_with_headers() -> ASGIApp:
        return SecurityHeadersMiddleware(
            build(), hsts=settings.cookie_secure, report_path=f"{settings.prefix}/csp-report"
        )

    app.build_middleware_stack = build_with_headers  # type: ignore[method-assign]
    # the websites an app listed may call the API from a browser (CORS)
    app.add_middleware(BodyLimit, limit=settings.config.max_body_bytes, prefix="/_ui")
    app.add_middleware(OriginsMiddleware, q=q, factory=factory, prefix=settings.prefix)
    kit.install(app)
    app.state.draining = False  # set when a stop signal arrives (see __main__.py)

    schema_checked: list[Any] = [float("-inf"), True]

    @app.get(f"{settings.prefix}/live", include_in_schema=False)
    async def live() -> Response:
        """OPS-007: the process answers, nothing else is asked (no database). For a liveness probe:
        a database outage must not make the orchestrator restart every copy."""
        return JSONResponse({"status": "ok"}, headers={"Cache-Control": "no-store"})

    @app.get(f"{settings.prefix}/ready", include_in_schema=False)
    async def ready(request: Request) -> Response:
        """For a load balancer: 200 while this copy should get requests, 503 while it is
        draining (a stop signal came) or cannot reach the database. `/health` is the liveness
        check: it stays 200 while draining, so the copy is not killed before it has finished."""
        if app.state.draining:
            return JSONResponse(
                {"status": "draining"}, status_code=503, headers={"Cache-Control": "no-store"}
            )
        async with factory() as session:
            down = await q.ops.status(session) == "down"
            if not down and not settings.auto_migrate:  # OPS-008: checked at most every 10 seconds
                now = time.monotonic()
                if now - schema_checked[0] > 10:
                    schema_checked[:] = [now, await schema_current(session)]
                if not schema_checked[1]:
                    return JSONResponse(
                        {"status": "schema_outdated"},
                        status_code=503,
                        headers={"Cache-Control": "no-store"},
                    )
        return JSONResponse(
            {"status": "down" if down else "ok"},
            status_code=503 if down else 200,
            headers={"Cache-Control": "no-store"},
        )

    _install_csp_reports(app, f"{settings.prefix}/csp-report")

    if settings.metrics_token:
        _install_metrics(
            app,
            q,
            (lambda: monitor.factory()()) if monitor is not None else factory,
            settings.metrics_token,
        )
    if settings.role == "api":
        from .ui import install_qr

        install_qr(
            app, kit
        )  # the pages come from the web service; this one route needs the database
    elif settings.ui:
        from .ui import install_ui

        install_ui(app, kit, settings)
    app.state.qauth, app.state.kit, app.state.settings = q, kit, settings
    app.state.monitor = monitor
    app.state.session_factory = factory
    return app
