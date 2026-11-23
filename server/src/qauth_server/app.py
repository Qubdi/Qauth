# SPDX-License-Identifier: Apache-2.0
"""The FastAPI application: the qauth API, the web UI, security headers and background workers."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from starlette.types import ASGIApp

from qauth import Qauth
from qauth.fastapi import AuthKit
from qauth.migrations import migrate

from .background import Workers
from .headers import SecurityHeadersMiddleware
from .settings import Settings


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    logging.basicConfig(level=settings.log_level.upper())
    engine = create_async_engine(settings.database_url, pool_pre_ping=True)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    q = Qauth(settings.config)

    async def get_session() -> AsyncIterator[object]:
        async with factory() as session:
            yield session

    kit = AuthKit(
        q,
        get_session,
        prefix=settings.prefix,
        cookie_secure=settings.cookie_secure,
        refresh_in_body=settings.refresh_in_body,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if settings.auto_migrate:
            await migrate(engine)
        workers = Workers(q, factory)
        if settings.background:
            workers.start()
        yield
        await workers.stop()
        await engine.dispose()

    app = FastAPI(
        title="qauth", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )
    # outermost, so that Starlette's own 500 answer carries the security headers too
    build = app.build_middleware_stack

    def build_with_headers() -> ASGIApp:
        return SecurityHeadersMiddleware(build(), hsts=settings.cookie_secure)

    app.build_middleware_stack = build_with_headers  # type: ignore[method-assign]
    kit.install(app)
    if settings.ui:
        from .ui import install_ui

        install_ui(app, kit, settings)
    app.state.qauth, app.state.kit, app.state.settings = q, kit, settings
    return app
