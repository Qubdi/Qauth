# SPDX-License-Identifier: Apache-2.0
"""FastAPI integration: the auth router and the dependencies a product uses.

Note: no `from __future__ import annotations` here. FastAPI reads dependency annotations when the
function is defined, and these functions are built inside a class from per-instance objects.
"""

import logging
from collections.abc import AsyncIterator, Callable
from typing import Any, cast

from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker
from starlette.exceptions import HTTPException as StarletteHTTPException

from fastapi import FastAPI, Request, Response

from ..errors import AuthError
from . import schemas as sc

log = logging.getLogger(__name__)

CSRF_HEADER = "x-csrf-token"
# retry_after is deliberately not here: a locked account must look like a wrong password in the
# body, and differ only by the Retry-After header.
_SAFE_EXTRAS = {"rules", "scope", "holders", "reason"}


def session_dependency(engine: AsyncEngine) -> Callable[[], AsyncIterator[AsyncSession]]:
    """A `get_session` dependency with the settings qauth needs (`expire_on_commit=False`)."""
    maker = async_sessionmaker(engine, expire_on_commit=False)

    async def get_session() -> AsyncIterator[AsyncSession]:
        async with maker() as session:
            yield session

    return get_session


def add_error_handlers(app: FastAPI, prefix: str = "") -> None:
    """Turn qauth errors into `{"error": {"code": ...}}` responses with the right status. With a
    `prefix`, unknown routes (404), wrong methods (405) and unexpected failures (500) under it
    answer in the same shape too; the rest of the product's app keeps its own answers (API-004)."""

    def ours(request: Request) -> bool:
        return (
            bool(prefix)
            and (request.url.path + "/").startswith(prefix.rstrip("/") + "/")
            and (
                "/scim/v2"
                not in request.url.path  # the directory protocol has its own error schema
            )
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if not ours(request):
            return await http_exception_handler(request, exc)
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        headers = dict(exc.headers or {})
        headers["Cache-Control"] = "no-store"
        return JSONResponse({"error": {"code": code}}, status_code=exc.status_code, headers=headers)

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception) -> Response:
        if not ours(request):
            return PlainTextResponse("Internal Server Error", status_code=500)
        return JSONResponse(
            {"error": {"code": "internal_error"}},
            status_code=500,
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(AuthError)
    async def handle_auth_error(request: Request, exc: AuthError) -> JSONResponse:
        headers: dict[str, str] = {}
        if exc.status == 401:
            headers["WWW-Authenticate"] = "Bearer"
        retry = exc.extra.get("retry_after")
        if retry:
            headers["Retry-After"] = str(int(cast(Any, retry)))
        error: dict[str, Any] = {"code": exc.code}
        error.update({k: v for k, v in exc.extra.items() if k in _SAFE_EXTRAS and v is not None})
        headers["Cache-Control"] = "no-store"
        return JSONResponse({"error": error}, status_code=exc.status, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # the default answer echoes the submitted input, which can be a password
        fields = [".".join(str(p) for p in e["loc"] if p != "body") for e in exc.errors()]
        return JSONResponse(
            {"error": {"code": "invalid_request", "fields": fields}},
            status_code=422,
            headers={"Cache-Control": "no-store"},
        )


def _user_out(user: Any) -> sc.UserOut:
    return sc.UserOut(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        is_admin=user.is_admin,
        mfa_enabled=user.mfa_enabled,
        must_change_password=user.must_change_password,
        email_verified=user.email_verified,
    )
