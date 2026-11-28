# SPDX-License-Identifier: Apache-2.0
"""SCIM 2.0 endpoints (`/auth/scim/v2`) for a company directory. See `qauth.scim`."""

import functools
from collections.abc import Awaitable, Callable
from typing import Annotated, Any

from fastapi.responses import JSONResponse

from fastapi import APIRouter, Query, Request, Response

from ..errors import AuthError
from ..federation.scim import MAX_PAGE, SCHEMA_LIST, SCHEMA_USER, Scim, ScimError
from ..models import ScimToken
from . import openapi_docs as od

MEDIA = "application/scim+json"


def _json(
    status: int, body: dict[str, Any] | None = None, headers: dict[str, str] | None = None
) -> Response:
    if body is None:
        return Response(status_code=status, headers=headers)
    return JSONResponse(body, status_code=status, media_type=MEDIA, headers=headers)


def _page_number(raw: str | None, default: int) -> int:
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        raise ScimError(
            400, "startIndex and count must be whole numbers.", "invalidValue"
        ) from None


def build_scim_router(kit: Any) -> APIRouter:
    q, router = (
        kit.q,
        APIRouter(
            prefix="/scim/v2",
            tags=["scim"],
            default_response_class=od.ScimJSONResponse,
            responses=od.SCIM_RESPONSES,
        ),
    )
    SessionDep, CtxDep = kit.SessionDep, kit.CtxDep
    scim: Scim = q.scim

    def base(request: Request) -> str:
        if not q.config.public_url:  # never build links from the caller's Host header
            raise AuthError("public_url_required", status=503)
        return f"{q.config.public_url.rstrip('/')}{kit.prefix}/scim/v2"

    async def directory(request: Request, session: Any, ctx: Any) -> ScimToken:
        header = request.headers.get("authorization", "")
        scheme, _, value = header.partition(" ")
        if scheme.lower() != "bearer" or not value.strip():
            raise ScimError(401, "Invalid or missing bearer token.")
        return await scim.authenticate(session, value.strip(), ctx=ctx)

    def guarded(fn: Callable[..., Awaitable[Response]]) -> Callable[..., Awaitable[Response]]:
        """Answer every failure in the SCIM error shape, whatever went wrong inside."""

        @functools.wraps(fn)
        async def run(*args: Any, **kwargs: Any) -> Response:
            try:
                return await fn(*args, **kwargs)
            except ScimError as err:
                headers = {"WWW-Authenticate": 'Bearer realm="scim"'} if err.status == 401 else None
                return _json(err.status, err.body(), headers)
            except AuthError as err:
                return _json(err.status, ScimError(err.status, err.code).body())

        return run

    async def json_body(request: Request) -> dict[str, Any]:
        try:
            body = await request.json()
        except ValueError:
            raise ScimError(400, "The body is not valid JSON.", "invalidSyntax") from None
        if not isinstance(body, dict):
            raise ScimError(400, "The body must be a JSON object.", "invalidSyntax")
        return body

    # a directory reads these first, to learn what is supported

    @router.get("/ServiceProviderConfig")
    @guarded
    async def service_provider_config(
        request: Request, session: SessionDep, ctx: CtxDep
    ) -> Response:
        await directory(request, session, ctx)
        return _json(
            200,
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
                "patch": {"supported": True},
                "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
                "filter": {"supported": True, "maxResults": MAX_PAGE},
                "changePassword": {"supported": False},
                "sort": {"supported": False},
                "etag": {"supported": False},
                "authenticationSchemes": [
                    {
                        "type": "oauthbearertoken",
                        "name": "Bearer token",
                        "description": "A key made for one pool of people in QAuth.",
                    }
                ],
            },
        )

    @router.get("/ResourceTypes")
    @guarded
    async def resource_types(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
        await directory(request, session, ctx)
        item = {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
            "id": "User",
            "name": "User",
            "endpoint": "/Users",
            "schema": SCHEMA_USER,
        }
        return _json(200, {"schemas": [SCHEMA_LIST], "totalResults": 1, "Resources": [item]})

    @router.get("/Schemas")
    @guarded
    async def schemas(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
        await directory(request, session, ctx)
        item = {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"],
            "id": SCHEMA_USER,
            "name": "User",
            "description": "A person",
            "attributes": [
                {
                    "name": "userName",
                    "type": "string",
                    "required": True,
                    "mutability": "immutable",
                    "uniqueness": "server",
                },
                {
                    "name": "displayName",
                    "type": "string",
                    "required": False,
                    "mutability": "readWrite",
                },
                {"name": "active", "type": "boolean", "required": False, "mutability": "readWrite"},
            ],
        }
        return _json(200, {"schemas": [SCHEMA_LIST], "totalResults": 1, "Resources": [item]})

    @router.get("/Users", response_model=None, responses={200: {"model": od.ScimListResponse}})
    @guarded
    async def list_users(
        request: Request,
        session: SessionDep,
        ctx: CtxDep,
        filter: Annotated[str | None, Query()] = None,
        startIndex: Annotated[str | None, Query()] = None,
        count: Annotated[str | None, Query()] = None,
    ) -> Response:
        # validated here, not in the signature, so a bad value answers in the SCIM error shape
        # (RFC 7644 3.4.2.4: a value below 1 / 0 is taken as 1 / 0, a count above the maximum is
        # clamped) (API-006)
        token = await directory(request, session, ctx)
        if filter is not None and len(filter) > 300:
            raise ScimError(400, "The filter is too long.", "invalidFilter")
        startIndex, count = _page_number(startIndex, 1), _page_number(count, 50)
        startIndex, count = min(max(startIndex, 1), 10_000_000), min(max(count, 0), MAX_PAGE)
        rows, total = await scim.list_users(
            session, token.realm_id, filter=filter, start=startIndex, count=count
        )
        b = base(request)
        return _json(
            200,
            {
                "schemas": [SCHEMA_LIST],
                "totalResults": total,
                "startIndex": max(startIndex, 1),
                "itemsPerPage": len(rows),
                "Resources": [scim.resource(u, b) for u in rows],
            },
        )

    @router.post(
        "/Users",
        status_code=201,
        openapi_extra=od.SCIM_USER_BODY,
        responses={
            201: {"model": od.ScimUser, "description": "Created; `Location` is the new user."}
        },
    )
    @guarded
    async def create_user(request: Request, session: SessionDep, ctx: CtxDep) -> Response:
        token = await directory(request, session, ctx)
        user = await scim.create_user(session, token, await json_body(request), ctx)
        out = scim.resource(user, base(request))
        return _json(201, out, {"Location": out["meta"]["location"]})

    @router.get("/Users/{user_id}", responses={200: {"model": od.ScimUser}})
    @guarded
    async def get_user(
        request: Request, user_id: str, session: SessionDep, ctx: CtxDep
    ) -> Response:
        token = await directory(request, session, ctx)
        return _json(
            200, scim.resource(await scim.get_user(session, token, user_id), base(request))
        )

    @router.put(
        "/Users/{user_id}", openapi_extra=od.SCIM_USER_BODY, responses={200: {"model": od.ScimUser}}
    )
    @guarded
    async def replace_user(
        request: Request, user_id: str, session: SessionDep, ctx: CtxDep
    ) -> Response:
        token = await directory(request, session, ctx)
        user = await scim.replace_user(session, token, user_id, await json_body(request), ctx)
        return _json(200, scim.resource(user, base(request)))

    @router.patch(
        "/Users/{user_id}",
        openapi_extra=od.SCIM_PATCH_BODY,
        responses={200: {"model": od.ScimUser}},
    )
    @guarded
    async def patch_user(
        request: Request, user_id: str, session: SessionDep, ctx: CtxDep
    ) -> Response:
        token = await directory(request, session, ctx)
        user = await scim.patch_user(session, token, user_id, await json_body(request), ctx)
        return _json(200, scim.resource(user, base(request)))

    @router.delete("/Users/{user_id}", status_code=204)
    @guarded
    async def delete_user(
        request: Request, user_id: str, session: SessionDep, ctx: CtxDep
    ) -> Response:
        token = await directory(request, session, ctx)
        await scim.delete_user(session, token, user_id, ctx)
        return _json(204)

    return router
