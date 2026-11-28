# SPDX-License-Identifier: Apache-2.0
"""What the generated spec (docs/openapi.json) says about errors, redirects, form bodies and SCIM.

Only documentation: nothing here changes what a route does. The error bodies match the handlers in
`kit_common.install_error_handlers`, the OAuth bodies match `kit_oidc.oidc_error` and the SCIM
bodies match `federation.scim.ScimError.body`.
"""

from typing import Any

from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field


class ErrorDetail(BaseModel):
    code: str = Field(description="A stable code from docs/ERRORS.md.")
    fields: list[str] | None = Field(
        default=None, description="Only on 422: the names of the fields that failed validation."
    )
    rules: list[str] | None = Field(default=None, description="Only on weak_password.")
    scope: str | None = Field(default=None, description="Only on an invalid API-token scope.")
    holders: int | None = Field(default=None, description="Only on role_in_use.")
    reason: str | None = Field(default=None, description="Why a settings change or test failed.")


class ErrorOut(BaseModel):
    error: ErrorDetail


class OAuthErrorOut(BaseModel):
    """The OAuth 2.0 error answer (RFC 6749 5.2) of the OpenID Connect endpoints."""

    error: str
    error_description: str | None = None


class OidcTokenOut(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    id_token: str
    scope: str
    refresh_token: str | None = Field(default=None, description="Only with offline_access.")


class ScimName(BaseModel):
    formatted: str | None = None
    givenName: str | None = None
    familyName: str | None = None


class ScimEmail(BaseModel):
    value: str
    primary: bool | None = None


class ScimMeta(BaseModel):
    resourceType: str = "User"
    created: str | None = None
    location: str | None = None


class ScimUser(BaseModel):
    schemas: list[str] = ["urn:ietf:params:scim:schemas:core:2.0:User"]
    id: str | None = Field(default=None, description="Set by QAuth.")
    userName: str = Field(description="The person's email address.")
    displayName: str | None = None
    name: ScimName | None = None
    emails: list[ScimEmail] | None = None
    active: bool | None = None
    meta: ScimMeta | None = None


class ScimListResponse(BaseModel):
    schemas: list[str] = ["urn:ietf:params:scim:api:messages:2.0:ListResponse"]
    totalResults: int
    startIndex: int
    itemsPerPage: int
    Resources: list[ScimUser]


class ScimErrorOut(BaseModel):
    schemas: list[str] = ["urn:ietf:params:scim:api:messages:2.0:Error"]
    status: str
    detail: str
    scimType: str | None = None


class ScimJSONResponse(JSONResponse):
    media_type = "application/scim+json"


def _err(description: str, model: type[BaseModel] = ErrorOut) -> dict[str, Any]:
    return {"model": model, "description": description}


# the answers any route of the auth API can give (kit_common error handlers)
ERROR_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: _err("Not signed in, or the token is invalid or expired (`WWW-Authenticate: Bearer`)."),
    403: _err("Signed in but not allowed (permission, CSRF, step-up or MFA required)."),
    404: _err("Not found."),
    409: _err("The request conflicts with the current state (already exists, in use)."),
    422: _err("A parameter or body field failed validation; `fields` names them."),
    429: _err("Too many attempts; `Retry-After` says when to try again."),
}

SCIM_RESPONSES: dict[int | str, dict[str, Any]] = {
    400: _err("The request is malformed (`scimType` says how).", ScimErrorOut),
    401: _err("Missing or invalid bearer token.", ScimErrorOut),
    403: _err("Not allowed.", ScimErrorOut),
    404: _err("No such user.", ScimErrorOut),
    409: _err("A user with this userName already exists.", ScimErrorOut),
    429: _err("Too many attempts.", ScimErrorOut),
}

OAUTH_ERROR = _err("An OAuth error: `error` and `error_description`.", OAuthErrorOut)


def redirect(description: str = "Redirect.") -> dict[int | str, dict[str, Any]]:
    """A 302 with its `Location` header (the routes that answer one declare `status_code=302`)."""
    return {
        302: {
            "description": description,
            "headers": {
                "Location": {
                    "description": "Where the browser goes next.",
                    "schema": {"type": "string"},
                }
            },
        }
    }


def _form(properties: dict[str, str], required: list[str] | None = None) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": {k: {"type": "string", "description": v} for k, v in properties.items()},
    }
    if required:
        schema["required"] = required
    return {
        "requestBody": {
            "required": bool(required),
            "content": {"application/x-www-form-urlencoded": {"schema": schema}},
        }
    }


AUTHORIZE_FORM = _form(
    {
        "client_id": "The app's client id.",
        "redirect_uri": "One of the app's registered addresses.",
        "response_type": "`code`.",
        "scope": "Space-separated scopes, `openid` first.",
        "state": "Returned unchanged.",
        "nonce": "Copied into the ID token.",
        "code_challenge": "PKCE challenge (S256).",
        "code_challenge_method": "`S256`.",
        "prompt": "`none`, `login`, ...",
        "max_age": "Seconds since sign-in the app accepts.",
        "acr_values": "Requested assurance level.",
    },
    ["client_id", "response_type"],
)
TOKEN_FORM = _form(
    {
        "grant_type": "`authorization_code` or `refresh_token`.",
        "code": "The authorization code.",
        "redirect_uri": "The address used in the authorize request.",
        "code_verifier": "The PKCE verifier.",
        "refresh_token": "For `grant_type=refresh_token`.",
        "client_id": "When the app does not use HTTP Basic.",
        "client_secret": "When the app does not use HTTP Basic.",
    },
    ["grant_type"],
)
REVOKE_FORM = _form(
    {
        "token": "The refresh token to withdraw.",
        "token_type_hint": "`refresh_token`.",
        "client_id": "When the app does not use HTTP Basic.",
        "client_secret": "When the app does not use HTTP Basic.",
    },
    ["token"],
)
LOGOUT_FORM = _form(
    {
        "id_token_hint": "An ID token QAuth issued to the app.",
        "post_logout_redirect_uri": "One of the app's registered addresses.",
        "state": "Returned unchanged.",
        "client_id": "The app's client id.",
    }
)
BACKCHANNEL_FORM = _form(
    {"logout_token": "The identity provider's signed logout token."}, ["logout_token"]
)

_SCIM_BODY = {"application/scim+json": {"schema": {"$ref": "#/components/schemas/ScimUser"}}}
SCIM_USER_BODY: dict[str, Any] = {"requestBody": {"required": True, "content": _SCIM_BODY}}
SCIM_PATCH_BODY: dict[str, Any] = {
    "requestBody": {
        "required": True,
        "content": {
            "application/scim+json": {
                "schema": {
                    "type": "object",
                    "required": ["Operations"],
                    "properties": {
                        "schemas": {"type": "array", "items": {"type": "string"}},
                        "Operations": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "required": ["op"],
                                "properties": {
                                    "op": {"type": "string", "enum": ["add", "replace", "remove"]},
                                    "path": {"type": "string"},
                                    "value": {},
                                },
                            },
                        },
                    },
                }
            }
        },
    }
}
