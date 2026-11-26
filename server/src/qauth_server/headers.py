# SPDX-License-Identifier: Apache-2.0
"""Security headers for every response. The UI loads only its own scripts and styles, cannot be
framed, and sends no referrer (invitation and reset links carry secrets in the address)."""

from __future__ import annotations

from starlette.types import ASGIApp, Message, Receive, Scope, Send

CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; "
    "frame-ancestors 'none'; manifest-src 'self'; require-trusted-types-for 'script'"
)
BASE_HEADERS = {
    "content-security-policy": CSP,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=(), geolocation=(), payment=(), publickey-credentials-get=(self), publickey-credentials-create=(self)",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
}


class SecurityHeadersMiddleware:
    """`report_path` (SEC-252) names the endpoint that receives violation reports: the policy then
    gains `report-uri` and `report-to`, and `Reporting-Endpoints` names the group, so a broken page
    or an injection attempt shows up in the server log instead of staying in one browser."""

    def __init__(self, app: ASGIApp, hsts: bool = True, report_path: str | None = None) -> None:
        self.app, self.hsts, self.report_path = app, hsts, report_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                base = dict(BASE_HEADERS)
                if self.report_path:
                    base["content-security-policy"] = (
                        f"{CSP}; report-uri {self.report_path}; report-to csp"
                    )
                    base["reporting-endpoints"] = f'csp="{self.report_path}"'
                for key, value in base.items():
                    if key.encode() not in present:
                        headers.append((key.encode(), value.encode()))
                if self.hsts and b"strict-transport-security" not in present:
                    headers.append(
                        (b"strict-transport-security", b"max-age=31536000; includeSubDomains")
                    )
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, with_headers)
