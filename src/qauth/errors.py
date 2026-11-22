# SPDX-License-Identifier: Apache-2.0
"""Errors raised by qauth. Every error carries a stable `code` and a suggested HTTP status."""


class AuthError(Exception):
    code = "auth_error"
    status = 400

    def __init__(self, code: str | None = None, *, status: int | None = None, **extra: object):
        self.code = code or self.code
        self.status = status or self.status
        self.extra = extra
        super().__init__(self.code)


class InvalidCredentials(AuthError):
    """Wrong password, unknown email, disabled or locked account all look the same."""

    code = "invalid_credentials"
    status = 401

    def __init__(self, retry_after: int | None = None):
        super().__init__(retry_after=retry_after)
        self.retry_after = retry_after


class InvalidToken(AuthError):
    code = "invalid_token"
    status = 401


class Forbidden(AuthError):
    code = "forbidden"
    status = 403


class NotFound(AuthError):
    code = "not_found"
    status = 404


class Conflict(AuthError):
    code = "conflict"
    status = 409


class WeakPassword(AuthError):
    code = "weak_password"
    status = 422

    def __init__(self, rules: list[str]):
        super().__init__(rules=rules)
        self.rules = rules
