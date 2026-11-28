# SPDX-License-Identifier: Apache-2.0
"""Event hooks. A product subscribes to learn what happened (for example to release an edit lock
when a session is revoked). Handlers can never break the action that emitted the event."""

from __future__ import annotations

import asyncio
import inspect
import logging
from collections import defaultdict
from collections.abc import Awaitable, Callable
from typing import Any

log = logging.getLogger("qauth.events")

SESSION_REVOKED = "session.revoked"  # session_ids, user_id, reason
USER_DISABLED = "user.disabled"  # user_id
USER_ENABLED = "user.enabled"  # user_id
USER_DELETED = "user.deleted"  # user_id (the account and its data are gone)
ROLE_CHANGED = "role.changed"  # user_id, role, scope_type, scope_id, action ("assigned"|"removed")

HANDLER_TIMEOUT = 10.0  # seconds a handler may hold up the action that emitted the event

Handler = Callable[..., Awaitable[None] | None]


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = defaultdict(list)

    def on(self, event: str, handler: Handler | None = None) -> Any:
        """Subscribe `handler(**payload)`; usable as `bus.on(name, fn)` or as a decorator."""
        if handler is not None:
            self._handlers[event].append(handler)
            return handler

        def decorator(fn: Handler) -> Handler:
            self._handlers[event].append(fn)
            return fn

        return decorator

    def off(self, event: str, handler: Handler) -> None:
        if handler in self._handlers[event]:
            self._handlers[event].remove(handler)

    async def emit(self, event: str, **payload: Any) -> None:
        """Call every handler in order. A failing handler is logged and skipped."""
        for handler in list(self._handlers.get(event, ())):
            try:
                result = handler(**payload)
                if inspect.isawaitable(result):
                    await asyncio.wait_for(result, HANDLER_TIMEOUT)
            except TimeoutError:
                log.error(
                    "handler for %s took longer than %s s and was stopped", event, HANDLER_TIMEOUT
                )
            except Exception:
                log.exception("handler for %s failed", event)
