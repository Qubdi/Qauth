# SPDX-License-Identifier: Apache-2.0
"""The FastAPI layer: the /auth routes the server mounts (docs/EMBEDDING.md for using it in an app)."""

from .kit import AuthKit, add_error_handlers, session_dependency

__all__ = ["AuthKit", "add_error_handlers", "session_dependency"]
