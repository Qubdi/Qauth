# SPDX-License-Identifier: Apache-2.0
"""FastAPI integration (`pip install "qubdi-qauth[fastapi]"`)."""

from .kit import AuthKit, add_error_handlers, session_dependency

__all__ = ["AuthKit", "add_error_handlers", "session_dependency"]
