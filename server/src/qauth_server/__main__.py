# SPDX-License-Identifier: Apache-2.0
"""`qauth-server`: run the service. It takes no arguments: every setting is an environment variable
(QAUTH_SECRET_KEY, QAUTH_DATABASE_URL, QAUTH_PUBLIC_URL, ...; see docs/CONFIGURATION.md and settings.py)."""

from __future__ import annotations

import asyncio
import sys
from typing import Any

import uvicorn

from .app import create_app
from .limiter import ConcurrencyLimit
from .settings import Settings, SettingsError


class Server(uvicorn.Server):
    """A stop signal first makes `/auth/ready` answer 503 and waits `delay` seconds, so a load
    balancer takes the copy out of rotation before it stops accepting connections; then the normal
    graceful stop runs (requests in flight finish, up to `timeout_graceful_shutdown`). A second
    signal during the wait stops at once."""

    def __init__(self, config: uvicorn.Config, app: Any, delay: int) -> None:
        super().__init__(config)
        self._app, self._delay, self._waiting = app, delay, False

    def handle_exit(self, sig: int, frame: Any) -> None:
        if self._delay <= 0 or self._waiting or self.should_exit:
            self._waiting = False
            super().handle_exit(sig, frame)
            return
        self._app.state.draining = True
        self._waiting = True
        asyncio.get_running_loop().call_later(self._delay, self._stop_now, sig, frame)

    def _stop_now(self, sig: int, frame: Any) -> None:
        if self._waiting:  # not already stopped by a second signal
            self._waiting = False
            super().handle_exit(sig, frame)


def main() -> int:
    if any(
        a in ("-h", "--help") for a in sys.argv[1:]
    ):  # before the settings load, which needs a secret
        print(__doc__)
        return 0
    try:
        settings = Settings.from_env()
    except SettingsError as exc:
        print(f"qauth-server: {exc}", file=sys.stderr)
        return 2
    if settings.role == "web":
        from .web import create_web_app

        app = create_web_app(settings)
    else:
        app = create_app(settings)
    # SRV-077: unset, a process takes about four requests per database connection it may open;
    # the rest get an immediate 503 instead of waiting out the pool timeout
    limit = settings.max_concurrency or (
        1000 if settings.role == "web" else 4 * (settings.db_pool_size + settings.db_max_overflow)
    )
    # qauth reads X-Forwarded-For itself, and only from QAUTH_TRUSTED_PROXIES
    config = uvicorn.Config(
        ConcurrencyLimit(app, limit, settings.prefix),  # SRV-077, SRV-370: probes are exempt
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
        log_level=settings.log_level,
        # json logs: leave uvicorn's own text handlers out, so its lines reach the root JSON handler too
        log_config=None if settings.log_format == "json" else uvicorn.config.LOGGING_CONFIG,
        access_log=False,  # request lines carry reset and SSO tokens in the query string
        timeout_graceful_shutdown=settings.shutdown_timeout,
    )
    Server(config, app, settings.shutdown_delay or 0).run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
