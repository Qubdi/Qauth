# SPDX-License-Identifier: Apache-2.0
"""`qauth-server`: run the service. Reads the environment (see settings.py)."""

from __future__ import annotations

import sys

import uvicorn

from .app import create_app
from .settings import Settings, SettingsError


def main() -> int:
    try:
        settings = Settings.from_env()
    except SettingsError as exc:
        print(f"qauth-server: {exc}", file=sys.stderr)
        return 2
    # qauth reads X-Forwarded-For itself, and only from QAUTH_TRUSTED_PROXIES
    uvicorn.run(
        create_app(settings),
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        server_header=False,
        log_level=settings.log_level,
        access_log=False,  # request lines carry reset and SSO tokens in the query string
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
