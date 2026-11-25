<!-- SPDX-License-Identifier: Apache-2.0 -->
# qauth

An embedded identity module for Python apps (Apache 2.0). It gives a FastAPI app invite-only registration, sign-in, sessions, MFA (authenticator app and security keys), step-up, roles and permissions (including admin-defined roles), audit with webhook and syslog sinks, API tokens, email flows, OpenID Connect sign-in, account export and deletion, health and metrics, without a separate auth service.

- **Isolated by default.** Each app keeps its own users, keys, sessions and audit log in its own Postgres database. Nothing is shared between apps unless you choose to connect them.
- **Postgres only.** Redis is optional and runs on top of Postgres; Postgres stays the source of truth.
- **Small surface.** An app mounts one router, registers its permissions, and uses two dependencies.

> **Status: pre-release (0.1.0, not yet published). The library, FastAPI layer and CLI are built and tested (steps S0 to S20 and the extras N1 to N18 of the [plan](docs/PLAN.md)). The Docker server, web UI, TypeScript client and the optional one-login-for-several-apps mode are built too.** The schema's first migration may still change until the first tag. See [docs/UPGRADING.md](docs/UPGRADING.md). It has not had an external security review ([docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)).

## Quickstart

```python
import os
from typing import Annotated

from fastapi import Depends, FastAPI
from sqlalchemy.ext.asyncio import create_async_engine

from qauth import Principal, Qauth, QauthConfig, Scope
from qauth.fastapi import AuthKit, session_dependency
from qauth.migrations import migrate

engine = create_async_engine(os.environ["QAUTH_DATABASE_URL"])  # postgresql+asyncpg://...
q = Qauth(QauthConfig(secret_key=os.environ["QAUTH_SECRET_KEY"], product="myapp"))

# 1. Tell qauth what your product can do, and which roles get which permission
q.registry.register("myapp", {"myapp.note.create": "Create notes", "myapp.note.delete": "Delete notes"})
q.registry.set_role("member", ["myapp.note.create"])
q.registry.set_role("admin", ["myapp.*"])

kit = AuthKit(q, session_dependency(engine))


async def lifespan(app: FastAPI):
    await migrate(engine)  # creates or upgrades the qauth_* tables
    yield


app = FastAPI(lifespan=lifespan)
kit.install(app)  # mounts /auth/* and the error handlers


# 2. Protect your routes
@app.get("/me")
async def me(principal: kit.Principal) -> dict[str, str]:  # any signed-in person or API token
    return {"email": principal.email}


def workspace(request) -> Scope:
    return Scope("workspace", request.path_params["wid"])


@app.delete("/w/{wid}/notes/{nid}")
async def delete_note(
    wid: str, nid: str,
    principal: Annotated[Principal, Depends(kit.require("myapp.note.delete", scope=workspace))],
) -> dict[str, bool]:
    return {"deleted": True}
```

Create the first administrator with the CLI (or `POST /auth/bootstrap`):

```bash
export QAUTH_DATABASE_URL=postgresql+asyncpg://...  QAUTH_SECRET_KEY=...
qauth migrate
qauth create-admin --email you@example.com --name You    # prompts for a password
```

A runnable version lives in [`examples/app.py`](examples/app.py).

## Documentation

| Document | What it covers |
|---|---|
| [docs/INTEGRATION.md](docs/INTEGRATION.md) | Step by step guide, production checklist, events, Redis, maintenance |
| [docs/OWN-SCREENS.md](docs/OWN-SCREENS.md) | Build your own sign-in screens on the REST API (with a typed example) |
| [docs/REGISTRATION.md](docs/REGISTRATION.md) | Invitation only, open sign-up or closed, chosen by an administrator |
| [docs/ASSURANCE.md](docs/ASSURANCE.md) | One-factor and two-factor sessions, `require_aal`, `acr` and `amr` |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every setting with its default |
| [docs/ERRORS.md](docs/ERRORS.md) | Error codes, statuses and what to do |
| [docs/UPGRADING.md](docs/UPGRADING.md) | Versioning and migration policy |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | What it defends against, with the test for each control |
| [docs/SERVER.md](docs/SERVER.md) | Run it as a container with a web UI |
| [docs/RISK.md](docs/RISK.md) | Sign-ins from a new device or country: notice, or an emailed code |
| [docs/PROVISIONING.md](docs/PROVISIONING.md) | Bulk invite from a CSV, and directory sync (SCIM) |
| [docs/APPS.md](docs/APPS.md) | Per-app choices for two-step verification, single sign-on and email |
| [docs/FEDERATION.md](docs/FEDERATION.md) | One login for several apps (optional) |
| [docs/TOKEN-CONTRACT.md](docs/TOKEN-CONTRACT.md) | How apps in any language verify tokens |
| [docs/QPLAN-INTEGRATION.md](docs/QPLAN-INTEGRATION.md) | How QPlan can adopt it, and what must exist first |
| [docs/DESIGN.md](docs/DESIGN.md) | The full design |
| [docs/PLAN.md](docs/PLAN.md) | Build plan and progress |

## Development

The host needs only Docker.

```bash
scripts/test.sh              # lint and tests on SQLite
scripts/test-services.sh     # the same on Postgres 19 and Redis 8
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) to run the tests and propose a change, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [docs/GOVERNANCE.md](docs/GOVERNANCE.md) (who decides, and use of the name). To report a vulnerability, follow [SECURITY.md](SECURITY.md); do not open a public issue.

## Licence

Apache 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
