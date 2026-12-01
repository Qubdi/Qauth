<!-- SPDX-License-Identifier: Apache-2.0 -->
# Repository layout

Where things live. For what runs and how the pieces fit, see [ARCHITECTURE.md](ARCHITECTURE.md).

```
.
├── src/qauth/             The sign-in service (Python library, built into the image, not published)
│   ├── identity/          Accounts, passwords, sessions, invitations, recovery, API tokens, impersonation
│   ├── security/          TOTP, passkeys, step-up, sign-in risk, assurance, key rotation
│   ├── federation/        SSO client, OpenID Connect provider, SCIM, introspection
│   ├── tenancy/           Projects (apps), user pools, roles and permissions, app events
│   ├── operations/        Housekeeping, retention, reports, privacy, audit sinks, health, metrics
│   ├── stores/            Short-lived state: Postgres, memory (tests), Redis
│   ├── fastapi/           The /auth, admin and SCIM routes and their schemas
│   ├── migrations/        Alembic history (table qauth_alembic_version)
│   ├── data/              Bundled data (common password list)
│   └── *.py               app, config, models, keys, crypto, tokens, audit, authz, email, events, cli ...
├── server/                The deployable app (its own package and Dockerfile)
│   └── src/qauth_server/  Settings, app factory, background workers, security headers, web UI, replica
│       └── ui_assets/     The console: plain JavaScript and CSS, no build step
├── clients/typescript/    @qubdi/qauth-client (npm package) with its own tests
├── tests/                 Tests for src/qauth (see below)
├── server/tests/          Tests for qauth_server
├── e2e/                   Browser tests (Playwright, Node) run against the real image
├── examples/              A FastAPI app and own-screens sample
├── deploy/                Compose overlays, Caddy, HAProxy, Kubernetes, replica and role scripts
├── scripts/               Test, backup, load-test and live-check scripts, version checks
├── docs/                  Guides; site/ is the people guide as static HTML; openapi.json
└── .github/               CI, release and security workflows, issue and PR templates
```

`qauth` never imports `qauth_server`. The server depends on the library, not the other way round.

## Where tests live

| Folder | Covers | Tooling |
|---|---|---|
| `tests/` | `src/qauth`. One folder per package (`identity/`, `security/`, `federation/`, `tenancy/`, `operations/`, `stores/`), `core/` for the top-level modules, `fastapi/` for the HTTP layer, `examples/` for the example app, `repo/` for checks on the repository itself (release files, SPDX headers, docs sync) | pytest |
| `server/tests/` | `server/src/qauth_server`: settings, limiter, web, UI, replicas | pytest |
| `clients/typescript/test/` | The TypeScript client | Node |
| `e2e/tests/` | The built image through a real browser | Playwright |

One `pytest` run from the repository root covers `tests/` and `server/tests/` (`testpaths` in `pyproject.toml`). Shared helpers are `tests/flows.py`, `tests/http_helpers.py`, `tests/fake_idp.py` and `tests/virtual_authenticator.py`. A new module and its test go in matching folders ([CONTRIBUTING.md](../CONTRIBUTING.md)).

## Why separate test folders

Each test folder sits with the thing it tests. `server/` is its own installable package, so its tests travel with it. `e2e/` and the client are Node projects with their own lockfiles and CI jobs, and keeping them out of `tests/` keeps Python and Node dependencies apart.
