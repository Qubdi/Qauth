<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing to qauth

Thank you for helping. This page covers how to run the tests, the code style and how to propose a change.

## Licence of contributions

qauth is Apache 2.0. Under section 5 of that licence, anything you send in a pull request is licensed under the same terms unless you say otherwise. There is no CLA. We ask for no sign-off either; if you want to add `Signed-off-by` (DCO) to your commits, that is welcome but not required.

## Run the tests

The host needs only Docker.

```bash
scripts/test.sh                 # ruff and pytest on SQLite
scripts/test.sh tests/identity/test_sessions.py # pass pytest arguments through
COVERAGE=1 scripts/test.sh      # with coverage (CI requires 90%)
scripts/test-services.sh        # the same against Postgres and Redis
scripts/check-config.sh         # validate the compose files, Kubernetes manifests and Caddyfile (make check-config)
scripts/e2e-ui.sh               # browser tests (Playwright); REPLICAS=2 runs them against two copies
bash scripts/load.sh                    # load test with an HTML report (a menu: perf, compare, quick)
```

The TypeScript client is in `clients/typescript` (`npm ci && npm test`).

## Where the code is

`src/qauth/` holds the shared core at the top (`app`, `config`, `models`, `errors`, `audit`, `authz`, `keys`, `email` ...), the HTTP layer in `fastapi/`, and the features in subpackages:

| Package | What is in it |
|---|---|
| `identity/` | accounts, credentials, passwords, sessions, sign-up, recovery, API tokens, impersonation |
| `security/` | two-step verification, passkeys, step-up, sign-in risk, key and secret rotation |
| `federation/` | single sign-on, the OpenID Connect provider, domains, SCIM, token introspection |
| `tenancy/` | projects, realms (groups), roles, app lifecycle events |
| `operations/` | maintenance, audit retention, reports, privacy, event sinks, the ops report |

`tests/` mirrors it: one folder per package (`tests/identity/`, `tests/security/`, `tests/federation/`, `tests/tenancy/`, `tests/operations/`), `tests/core/` for the shared modules, `tests/fastapi/` for the HTTP layer, `tests/stores/` for the storage backends (Redis and Postgres tests included), `tests/examples/` for the example app, and `tests/repo/` for checks on the repository itself (release files, a package smoke test). Helpers that several test files share are in `tests/flows.py` and `tests/http_helpers.py`. Put a new module and its test in the matching folders.

## Code style

- Python 3.12 or newer, linted by `ruff check` (line length 100). `scripts/test.sh` runs it; CI fails on any warning.
- Every source file starts with `SPDX-License-Identifier: Apache-2.0` (a comment, or an HTML comment in Markdown). A new migration needs it too. `tests/repo/test_spdx_headers.py` checks every tracked `.py`, `.sh`, `.ts` and `.md` file (the issue templates excepted).
- Add a test with the change. A fix starts with a test that fails.
- Keep both ways of integrating in step. If a change touches tokens, claims, events or errors, change the redirect (OpenID Connect) and REST paths together, and update both sets of docs.
- Use the project's words in the interface and docs: *app*, *group*, *person*. Do not reintroduce *product* or *pool* (the existing `product` setting and `pool` metric label stay for compatibility).
- A schema change needs an Alembic migration that works on SQLite and Postgres. See [docs/UPGRADING.md](docs/UPGRADING.md). An index on a table that can be large (the audit log, sessions, tokens, the outbox) is built `CONCURRENTLY` on Postgres, which cannot run inside the migration's transaction: add it in its own step after the migration (as `validate_constraints` does for constraints), not with `op.create_index` in the middle of a boot-time migration. Small or new tables may use `op.create_index` directly.

## Add a route

1. Put the handler in the matching `src/qauth/fastapi/` module and call a method of the feature's service; do not put logic in the handler.
2. Raise `AuthError` with a stable `code`; add each new code to [docs/ERRORS.md](docs/ERRORS.md).
3. Add a test in `tests/fastapi/` (and one for the logic in the feature's folder).
4. Regenerate the route reference and the site pages with `make openapi`. It runs `UPDATE_OPENAPI=1 scripts/test.sh tests/fastapi/test_api_conventions.py` (which rewrites `docs/openapi.json`), copies it to `docs/site/openapi.json` and runs `python3 docs/site/build-openapi.py` and `python3 docs/site/build-settings.py`. Commit the changed files; `tests/repo/test_docs_site_sync.py` fails if they are out of step.
5. Add a line to [CHANGELOG.md](CHANGELOG.md).

## Add a migration

1. Copy the newest file in `src/qauth/migrations/versions/`, give it the next number and `down_revision`, and keep the SPDX header.
2. Make it work on SQLite and Postgres; build indexes on large tables as described above.
3. Update [docs/DATABASE.md](docs/DATABASE.md) (and the migration count in it) in the same commit.
4. Test it with `scripts/test.sh` and `scripts/test-services.sh`.

## Branches and commits

Name a branch for what it does (`fix/refresh-race`, `docs/runbook-breach`). Write commit subjects in the imperative with a type prefix as in `git log` (`fix:`, `feat:`, `docs:`, `test:`, `chore:`), one change per commit.

## Propose a change

1. For anything bigger than a small fix, open an issue first so we can agree on the approach.
2. Fork, create a branch from `main`, make the change, and run `scripts/test.sh`.
3. Open a pull request. Say what changed and why, and how you tested it. Keep it focused: one change per pull request.
4. A maintainer reviews it. CI must pass before it is merged.

## Security problems

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).

## Conduct

By taking part you agree to the [Code of Conduct](CODE_OF_CONDUCT.md). Governance and the use of the name are in [docs/GOVERNANCE.md](docs/GOVERNANCE.md).
