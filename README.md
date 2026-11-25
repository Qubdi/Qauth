<!-- SPDX-License-Identifier: Apache-2.0 -->
# QAuth

A self-hosted sign-in service (Apache 2.0). Run it as a container next to Postgres, and your apps send people to it, or call its API from their own sign-in screens. It gives you accounts, invitations and bulk invite, sign-in with a password, a passkey or your company login (Google, Microsoft, Okta, Keycloak), two-step verification, sessions and API tokens, email flows, groups of apps that share their people, directory sync (SCIM), a security log, and an administration console, without writing any of it.

- **Two ways to connect an app.** Send people to QAuth's sign-in pages with OpenID Connect (single sign-on across apps, passwords stay in QAuth), or build your own sign-in screens on the REST API. Any language: apps check the signed tokens ([docs/TOKEN-CONTRACT.md](docs/TOKEN-CONTRACT.md)); a TypeScript client is in `clients/typescript`.
- **Each app keeps its own people by default.** Its own users, keys, sessions and security log. Apps share people only when you put them in a group.
- **Postgres only.** Redis is optional and runs on top of Postgres; Postgres stays the source of truth.
- **What people may do inside an app is the app's own business.** QAuth tells you who the person is; it does not hold your app's roles.

> **Status: pre-release (0.1.0).** Built and tested; it has not had an external security review ([docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)). The schema's first migration may still change until the first tag. See [docs/UPGRADING.md](docs/UPGRADING.md).

## Quickstart

```bash
bash run.sh start               # makes .env with random secrets, builds the image and starts it (add --redis for Redis)
```

(`bash run.sh` alone opens a menu: start, stop, rebuild, push the image, tests, load test. By hand: `cp .env.example .env`, fill in `POSTGRES_PASSWORD`, `QAUTH_SECRET_KEY` and `QAUTH_SETUP_TOKEN`, then `docker compose up --build`.)

Open <http://localhost:8080>. While nobody has an account, the sign-in page shows a **Set up** form: enter the setup token, your email and a password, and you are the first administrator. Then add an app under Apps, and connect it:

- **OpenID Connect (redirect):** [docs/FEDERATION.md](docs/FEDERATION.md). Discovery is at `/auth/oidc/.well-known/openid-configuration`.
- **Your own sign-in screens (REST):** [docs/OWN-SCREENS.md](docs/OWN-SCREENS.md), with a typed example in [`examples/own-screens`](examples/own-screens).

Running it for real (HTTPS, proxy, backups, replicas): [docs/SERVER.md](docs/SERVER.md).

## Documentation

| Document | What it covers |
|---|---|
| [docs/SERVER.md](docs/SERVER.md) | Run it as a container with a web UI |
| [docs/OWN-SCREENS.md](docs/OWN-SCREENS.md) | Build your own sign-in screens on the REST API (with a typed example) |
| [docs/REGISTRATION.md](docs/REGISTRATION.md) | Invitation only, open sign-up or closed, chosen by an administrator |
| [docs/ASSURANCE.md](docs/ASSURANCE.md) | One-factor and two-factor sessions, `require_aal`, `acr` and `amr` |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Every setting with its default |
| [docs/ERRORS.md](docs/ERRORS.md) | Error codes, statuses and what to do |
| [docs/UPGRADING.md](docs/UPGRADING.md) | Versioning and migration policy |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | What it defends against, with the test for each control |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | How many requests per second it takes, by kind: sign-in, sign-out, sessions, token checks |
| [docs/SCALING.md](docs/SCALING.md) | Run several copies behind a load balancer (Redis required), with examples |
| [docs/RISK.md](docs/RISK.md) | Sign-ins from a new device or country: notice, or an emailed code |
| [docs/PROVISIONING.md](docs/PROVISIONING.md) | Bulk invite from a CSV, and directory sync (SCIM) |
| [docs/APPS.md](docs/APPS.md) | Per-app choices for two-step verification, single sign-on and email |
| [docs/FEDERATION.md](docs/FEDERATION.md) | One login for several apps (optional) |
| [docs/TOKEN-CONTRACT.md](docs/TOKEN-CONTRACT.md) | How apps in any language verify tokens |
| [docs/QPLAN-INTEGRATION.md](docs/QPLAN-INTEGRATION.md) | How QPlan could adopt it (deferred) |
| [docs/EMBEDDING.md](docs/EMBEDDING.md) | Using the Python code inside a FastAPI app (not published, not a supported way) |
| [docs/DESIGN.md](docs/DESIGN.md) | The full design |
| [docs/PLAN.md](docs/PLAN.md) | Build plan and progress |

## Development

The host needs only Docker.

```bash
scripts/test.sh              # lint and tests on SQLite
scripts/test-services.sh     # the same on Postgres 19 and Redis 8
bash scripts/load.sh                 # load test (a menu) with an HTML report: `perf` (requests per second by kind), `compare` (1, 2, 4 copies), `quick`
```

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) to run the tests and propose a change, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [docs/GOVERNANCE.md](docs/GOVERNANCE.md) (who decides, and use of the name). To report a vulnerability, follow [SECURITY.md](SECURITY.md); do not open a public issue.

## Licence

Apache 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
