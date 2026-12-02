<!-- SPDX-License-Identifier: Apache-2.0 -->
<div align="center">

<h1>
  <img src="docs/images/logo.svg" alt="" width="56" height="56" align="absmiddle">
  QAuth
</h1>

**Sign-in for your apps. Keep it on your own server.**

QAuth is an open source sign-in service. Run it as a container next to Postgres, and your apps
send people to it, or call its API from their own sign-in screens. QAuth is a server, not a library:
you run the image and talk to it over OpenID Connect or the REST API.

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)
[![Version: 1.0.1](https://img.shields.io/badge/version-1.0.1-blue)](CHANGELOG.md)
[![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](CONTRIBUTING.md)

[Quick start](#quick-start) • [Features](#features) • [Documentation](#documentation) • [Contributing](#contributing)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/qauth-dark.png">
  <img src="docs/images/qauth-light.png" alt="The QAuth administration console listing the people of an installation, with their last sign-in and actions" width="900">
</picture>

</div>

## Features

- **Accounts and invitations.** Invite one person, or paste a list or a CSV of up to 500 addresses; each gets their own single-use link. Sign-up can be invitation only, open to chosen email domains, or closed. A company directory (Microsoft Entra ID, Okta and the like) can create, rename, turn off and remove people by itself with SCIM 2.0.
- **Sign in the way people expect.** Password (argon2id), passkeys (offered in the browser's autofill), or the company login: Google, Microsoft, Okta, Keycloak or any OpenID Connect provider. People from your company's domains can get an account the first time they sign in.
- **Two-step verification.** An authenticator app or a security key, with recovery codes, a fresh confirmation before anything sensitive, and the strength of each sign-in recorded.
- **Sessions and tokens.** Short-lived signed access tokens, refresh tokens that rotate and are withdrawn if one is replayed, a list of signed-in devices with sign-out everywhere, and scoped API tokens.
- **Watches who signs in.** A sign-in from a new device or country sends a notice, or asks for a code sent to the person's email. Passwords that have appeared in a breach are noticed at sign-in (a check that sends only the first five characters of a hash; off by default).
- **Many apps, each with its own people.** An app has its own users, keys, sessions and security log, or apps share their people by joining a group. Each app chooses its own two-step, single sign-on and email rules, the websites that may call it from a browser, and where the links in its mail lead.
- **Connect an app in either of two ways.** Send people to QAuth's sign-in pages with OpenID Connect, or build your own sign-in screens on the REST API. Apps in any language check the signed tokens; a TypeScript client is included.
- **A security log you can act on.** Every sign-in and change, with filters, CSV export, reports, retention you set, and delivery to a webhook or syslog.
- **Runs on one machine, grows to several.** One container and Postgres is enough. Several copies behind a load balancer (Redis required) share the work, a read replica takes the heavy reports, and the numbers are in [Performance](docs/PERFORMANCE.md).
- **Nothing leaves your server.** No analytics, no calls home. The only outside call is the breached-password check above, and only if you turn it on.

<div align="center">

<img src="docs/images/qauth-reports.png" alt="The QAuth reports page: active accounts, sign-ins per day, failed sign-ins and how many people use two-step verification" width="900">

<sub>Reports show who is here, how they sign in, and how strong that sign-in is.</sub>

</div>

## Quick start

You only need [Docker](https://docs.docker.com/get-docker/) with Compose v2. Pick one way:

- **Option 1, run the published image.** Nothing to clone or build: Compose pulls `qubdi/qauth` from Docker Hub and a PostgreSQL for it.
- **Option 2, clone the repository and build it.** For trying the newest code or working on QAuth; also needs `git`.

### Option 1: run the published image

1. **Make a folder and download the compose file.**

   ```bash
   # a folder for QAuth's files
   mkdir qauth && cd qauth

   # download the compose file into it
   curl -fsSLO https://raw.githubusercontent.com/Qubdi/Qauth/main/docker-compose.yaml
   ```

2. **Download the settings file and replace the placeholder secrets.** The example file is a complete `.env`, with every setting and a comment on each. Its three secrets hold a `CHANGE_ME` placeholder, and the server refuses to start while any of them is still there.

   ```bash
   # save the example settings as your own .env
   curl -fsSL https://raw.githubusercontent.com/Qubdi/Qauth/main/.env.example -o .env
   ```

   Open `.env` in an editor and give these three your own values (make each with `openssl rand -hex 24`, or choose your own):

   ```bash
   # the password of QAuth's own database (letters and digits only)
   QAUTH_POSTGRES_PASSWORD=CHANGE_ME_dummy-postgres-password
   # encrypts the signing keys and the secrets you store (at least 32 characters)
   QAUTH_SECRET_KEY=CHANGE_ME_dummy-secret-key-at-least-48-random-characters
   # the first administrator asks for this (at least 32 characters)
   QAUTH_SETUP_TOKEN=CHANGE_ME_dummy-setup-token
   ```

   Keep this file private and back it up with your database: if `QAUTH_SECRET_KEY` is lost or changed, the stored signing keys and secrets can no longer be read. Everything else has a default that suits one machine, so change it only if you need to: `QAUTH_HOST_PORT` (8080), `QAUTH_HOST_BIND_ADDRESS` to reach QAuth from other machines, or `QAUTH_VERSION` to pin a release. On Windows run these commands in Git Bash or WSL, or download the two files from the repository in your browser and save them as `docker-compose.yaml` and `.env`.

3. **Start QAuth.**

   ```bash
   docker compose up -d     # pulls QAuth and PostgreSQL, then starts them
   docker compose ps        # optional: db should say healthy, api and web running
   ```

4. **Create the first administrator.** Open <http://localhost:8080>. While nobody has an account, the sign-in page shows a **Set up** form: enter the setup token from your `.env`, your email and a password, and you are the administrator.

5. **Add your first app.** Open **Apps and groups**, add an app, and connect it (see below).

Day to day, in the same folder:

```bash
docker compose down                           # stop; your data stays in a Docker volume
docker compose up -d                          # start again
docker compose logs -f api                    # follow the server's log
docker compose pull && docker compose up -d   # update to the newest release
```

QAuth listens on `127.0.0.1` only; [Run the server](docs/SERVER.md) shows how to reach it from other machines, put it behind HTTPS and a proxy, and run it for real.

### Option 2: clone the repository and build it

QAuth is built from your copy of the code, and Compose starts a PostgreSQL for it. Nothing else is installed besides Docker and `git`.

1. **Get the code.**

   ```bash
   git clone https://github.com/Qubdi/Qauth.git
   cd Qauth
   ```

2. **Start it.**

   ```bash
   bash run.sh start        # add --redis for the optional Redis layer
   ```

   This makes a `.env` with random secrets (it never changes a value you have set), builds the image, starts QAuth and Postgres, waits until they are healthy, and prints the **setup token** for the next step. The same three values matter as in Option 1: `QAUTH_POSTGRES_PASSWORD`, `QAUTH_SECRET_KEY` and `QAUTH_SETUP_TOKEN`. Keep `.env` private and back it up with your database. On Windows run the commands in Git Bash or WSL.

3. **Create the first administrator and add your first app.** Open <http://localhost:8080>, enter the setup token, your email and a password in the **Set up** form, then add an app under **Apps and groups**.

Day to day, in the same folder:

```bash
bash run.sh down                  # stop; your data stays in a Docker volume
bash run.sh up                    # start again
bash run.sh logs                  # follow the server's log
git pull && bash run.sh rebuild   # update to the newest code
```

`bash run.sh` alone opens a menu with the same commands, and `make help` lists the shortcuts.

## Connect your first app

- **Send people to QAuth (OpenID Connect).** Single sign-on across your apps, and passwords never reach them. The discovery address is `/auth/oidc/.well-known/openid-configuration`; see [One login for several apps](docs/FEDERATION.md).
- **Build your own sign-in screens (REST API).** Full control of the look. [Your own sign-in screens](docs/OWN-SCREENS.md) walks through it, with a typed example in [`examples/own-screens`](examples/own-screens).
- **Check the tokens in your app.** Any language can verify them with the public keys; see [How apps verify tokens](docs/TOKEN-CONTRACT.md). QAuth tells your app who the person is; what they may do inside it stays your app's own business.

## Documentation

| Guide | What is in it |
| --- | --- |
| [Run the server](docs/SERVER.md) | The image, the first administrator, HTTPS and proxies, backups, health checks |
| [Configuration](docs/CONFIGURATION.md) | Every setting and what it defaults to |
| [HTTP API](docs/openapi.json) | The OpenAPI 3.1 description of every route (also as a page in the documentation site) |
| [Your own sign-in screens](docs/OWN-SCREENS.md) | Build the sign-in on the REST API |
| [One login for several apps](docs/FEDERATION.md) | OpenID Connect, single sign-on across apps |
| [Per-app choices](docs/APPS.md) | Two-step, single sign-on, email, allowed websites, groups |
| [Bringing people in](docs/PROVISIONING.md) | Bulk invite, directory sync (SCIM), accounts on first company sign-in |
| [Sign-ins from somewhere new](docs/RISK.md) | New device or country: a notice, or an emailed code |
| [Where personal data goes](docs/DATA-FLOW.md) | Stores, who else receives personal data, and retention per data class |
| [Scaling](docs/SCALING.md) | Several copies, a read replica, rolling upgrades |
| [Performance](docs/PERFORMANCE.md) | Requests per second by kind, and how to measure it yourself |
| [Threat model](docs/THREAT-MODEL.md) | What it defends against, with the test for each control |
| [Upgrading](docs/UPGRADING.md) | Versions and migrations |

All guides, including error codes, registration modes and the design notes, are listed in [the documentation index](docs/README.md).

## What is in this repository

| Part | Where | Stack |
| --- | --- | --- |
| Server | `src/qauth/`, `server/` | Python 3.12+, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL (Redis optional) |
| Administration console | `server/src/qauth_server/ui_assets/` | Plain JavaScript, no build step, strict content security policy |
| TypeScript client | `clients/typescript/` | Verifies tokens in TypeScript (`@qubdi/qauth-client`) |
| Browser tests | `e2e/` | Playwright, run against the real image |
| Deploy examples | `deploy/` | Docker Compose with several copies and a read replica, Kubernetes manifests |
| Scripts | `scripts/` | Tests, the load test and its HTML report, live checks of replicas |

QAuth is server-only. The Python code is built into the `qauth-server` image; it is not published to PyPI and is not meant to be imported by other projects. To use QAuth from an app, run the server and connect with OpenID Connect, the REST API or the TypeScript client.

## Status

QAuth is at version 1.0.1 (see the [changelog](CHANGELOG.md)). It is built and tested, but it has not had an external security review yet (see the [threat model](docs/THREAT-MODEL.md)). Released migrations are never edited; see [Upgrading](docs/UPGRADING.md).

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first; it covers how to run the tests (the host needs only Docker: `make test`), the code style and pull requests. Found a bug? [Open an issue](https://github.com/Qubdi/Qauth/issues/new?labels=bug). Please follow our [Code of Conduct](CODE_OF_CONDUCT.md). To report a security problem, see [SECURITY.md](SECURITY.md); who decides, and what forks may call themselves, is in [docs/GOVERNANCE.md](docs/GOVERNANCE.md).

## License

QAuth is licensed under the [Apache License, Version 2.0](LICENSE): free to use, modify, self-host and redistribute, for personal and commercial use alike, including offering it to others as a service. Keep the licence and the [NOTICE](NOTICE) with any copy you distribute, and mark files you changed. The licence gives no right to use the QAuth or Qubdi name or logo; see [docs/GOVERNANCE.md](docs/GOVERNANCE.md).
