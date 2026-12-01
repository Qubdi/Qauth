<!-- SPDX-License-Identifier: Apache-2.0 -->
# QAuth documentation

Start with the [project README](../README.md) for the Docker quickstart. Then pick a guide by what you are doing.

## Run it

| Guide | What it covers |
|---|---|
| [SERVER.md](SERVER.md) | The `qauth-server` image: run it, first administrator, health and readiness |
| [CONFIGURATION.md](CONFIGURATION.md) | Every setting and environment variable |
| [SCALING.md](SCALING.md) | Several copies behind a load balancer (Redis required), read replica |
| [PERFORMANCE.md](PERFORMANCE.md) | Requests per second by kind, and how to measure it |
| [UPGRADING.md](UPGRADING.md) | Moving between versions |
| [BACKUP.md](BACKUP.md) | Backing up, proving a backup restores, restoring |
| [DATA-FLOW.md](DATA-FLOW.md) | Where personal data is stored, who else receives it, and how long it is kept |
| [RUNBOOK.md](RUNBOOK.md) | Service down, failed migration, image rollback, database restore |

## Connect an app

| Guide | What it covers |
|---|---|
| [FEDERATION.md](FEDERATION.md) | OpenID Connect: one login for several apps |
| [OWN-SCREENS.md](OWN-SCREENS.md) | The REST API, for apps that show their own sign-in screens |
| [TOKEN-CONTRACT.md](TOKEN-CONTRACT.md) | How apps in any language verify tokens |
| [ERRORS.md](ERRORS.md) | Error codes and what they mean |
| [APPS.md](APPS.md) | Per-app choices for two-step verification, single sign-on and email |
| [REGISTRATION.md](REGISTRATION.md) | Who may create an account, and how |
| [PROVISIONING.md](PROVISIONING.md) | Bulk invite from a CSV, and directory sync (SCIM) |

## Security and governance

| Guide | What it covers |
|---|---|
| [THREAT-MODEL.md](THREAT-MODEL.md) | What QAuth defends against, and what it does not |
| [ASSURANCE.md](ASSURANCE.md) | Sign-in strength and step-up |
| [RISK.md](RISK.md) | Sign-ins from a new device or country |
| [GOVERNANCE.md](GOVERNANCE.md) | Roles, access and audit |

## Design

| Document | What it covers |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | What runs and what it is made of today |
| [LAYOUT.md](LAYOUT.md) | Where each part lives in the repository, and where its tests are |
| [DATABASE.md](DATABASE.md) | Every table: columns, types, keys, indexes, constraints and what each is for |
| [DESIGN.md](DESIGN.md) | The original v1 design (history) |
| [EMBEDDING.md](EMBEDDING.md) | Using the Python code in-process (not published, not a supported way) |

## The documentation website

[`site/`](site/) holds the people guide as plain HTML and CSS (no build step to read it): getting started, signing in, running an organisation, apps and groups, connecting an app, running it yourself, troubleshooting, the API reference and the settings page. Open `site/index.html` in a browser, or host the folder on any static server. `site/style-guide.html` explains the design so other products can reuse it.

Two pages are generated from files in this folder, so they cannot drift from the code:

| Page | Built from | Rebuild |
|---|---|---|
| `site/openapi.html` (API reference) | `openapi.json`, which `tests/fastapi/test_api_conventions.py` keeps equal to the real routes | `python3 site/build-openapi.py` |
| `site/settings.html` (the `.env` page) | `CONFIGURATION.md` | `python3 site/build-settings.py` |

Rebuild them in the same change that alters a route or a setting. To put the site on a web server, copy the `site/` folder to the folder the server serves (`rsync -a --exclude 'build-*.py' docs/site/ <destination>/` does this and leaves the build scripts behind). The design (`site/docs.css`, `site/docs.js`) is shared by all products' docs: keep one copy in step with the others.
