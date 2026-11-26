<!-- SPDX-License-Identifier: Apache-2.0 -->
# Versioning and upgrades

Every product that embeds qauth runs qauth's schema in its own database, so a breaking change hits every product. These rules keep that manageable.

## Pre-release warning

qauth `0.1.0` is **not published yet** (it is unreleased). Until the first release tag, the migrations may still be edited as the design settles (see `src/qauth/migrations/versions/` for the current set). **Do not run a pre-release build against data you keep.** From the first tag on, a released migration is never edited.

## Semantic versioning

| Change | Version |
|---|---|
| Bug fix, no schema change | patch |
| New feature, new optional setting, additive migration (new table or nullable column) | minor |
| Removing or renaming a table, column, endpoint, error code, setting or public Python name; a behavior change that needs product code to change | major |

Before 1.0, minor releases may include breaking changes, and [CHANGELOG.md](../CHANGELOG.md) says so first.

## How the schema is upgraded

- qauth keeps its own Alembic history in the table `qauth_alembic_version`, so it never mixes with a product's migrations.
- Upgrade at deploy time, before the new application version starts:

  ```bash
  qauth migrate                       # from the CLI
  ```
  ```python
  await migrate(engine)               # or from your own startup code
  ```
  A product that runs its own Alembic flow can call `qauth.migrations.upgrade(connection)` from one of its revisions.
- Migrations only touch tables whose names start with `qauth_`.
- Running `migrate` again is harmless. On Postgres it takes an advisory lock first, so instances that migrate at the same moment take turns.
- `qauth-server` no longer migrates at start unless `QAUTH_AUTO_MIGRATE=true` (the default changed to `false`). Add `qauth migrate` to your deploy, or set the variable on a single-instance setup.
- Downgrades exist for development. In production, restore from a backup instead ([BACKUP.md](BACKUP.md)).

## Safe rollouts

A migration that changes existing data is split over two releases ("expand, then contract"):

1. **Release N** adds the new column or table and writes to both old and new. Old code keeps working.
2. **Release N+1** stops reading the old one. A later major release removes it.

This lets a product roll back one version without a database restore, and lets several instances run different patch versions during a rolling deploy.

## What a product should do on upgrade

1. Read the changelog entries ([CHANGELOG.md](../CHANGELOG.md)) of every version between the old and the new.
2. Run `qauth migrate` against a copy of production data first.
3. Run the product's own tests, in particular any that use `kit.require(...)` and `kit.Principal`.
4. Deploy: migrate, then roll out the application.
5. If the release notes list a new permission, register it (`q.registry.register(...)`) and decide which roles get it.

## Compatibility promises

Stable from 1.0: the names in `qauth`, `qauth.fastapi`, `qauth.migrations`; the HTTP paths, request fields and error codes documented in [ERRORS.md](ERRORS.md); the CLI commands; the `QauthConfig` fields. Internal modules (`qauth.models`, `qauth.stores.*`, everything with a leading underscore) may change in a minor release, so read tables through the documented services, not directly.

## Package names

QAuth is released as two things: the Docker image and the TypeScript client. The Python code is not published.

| What | Name | Import / command |
|---|---|---|
| Server | Docker image `qauth-server` (the `qauth-server` command inside it) | the `qauth` command for administration (`qauth migrate`, `qauth rotate-secret`, ...) |
| TypeScript client | `@qubdi/qauth-client` (you need to own the `@qubdi` npm scope to publish it) | `import … from "@qubdi/qauth-client"` |
| Python code (internal) | `qubdi-auth`, built from this repository into the image; not on PyPI | `import qauth` (no stability promise, see [EMBEDDING.md](EMBEDDING.md)) |

A different, unrelated package called `qauth` exists on PyPI. Never `pip install qauth`. The server's Dockerfile installs this repository's own wheel by path before anything else, so a lookalike on the public index can never be picked up.
