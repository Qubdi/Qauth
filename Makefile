# SPDX-License-Identifier: Apache-2.0
# One entry point for the everyday commands. Each target calls a script; the host needs only Docker.
# `make` alone lists them. `bash run.sh` (build, run, push the image) stays at the top of the repo.

.DEFAULT_GOAL := help
.PHONY: help start test test-services smoke e2e load check-config openapi

help:   ## List the commands
	@grep -E '^[a-z0-9-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/' | column -t -s "$$(printf '\t')"

start:  ## Make .env, build the image from this checkout and start it (bash run.sh start)
	bash run.sh start

test:   ## Lint and tests on SQLite; pass pytest arguments with ARGS="tests/identity/test_sessions.py"
	bash scripts/test.sh $(ARGS)

test-services: ## The same tests on Postgres and Redis
	bash scripts/test-services.sh $(ARGS)

smoke:  ## The real server image against a real Postgres
	bash scripts/smoke-docker.sh

e2e:    ## Browser tests of the web UI (REPLICAS=2 runs them on two copies)
	bash scripts/e2e-ui.sh

load:   ## Load test with an HTML report (a menu); name a command with ARGS="perf quick"
	bash scripts/load.sh $(ARGS)

check-config: ## Validate the compose files, Kubernetes manifests and Caddyfile (no containers started)
	bash scripts/check-config.sh

openapi: ## Regenerate docs/openapi.json and the docs site pages after a route change
	UPDATE_OPENAPI=1 bash scripts/test.sh tests/fastapi/test_api_conventions.py
	cp docs/openapi.json docs/site/openapi.json
	python3 docs/site/build-openapi.py
	python3 docs/site/build-settings.py
