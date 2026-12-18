# AU-VigilGraph developer commands. Run from the repository root.
# Windows: install make (`winget install ezwinports.make`) or run the commands shown after each target.

COMPOSE   ?= docker compose
SNAPSHOT  ?= demo_twin/snapshot_t1_baseline.json
WORKER    := $(COMPOSE) exec -T backend python -m app.layer1_osint.worker

.PHONY: help env up down logs ps seed reseed reset demo test test-integration

help:            ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/\t/'

env:             ## Create .env from .env.example if missing
	@test -f .env || cp .env.example .env

up: env          ## Build and start Neo4j, PostgreSQL and the backend; wait until healthy
	$(COMPOSE) up -d --build --wait

down:            ## Stop the stack (data volumes are kept)
	$(COMPOSE) down

logs:            ## Follow backend logs
	$(COMPOSE) logs -f backend

ps:              ## Show service status
	$(COMPOSE) ps

seed:            ## Load a twin snapshot: make seed [SNAPSHOT=demo_twin/<file>.json]
	$(WORKER) seed $(SNAPSHOT)

reset:           ## Wipe graph and evidence data (keeps containers and schema)
	$(WORKER) reset

reseed: reset seed  ## Wipe, then load SNAPSHOT

DEMO_ARGS ?= --runs 2
demo:            ## Wipe, load T1, check and score, load T2, diff; offline. make demo [DEMO_ARGS="--pause 10"]
	$(COMPOSE) exec -T backend python -m scripts.run_demo $(DEMO_ARGS)

test:            ## Unit tests (no databases needed)
	cd backend && python -m pytest -q

test-integration: ## Integration tests against throwaway test databases (never the app's data)
	$(COMPOSE) --profile test up -d --wait neo4j-test postgres-test
	cd backend && VIGIL_INTEGRATION=1 python -m pytest -q -m integration
