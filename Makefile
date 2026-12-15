MINUTES ?= 15
PYTHON ?= python3
COMPOSE ?= docker compose
GO_IMAGE ?= golang:1.25-alpine
OPA_IMAGE ?= openpolicyagent/opa:1.23.2

.DEFAULT_GOAL := help
.PHONY: help up wait demo quick check test test-broker test-policy logs down reset

help: ## List the targets
	@grep -E "^[a-z-]+:.*## " $(MAKEFILE_LIST) | awk -F ":.*## " '{printf "  make %-12s %s\n", $$1, $$2}'

up: ## Start Keycloak, OPA, Trino, the broker and the no-check Trino baseline
	$(COMPOSE) --profile baseline up -d --build

wait: ## Wait until every service answers (up to 5 minutes)
	$(PYTHON) scripts/wait_ready.py --timeout 300

demo: up wait ## Full run (MINUTES=15, about 22 minutes), then check the results
	$(PYTHON) scripts/run_demo.py --minutes $(MINUTES) --out results/latest.json
	$(PYTHON) scripts/check_results.py results/latest.json

quick: ## Shorter run (6 minutes, about 12 in all): still long enough for a token to expire
	$(MAKE) demo MINUTES=6

check: ## Check the last run (results/latest.json) and compare it with the reference run
	$(PYTHON) scripts/check_results.py results/latest.json

test: test-broker test-policy ## Unit tests for the broker and the policy, no running services needed

test-broker: ## Broker tests (local Go if installed, else in a container)
	@if command -v go >/dev/null 2>&1; then cd broker && go test ./...; \
	else docker run --rm -v "$(CURDIR)/broker:/src" -w /src $(GO_IMAGE) go test ./...; fi

test-policy: ## Policy tests with OPA
	docker run --rm -v "$(CURDIR)/opa:/policy:ro" $(OPA_IMAGE) test /policy

logs: ## Show recent logs from every service
	$(COMPOSE) --profile baseline logs --tail 50

down: ## Stop everything, keep nothing running
	$(COMPOSE) --profile baseline down

reset: ## Stop everything and remove volumes, for a clean start
	$(COMPOSE) --profile baseline down -v --remove-orphans
