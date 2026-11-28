.PHONY: help install lint format typecheck test test-unit test-integration test-scenarios test-property opa-test eval up down bench

help: ## Show available developer commands
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-18s\033[0m %s\n", $$1, $$2}'

install: ## Install package and dev dependencies via uv
	uv sync --dev

lint: ## Run Ruff linter
	uv run ruff check .

format: ## Format Python code with Ruff
	uv run ruff format .

typecheck: ## Run strict mypy type checks
	uv run mypy src tests

opa-test: ## Run OPA Rego policy unit tests (via local opa or Docker)
	@if [ -x .venv/bin/opa ]; then \
		.venv/bin/opa test policies/ -v; \
	elif command -v opa >/dev/null 2>&1; then \
		opa test policies/ -v; \
	else \
		docker run --rm -v "$$(pwd)/policies:/policies:ro" openpolicyagent/opa:latest test /policies -v; \
	fi

test-unit: ## Run Python unit tests with coverage
	uv run pytest tests/unit --cov

test-integration: ## Run Docker-backed integration tests
	uv run pytest tests/integration

test-scenarios: ## Run declarative YAML attack & benign replay suite (T1-T11)
	uv run pytest tests/scenarios

test-property: ## Run Hypothesis property and fail-closed fuzz tests
	uv run pytest tests/property

test: ## Run full Python test suite
	uv run pytest --cov

eval: ## Run AgentDojo + Gateway security, usability & latency benchmark
	uv run python -m benchmarks.harness

up: ## Start local stack (Gateway + OPA + PostgreSQL 16 + Mock Tools)
	docker compose up --build -d

down: ## Stop local Docker Compose stack
	docker compose down -v

bench: ## Run k6 latency & quota concurrency benchmark
	k6 run benchmarks/k6/gateway_overhead.js
