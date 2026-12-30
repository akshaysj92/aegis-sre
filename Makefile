.PHONY: help install lint typecheck test eval demo run docker-build clean

PYTHON ?= python3
PYTHONPATH := src

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

install: ## Install package in editable mode with dev dependencies
	$(PYTHON) -m pip install -e ".[dev]"

lint: ## Run ruff linter and formatting check
	ruff check src tests
	ruff format --check src tests

format: ## Auto-format code with ruff
	ruff check --fix src tests
	ruff format src tests

typecheck: ## Run mypy static type checks
	mypy src

test: ## Run unit and API integration tests
	PYTHONPATH=$(PYTHONPATH) pytest -v

eval: ## Run AI triage evaluation harness (CI regression gate)
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m aegis.evals.runner --min-rca-accuracy 1.0 --min-grounding-rate 1.0 --min-policy-compliance 1.0

demo: ## Run end-to-end incident triage simulation in the terminal
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m aegis.cli demo

verify-audit: ## Verify SHA-256 hash chain integrity of audit log
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m aegis.cli verify-audit

run: ## Start the AegisSRE control plane and dashboard on :8080
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m aegis.cli serve --host 0.0.0.0 --port 8080

docker-build: ## Build hardened non-root container image
	docker build -t aegis-sre:local .

clean: ## Remove caches and temporary artifacts
	rm -rf .pytest_cache .mypy_cache .ruff_cache dist build *.egg-info data eval-report.json eval-report.md
