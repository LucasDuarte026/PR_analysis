.DEFAULT_GOAL := help

export APP_VERSION := $(shell cat VERSION)

UV := $(shell command -v uv 2>/dev/null || echo /home/luska/.local/bin/uv)
PYTHON := .venv/bin/python
PYTEST := .venv/bin/pytest
RUFF := .venv/bin/ruff
REPO ?= ../message_integration

.PHONY: help setup lint test evals check replay security-audit security-quick security-secrets security-sast security-infra security-skills

help: ## Show available Makefile targets
	@echo "PR_analyser v$(APP_VERSION) — Available commands:"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'

# --- [ ENVIRONMENT & VERIFICATION ] ---

setup: ## Create .venv and install pinned dependencies via uv
	$(UV) venv .venv --python 3.12
	$(UV) pip install --python $(PYTHON) -r requirements.txt
	$(UV) pip install --python $(PYTHON) -e . --no-deps

lint: ## Run Ruff static linter across src/ and tests/
	$(RUFF) check src tests

test: ## Run unit and integration tests (excluding Golden-Set evals)
	$(PYTEST) tests/ -k "not evals" -v

evals: ## Run the 6-scenario Golden-Set evaluation suite
	$(PYTEST) tests/evals/ -v

check: lint ## Run full verification suite (Ruff + compileall + all Pytest suites)
	$(PYTHON) -m compileall -q src
	$(PYTEST) tests/ -v

replay: ## Run Time-Travel PR replay against REPO (default: ../message_integration)
	$(PYTHON) -m pr_analyser.cli replay --repo $(REPO)

# --- [ SECURITY & DEVSECOPS (4 LAYERS) ] ---

security-audit: ## Run full 4-layer DevSecOps suite (TruffleHog + Semgrep + Trivy + SkillSpector)
	./scripts/security_audit.sh all

security-quick: ## Run fast pre-commit security checks (Secrets + SAST + Skills)
	./scripts/security_audit.sh quick

security-secrets: ## Scan Git history and repository files for leaked secrets via TruffleHog
	./scripts/security_audit.sh secrets

security-sast: ## Run static code analysis (SAST) over src/ and scripts/ via Semgrep
	./scripts/security_audit.sh sast

security-infra: ## Scan uv.lock CVEs and GitHub Actions workflow configs via Trivy
	./scripts/security_audit.sh infra

security-skills: ## Audit .agents/skills/my_version_control via SkillSpector
	./scripts/security_audit.sh skills
