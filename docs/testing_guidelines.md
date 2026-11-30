# Testing & Verification Guidelines — PR_analyser

Verification follows a 3-layer pyramid with strict isolation between `implementer` (production code) and `evaluator` (independent acceptance tests under `/my_cross-implement-sdd-tdd`).

## Layer 1 — Static & Hygiene Checks (`L1`)
- Command: `.venv/bin/ruff check src tests`
- Syntax compile: `.venv/bin/python -m compileall -q src tests`
- Hygiene checks: zero local file-scheme URIs in `.md` files, zero `.env` or `.sqlite` files staged in Git.

## Layer 2 — Unit & Contract Tests (`L2`)
- Command: `.venv/bin/pytest tests/ -k "not evals" -v`
- Scope:
  - `tests/test_f01_foundation.py`: Pydantic schema validation, Zero-PII scrubbing (emails, CPFs, tokens, DSNs, prompt injections), Smart Diff Budgeting, and temporary `git worktree` cleanup.
  - `tests/test_f02_harness_and_rag.py`: Missing-tests graceful handling, Semgrep custom rules on synthetic SQLi/PII leaks, AST Hexagonal boundary violations, SQLite TF-IDF RAG domain filtering, and path-traversal guards.
  - `tests/test_f03_llm_and_graph.py`: `<think>` stripping, Maestro-style cascade failover, 3-specialist `Send` fan-out/fan-in reducer, Validator citation retry loop, Hard Harness Override, and `SqliteSaver` `interrupt()` + `Command(resume=...)`.
  - `tests/test_f04_cli_and_github.py`: Sticky GitHub comment upsert (`GET`/`PATCH`/`POST` mocked), CLI flags (`replay`, `ci-comment`, `hitl-demo`, `inspect-thread`), and GitHub Actions YAML validation.

## Layer 3 — Golden-Set Evals & Real Time-Travel Replay (`L3`)
- Command: `.venv/bin/pytest tests/evals/ -v`
- Coverage target: `.venv/bin/pytest --cov=src/pr_analyser --cov-report=term-missing` (`>= 85%` statement coverage).
- Live integration verification: chronological replay on `projects/message_integration` (`PR #1`..`PR #16`) generating `reports/message_integration_timeline.md` and `reports/metrics_summary.json`.
