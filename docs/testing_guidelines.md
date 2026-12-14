# Testing & Verification Guidelines — PR_analyser

Verification follows a 3-layer pyramid with strict isolation between `implementer` (production code) and `evaluator` (independent acceptance tests under `/my_cross-implement-sdd-tdd`).

## Layer 1 — Static & Hygiene Checks (`L1`)
- Command: `.venv/bin/ruff check src tests`
- Syntax compile: `.venv/bin/python -m compileall -q src tests`
- Hygiene checks: zero local file-scheme URIs in `.md` files, zero `.env` or `.sqlite` files staged in Git.

## Layer 2 — Unit & Contract Tests (`L2`)
- Command: `.venv/bin/pytest tests/ -k "not evals" -v`
- Scope:
  - `tests/test_f01_foundation.py`: Pydantic schema validation, Zero-PII scrubbing (emails, Mod-11 CPFs, PEM/AWS/Slack/SendGrid/JWT tokens, DSNs, prompt injections), Smart Diff Budgeting, and temporary `git worktree` cleanup.
  - `tests/test_f02_harness_and_rag.py`: Missing-tests graceful handling, `ruff --isolated --select E,F,B`, hybrid Test Tampering (static + opt-in Dual-Run), Semgrep custom rules, AST Hexagonal boundary violations, Markdown code-span filtering for `file://` governance warnings, Docker sandbox `[sandbox-missing-deps]` / `sandbox_env_error` policy, `.pr-analyser.yml` (`config_profile.py`), SQLite TF-IDF RAG project-scope isolation (`global` vs repo scope, `min_score`, `max_chars`, SQLite auto-migration), and path-traversal / domain-prioritized AST & `file_stats` guards.
  - `tests/test_f03_llm_and_graph.py`: `<think>` stripping, Maestro-style cascade failover, `[L<n>]` `numbered_diff` annotation, skipped-check & sandbox-deps specialist prompt adaptation, 3-specialist `Send` fan-out/fan-in reducer, Validator citation retry loop + hunk line-range normalization + cross-file citation swap guard (`_verify_or_reanchor_citation`) + `_deduplicate_findings`, Active Prompt-Injection Gate, Hard Harness Override, and `SqliteSaver` `interrupt()` + `Command(resume=...)`.
  - `tests/test_f04_cli_and_github.py`: Sticky GitHub comment upsert (`GET`/`PATCH`/`POST` mocked), CLI flags (`replay`, `ci-comment`, `hitl-demo`, `inspect-thread`, `queue-status` redaction, `recomment` dry-run and live sticky overwrite), and GitHub Actions YAML validation.
  - `tests/test_f05_webhook_centralizer.py`: `GitHubAppAuth` RS256 JWT signing, `get_repo_installation_id()`, installation token caching, `RepoCache` (`GIT_ASKPASS` + SSRF guard), hardened Docker sandbox flags/exit-code mapping, sanitized subprocess env, and FastAPI HMAC-SHA256 webhook + SQLite WAL queue.

## Layer 3 — Golden-Set Evals & Real Time-Travel Replay (`L3`)
- Command: `.venv/bin/pytest tests/evals/ -v`
- Coverage target: `.venv/bin/pytest --cov=src/pr_analyser --cov-report=term-missing` (`>= 85%` statement coverage).
- Live integration verification: chronological replay on `projects/message_integration` (`PR #1`..`PR #16`) generating `reports/message_integration_timeline.md` and `reports/metrics_summary.json`.
