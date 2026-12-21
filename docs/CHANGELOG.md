# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - 2026-12-20 (Canonical LiteLLM `/v1/models` Dynamic Discovery Migration)

### Changed
- **Dynamic LiteLLM Catalog Discovery ([`src/pr_analyser/llm/client.py`](../src/pr_analyser/llm/client.py)):**
  - Replaced hardcoded positional LiteLLM aliases (`maestro-primary`, `maestro-fallback-1..3`, now tracked in `_LEGACY_LITELLM_ALIASES`) with dynamic `GET /v1/models` discovery scoped to `PR_ANALYSER_LITELLM_API_KEY` (60s catalog TTL).
  - Ranked permitted canonical `provider/model` identifiers via `_PR_ANALYSER_MODEL_PREFERENCES` (`nvidia/nemotron-3.5-lightning-30b-a3b` -> `qwen/qwen4-35b-a3b` -> `nvidia/nemotron-3.5-super-vl-120b-a12b` -> `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning` -> `poolside/laguna-xs-2.1`) while preserving strict non-bypass isolation from direct `NVIDIA_API_*` keys.
  - Updated `_is_nemotron_model()` to match canonical `"nemotron"` identifiers directly and synchronized `.env.example`, `README.md`, `docs/architecture.md`, `docs/sdd_specs.md`, `docs/GUIA_PIPELINE_PR_ANALYSER.md`, `src/pr_analyser/llm/README.md`, and `tests/test_f03_llm_and_graph.py`.

## [1.2.0] - 2026-12-14 (Harness Hardening, Scoped RAG, Line-Accurate Validator & Manual Sticky Re-Comment)

### Added
- **Per-Repository `.pr-analyser.yml` Profile (`src/pr_analyser/config_profile.py`):**
  - Added `config_profile.py` supporting custom `test_command`, `sandbox_image`, `rag_project_scope`, and opt-in Dual-Run configuration, plus `sandbox_env_error` policy capping `APPROVE` to `COMMENT` when Docker sandbox dependencies are missing.
- **Hardened Security & Redaction (`src/pr_analyser/git_loader/repo_cache.py`, `src/pr_analyser/security/pii_redactor.py`, `src/pr_analyser/cli.py`):**
  - Added `GIT_ASKPASS` transient auth and SSRF URL guards to `RepoCache`.
  - Expanded `pii_redactor.py` with PEM private keys, AWS (`AKIA`/`ASIA`), Slack (`xoxb-`/`xoxp-`/`xoxa-`), SendGrid (`SG.`), JWT (`eyJ...`), and Mod-11 CPF checksum validation; added output redaction to `queue-status`.
- **Harness & Validator Hardening (`src/pr_analyser/harness/runner.py`, `src/pr_analyser/graph/nodes.py`):**
  - Added `ruff --isolated --select E,F,B` execution, hybrid Test Tampering detection (static diff check + opt-in Dual-Run), Active Prompt-Injection Gate (`[Prompt-Injection Gate]`), and deterministic harness finding merge (`_merge_harness_findings`).
  - Added cross-file citation swap guard (`_extract_code_anchors`, `_verify_or_reanchor_citation`) and deterministic finding deduplication (`_deduplicate_findings`) in `validator_node`.
- **Scoped RAG & Domain-Prioritized AST (`src/pr_analyser/rag/rules_index.py`, `src/pr_analyser/rag/snapshot_search.py`, `src/pr_analyser/graph/nodes.py`):**
  - Added project-scope filtering (`global` vs `message_integration`) with SQLite auto-migration, `min_score` thresholding, and `max_chars` budgeting in `RulesVectorIndex`, plus domain-prioritized AST and `file_stats` inspection.
- **Manual Sticky PR Re-Review (`src/pr_analyser/cli.py`, `src/pr_analyser/github_app/auth.py`):**
  - Added `recomment` CLI subcommand (`--repo`, `--pr`, `--dry-run`, `--no-docker-sandbox`, `--offline`, `--out-file`) to re-run `PR_analyser` with a fresh `#manual-<timestamp>` `thread_id` and overwrite the existing sticky PR comment (`PATCH`).
  - Added `GitHubAppAuth.get_repo_installation_id()` (`GET /repos/{owner}/{repo}/installation` via JWT) and removed the unused `requests` import from `auth.py`.

### Changed
- **LangGraph Line Precision & Harness-Aware Prompts (`src/pr_analyser/graph/`):**
  - Annotated diffs with `[L<n>]` target line prefixes (`numbered_diff`) and `valid_line_ranges` in `ingest_redact_node`; `validator_node` now normalizes out-of-range finding lines to `None`.
  - Added dynamic `_build_harness_guidance()` in `prompts.py` so `architecture` does not request `src/domain/` or `SkillSpector` when those checks are `skipped`, and `testing` diagnoses sandbox dependency gaps when `[sandbox-missing-deps]` appears.
- **Docker Sandbox & Governance Accuracy (`src/pr_analyser/harness/`):**
  - Updated `run_pytest_in_docker_sandbox()` to surface `ModuleNotFoundError`/`ImportError` lines with `[docker-sandbox][sandbox-missing-deps]`.
  - Updated `_collect_governance_warnings()` with `_strip_markdown_code()` so `file://` mentions inside inline or fenced Markdown code spans do not trigger false-positive warnings.
- **Test Suite & Documentation:**
  - Expanded automated test coverage to **133 passing tests** (`ruff check`, `pytest`, and `make check` green) and synchronized `README.md`, `docs/architecture.md`, `docs/sdd_specs.md`, `docs/testing_guidelines.md`, `docs/GUIA_PIPELINE_PR_ANALYSER.md`, and module `README.md` files.

## [1.1.0] - 2026-12-13 (LiteLLM Gateway Core Migration & Phase 1 Local Webhook Centralizer)

### Changed (Core LLM & Baseline Hardening)
- **LiteLLM Gateway Primary Routing ([`src/pr_analyser/llm/client.py`](../src/pr_analyser/llm/client.py)):**
  - Migrated `CascadingLLMClient` from direct NVIDIA Integrate endpoints to the local LiteLLM Gateway (`http://127.0.0.1:4000/v1`, alias `maestro-primary`, virtual key `PR_ANALYSER_LITELLM_API_KEY`) with strict non-bypass failure policy, connection-error short-circuiting, and CI OpenAI-compatible override support.
- **Deterministic Harness Env Hardening ([`src/pr_analyser/harness/runner.py`](../src/pr_analyser/harness/runner.py)):**
  - Replaced raw `os.environ` inheritance with an allowlisted subprocess environment (`_sanitized_subprocess_env`) so host secrets never leak into target `pytest` runs, and added `scan_changed_files_only` for multi-repo Semgrep/TruffleHog scans.
- **GitHub Sticky Comment Pagination ([`src/pr_analyser/publishers/github_poster.py`](../src/pr_analyser/publishers/github_poster.py)):**
  - Added multi-page comment lookup (`page=1..20`) to prevent duplicate sticky comments on PRs with >100 comments.

### Added (Phase 1 — Local Multi-Repo Webhook Centralizer)
- **GitHub App RS256 Authentication ([`src/pr_analyser/github_app/auth.py`](../src/pr_analyser/github_app/auth.py)):**
  - Implemented `GitHubAppAuth` with RS256 JWT signing and thread-safe cached installation access tokens.
- **Multi-Repository Bare Git Cache ([`src/pr_analyser/git_loader/repo_cache.py`](../src/pr_analyser/git_loader/repo_cache.py)):**
  - Implemented `RepoCache` with per-repo locks, transient `http.extraheader` auth (never persisted to `.git/config`), PR ref fetching, `merge-base` diff alignment, and `/tmp/` worktree isolation.
- **Isolated Docker Test Sandbox ([`Dockerfile.sandbox`](../Dockerfile.sandbox), [`src/pr_analyser/harness/docker_sandbox.py`](../src/pr_analyser/harness/docker_sandbox.py)):**
  - Added ephemeral `--network=none --read-only --memory=1g --cpus=1 --pids-limit=128 --user 65534:65534` Docker pytest runner for untrusted PR code.
- **FastAPI Webhook Server, SQLite Queue & CLI ([`src/pr_analyser/server/`](../src/pr_analyser/server/README.md), [`src/pr_analyser/cli.py`](../src/pr_analyser/cli.py)):**
  - Added `POST /webhooks/github` (`X-Hub-Signature-256` HMAC-SHA256 verification, `202 Accepted`), `GET /health`, SQLite `WAL` job queue with delivery deduplication and `superseded` push debounce, background worker, CLI `serve` / `queue-status`, and `Makefile` targets (`serve`, `tunnel` with 1h `ngrok` timeout, `build-sandbox`, `queue-status`).

## [1.0.0] - 2026-11-30 (Dual-Mode LangGraph PR Reviewer, Deterministic Verification Harness, 2-Layer Hybrid RAG & 16-PR Empirical Time-Travel Validation - STABLE)

### Release Status: **STABLE**

### Added (Core Architecture & LangGraph Orchestration)
- **Dual-Mode Git Snapshot & Smart Diff Budgeting ([`src/pr_analyser/git_loader/time_travel.py`](../src/pr_analyser/git_loader/time_travel.py)):**
  - Implemented `list_merged_prs`, `build_diff_for_range`, `open_pr_snapshot`, and `open_ref_snapshot` using detached temporary `git worktree` checkouts in `/tmp/` with guaranteed `finally` cleanup (`worktree remove --force`, `shutil.rmtree`, `worktree prune`).
  - Added Smart Diff Budgeting preserving full `--numstat`/`--name-status` metadata across all changed files while filtering bulk vendor/compiled paths (`.agents_export/`, `agents_corporativo*`, `html_compiled/`, `.coverage`, minified assets) and prioritizing `src/`, `scripts/`, `Dockerfile*`, `requirements.txt`, and `tests/` within `max_diff_chars=24000`.
- **Deterministic Verification Harness ([`src/pr_analyser/harness/runner.py`](../src/pr_analyser/harness/runner.py)):**
  - Implemented `DeterministicHarnessRunner` executing `pytest` (or parsing CI `--junit-xml`), Semgrep SAST (`config/semgrep_rules.yml`), TruffleHog verified secret scans, SkillSpector skill audits (`--no-llm`), Python AST Hexagonal boundary checks on `src/domain/`, and governance warnings.
  - Added graceful `no_tests_found` detection for early snapshots lacking a `tests/` directory.
- **2-Layer Hybrid RAG Engine ([`src/pr_analyser/rag/`](../src/pr_analyser/rag/README.md)):**
  - Built `RulesVectorIndex` with heading-based Markdown chunking, L2-normalized TF-IDF (`ngram_range=(1, 2)`, `sublinear_tf=True`) cosine similarity, and JSON + float32 SQLite persistence (zero `pickle` deserialization).
  - Built `SnapshotCodeSearch` with strict `Path.resolve().is_relative_to(worktree_path)` path-traversal blocking, lexical keyword search, and `SyntaxError`-tolerant Python AST inspection confined to the active snapshot.
- **Maestro-Style Cascading LLM Client ([`src/pr_analyser/llm/client.py`](../src/pr_analyser/llm/client.py)):**
  - Implemented `CascadingLLMClient` across external NVIDIA Integrate endpoints (`nvidia/nemotron-3.5-super-vl-120b-a12b` -> `mistralai/mistral-large-4-1t-a52b` -> `nvidia/nemotron-3.5-lightning-30b-a3b` -> `z-ai/glm-5.3-flash`) plus optional `OPENAI_API_KEY` + `PR_ANALYSER_LLM_MODEL` override.
  - Added `extract_json_payload` (`<think>` block and Markdown fence stripping), Pydantic v2 schema retries, `chat_template_kwargs.enable_thinking=False` support on Nemotron models, and `DeterministicHeuristicLLMClient` for offline mode.
- **Stateful LangGraph Workflow ([`src/pr_analyser/graph/`](../src/pr_analyser/graph/README.md)):**
  - Implemented `StateGraph(PRAnalyserState)` with `Annotated[list, operator.add]` reducers (`specialist_outputs`, `telemetry_events`), parallel `Send("specialist_worker", ...)` map-reduce across `security`, `architecture`, and `testing` domains, bounded `validator_node` citation retry loop (`max_validation_retries=2`), **Hard Harness Override** blocking `APPROVE` on failing tests or `CRITICAL`/`HIGH` findings, `SqliteSaver` durable checkpoints, and `interrupt()` / `Command(resume=...)` Human-in-the-Loop gates.

### Added (Dual-Mode CLI, GitHub Actions & Golden-Set Evals)
- **Sticky PR Comment Formatter & Idempotent GitHub Poster ([`src/pr_analyser/publishers/`](../src/pr_analyser/publishers/README.md)):**
  - Implemented `render_sticky_pr_comment` (`<!-- pr-analyser-sticky-comment -->`) featuring verdict badges, explicit **GitHub Actions & Test Battery Status** table, severity-sorted findings, specialist summaries, and Zero-PII telemetry audit.
  - Implemented `GitHubCommentPoster.upsert_pr_comment` supporting `--dry-run` output and idempotent `GET` -> `PATCH` / `POST` comment updates against GitHub REST API v2022-11-28.
- **Dual-Mode CLI & CI/CD Workflows ([`src/pr_analyser/cli.py`](../src/pr_analyser/cli.py), [`.github/workflows/pr_analyser.yml`](../.github/workflows/pr_analyser.yml), [`templates/message_integration_pr_analyser.yml`](../templates/message_integration_pr_analyser.yml)):**
  - Exposed `replay`, `ci-comment` (with `--junit-xml`, `--post`, `--fail-on-changes-requested`), `hitl-demo`, and `inspect-thread` commands.
  - Added GitHub PR template ([`.github/pull_request_template.md`](../.github/pull_request_template.md)) and automated release note categories ([`.github/release.yml`](../.github/release.yml)).
- **Comprehensive Test & Golden-Set Eval Suite ([`tests/`](../tests/evals/test_golden_set.py)):**
  - Verified **77 passing tests** across `F01`–`F04` and **6 Golden-Set Evals** (SQLi, LGPD PII leak, Hexagonal violation, Hard Harness Override on failing `pytest`, hallucinated citation self-correction, and clean PR approval) with **89% statement coverage** across `src/pr_analyser/`.

### Security & Governance (4-Layer DevSecOps & LGPD Zero-PII)
- **Outbound & Output Zero-PII Trust Boundaries ([`src/pr_analyser/security/pii_redactor.py`](../src/pr_analyser/security/pii_redactor.py), [`SECURITY.md`](../SECURITY.md)):**
  - Deterministic redaction of emails, Brazilian CPFs, API/Bearer tokens, Discord webhooks, and URL credentials before outbound LLM calls and before PR comment publishing, plus prompt-injection detection (`injection_warnings`).
- **4-Layer DevSecOps Audit Pipeline ([`scripts/security_audit.sh`](../scripts/security_audit.sh), [`Makefile`](../Makefile)):**
  - Added `make security-audit`, `make security-quick`, `make security-secrets` (`TruffleHog`), `make security-sast` (`Semgrep` with [`config/semgrep_rules.yml`](../config/semgrep_rules.yml)), `make security-infra` (`Trivy` on `uv.lock` and workflow YAMLs), and `make security-skills` (`SkillSpector` with verified baseline).
- **Consultative Version Control Copilot & Module SDD Parity ([`.agents/skills/my_version_control/SKILL.md`](../.agents/skills/my_version_control/SKILL.md)):**
  - Adapted consultative Git copilot enforcing pre-commit/pre-push DevSecOps gates, SemVer `VERSION` + `docs/CHANGELOG.md` synchronization, and local module `README.md` Zero Doc-Drift across all `src/pr_analyser/` packages and `scripts/`.

### Empirical Validation & Telemetry (`PR #1` -> `PR #16` on `message_integration_YAMPI`)
- **Live 16-PR Time-Travel Replay ([`reports/message_integration_timeline.md`](../reports/message_integration_timeline.md), [`reports/metrics_summary.json`](../reports/metrics_summary.json)):**
  - Replayed all 16 historical PRs chronologically in `526.27s` (`659,822` prompt / `58,766` completion tokens, `45` Zero-PII redactions, zero target-repo mutations).
  - Flagged missing tests and missing Sentry Zero-PII guards from PR `#1` onward and uncovered real CI portability gaps (`pedidos.json` and gitignored `SKILL.md`) in clean worktrees, plus live `hitl-demo` pause/resume verification on PR `#12` ([`reports/hitl_demo_pr_12.md`](../reports/hitl_demo_pr_12.md)).

## [0.1.0] - 2026-11-30 (Initial Project Harness & SDD Foundation)
- Established 5-Subsystem Harness (`GEMINI.md`, `SESSION_HANDOFF.md`, `feature_list.json`, `init.sh`) and SDD contracts (`docs/architecture.md`, `docs/sdd_specs.md`, `docs/testing_guidelines.md`).
