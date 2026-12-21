# PR_analyser

[![Release Status](https://img.shields.io/badge/Release-STABLE-success?style=for-the-badge)](./docs/CHANGELOG.md)
[![Version](https://img.shields.io/badge/Version-1.1.0-blue?style=for-the-badge)](./VERSION)
[![Tests](https://img.shields.io/badge/Tests-101%20Passed-brightgreen?style=for-the-badge)](./docs/testing_guidelines.md)
[![Python Version](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge)](https://www.python.org/)
[![Orchestration](https://img.shields.io/badge/Orchestration-LangGraph%20Stateful-FF6F00?style=for-the-badge)](./docs/architecture.md)
[![Security](https://img.shields.io/badge/Security-4--Layer%20DevSecOps%20%7C%20Zero--PII-critical?style=for-the-badge)](./SECURITY.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-lightgrey?style=for-the-badge)](./LICENSE)

> **Dual-mode Agentic Pull Request Reviewer & CI Test-Battery Gatekeeper powered by LangGraph, Deterministic Verification Harness, 2-Layer Hybrid RAG, and LGPD Zero-PII Redaction.**

## Table of Contents

- [Why This Exists](#-why-this-exists)
- [High-Level Architecture](#-high-level-architecture)
- [Key Platform Pillars & Capabilities](#-key-platform-pillars--capabilities)
- [Empirical Time-Travel Validation (16 Real Pull Requests)](#-empirical-time-travel-validation-16-real-pull-requests)
- [Security & Pre-Release Governance](#-security--pre-release-governance)
- [Quick Start & CLI Usage](#-quick-start--cli-usage)
- [Technical Documentation & AI Agents](#-technical-documentation--ai-agents)
- [License](#-license)

---

## Why This Exists

Putting LLMs directly on top of code review without deterministic engineering around them leads to silent hallucinations (invented `file:line` citations), PII/secret leakage to external APIs, context rot on large diffs, and optimistic approvals even when automated tests fail.

`PR_analyser` wraps LLM reasoning inside a strict **Engineering Harness**:
1. **Deterministic checks run first and last**: PII scrubbing, `pytest` / JUnit XML evaluation, Semgrep SAST, TruffleHog secrets, SkillSpector, and AST Hexagonal boundary checks establish ground truth before any model runs, and **Hard Harness Override** blocks `APPROVE` whenever tests or critical security gates fail.
2. **Dual-Mode execution**: operates safely in **Local Time-Travel Replay Mode** across historical PRs using detached `/tmp/` `git worktree` snapshots (zero temporal leakage, zero repo mutation) and in **GitHub Actions CI Mode** posting idempotent sticky PR comments.

---

## High-Level Architecture

```mermaid
flowchart TD
    In["1. PR Ingestion\n(Time-Travel Worktree or GitHub Actions Event)"] --> PII["2. Zero-PII & Secret Redactor\n(Emails, CPFs, Tokens, DSNs, Prompt-Injection Flags)"]
    PII --> Harness["3. Deterministic Verification Harness\n(Pytest/JUnit, Semgrep, TruffleHog, SkillSpector, AST)"]
    Harness --> FanOut{"4. Parallel Fan-Out\n(LangGraph Send API)"}

    FanOut --> Sec["5a. Security & LGPD Specialist\n(RAG: Security Rules + Snapshot AST)"]
    FanOut --> Arch["5b. Hexagonal Architecture Specialist\n(RAG: Architecture Rules + AST)"]
    FanOut --> Test["5c. Tests & CI Specialist\n(RAG: Testing Guidelines + Pytest Output)"]

    Sec --> Judge["6. Judge & Synthesizer\n(Fan-In via operator.add + Pydantic PRVerdict)"]
    Arch --> Judge
    Test --> Judge

    Judge --> Valid{"7. Deterministic Validator\n(Citations + Hard Harness Override)"}
    Valid -->|"Invalid (retry <= 2)"| Judge
    Valid -->|"Valid / Overridden"| HITL["8. HITL Checkpoint Gate\n(SqliteSaver + interrupt / Command)"]
    HITL --> Pub["9. Sticky Comment / Markdown Report Publisher"]
```

---

## Key Platform Pillars & Capabilities

1. **Deterministic Harness & Hard Override (`src/pr_analyser/harness/`, `config_profile.py`, `graph/nodes.py`):**
   - Executes `pytest` (or parses `--junit-xml`), `ruff --isolated --select E,F,B`, Semgrep (`config/semgrep_rules.yml`), TruffleHog (`--only-verified`), SkillSpector, Python AST Hexagonal import checks (`src/domain/` isolation), and hybrid Test Tampering detection (static diff check + opt-in Dual-Run).
   - Supports per-repository `.pr-analyser.yml` profiles (`config_profile.py`) and a `sandbox_env_error` policy that caps `APPROVE` to `COMMENT` when sandbox dependencies are missing.
   - `validator_node` enforces the Active Prompt-Injection Gate, merges deterministic harness findings, verifies every cited `file_path` (including cross-file citation swap detection/re-anchoring via `_verify_or_reanchor_citation`), deduplicates findings (`_deduplicate_findings`), and enforces `REQUEST_CHANGES` whenever `has_blocking_failures` is true or `pytest` failed.
2. **Parallel `Send` Specialists & Bounded Self-Correction (`src/pr_analyser/graph/`):**
   - Eliminates *context rot* by isolating context per role (`security`, `architecture`, `testing`) via LangGraph `Send` map-reduce and `Annotated[list, operator.add]` state reducers.
   - Runs a bounded Evaluator-Optimizer loop (`max_validation_retries=2`) when citations, cross-file symbol swaps, or verdicts violate harness constraints.
3. **2-Layer Hybrid RAG & Smart Diff Budgeting (`src/pr_analyser/rag/`, `git_loader/`):**
   - **Layer 1 (`RulesVectorIndex`):** SQLite-persisted L2-normalized TF-IDF (`1-2` ngrams) cosine retrieval over `knowledge_base/*.md` with project-scope isolation (`global` vs `message_integration` via auto-migrated SQLite schema), `min_score` thresholding, and `max_chars` budgeting (zero `pickle`).
   - **Layer 2 (`SnapshotCodeSearch`):** Path-confined lexical regex + domain-prioritized Python AST & `file_stats` inspector operating strictly inside `/tmp/` detached `git worktree` snapshots (zero temporal leakage).
   - **Hardened Git Cache & Zero-PII (`RepoCache`, `pii_redactor.py`):** Uses `GIT_ASKPASS` + SSRF guards in `RepoCache`, redacts PEM/AWS/Slack/SendGrid/JWT secrets and Mod-11 validated CPFs, and scrubs `queue-status` output.
   - **Smart Diff Budgeting:** Preserves 100% file `--numstat`/`--name-status` metadata while filtering bulk vendor/compiled paths (e.g., `.agents_export/`, `html_compiled/`) and prioritizing `src/`, `scripts/`, `Dockerfile*`, and `tests/` inside a `24,000`-char diff budget.
4. **Local LiteLLM Gateway & Durable HITL (`src/pr_analyser/llm/`, `SqliteSaver`):**
   - Discovers permitted canonical `provider/model` endpoints dynamically from the local Maestro LiteLLM Gateway (`GET http://127.0.0.1:4000/v1/models`, virtual key via `PR_ANALYSER_LITELLM_API_KEY`), ranks them by code-review suitability (plus optional `PR_ANALYSER_LITELLM_PREFERRED_MODELS` hints) with client-side failover cascade across permitted models, CI `OPENAI_API_KEY` override, `<think>` block stripping, and Pydantic schema retries (strict non-bypass policy: never falls back to direct NVIDIA NIM keys).
   - Persists checkpoints per `thread_id` in `SqliteSaver` (drop-in compatible with `PostgresSaver`) and supports `interrupt()` / `Command(resume=...)` Human-in-the-Loop review gates.

---

## Empirical Time-Travel Validation (16 Real Pull Requests)

`PR_analyser` was validated end-to-end against all **16 historical merged PRs** (`PR #1` through `PR #16`, July–November 2026) of [`message_integration_YAMPI`](https://github.com/LucasDuarte026/message_integration_YAMPI) using live external LLMs and detached temporary worktrees:

- **16 / 16 PRs replayed** chronologically in `526.27s` (`~32.9s/PR`), processing `659,822` prompt tokens and `58,766` completion tokens with **0 mutations** to the target repository.
- **45 Zero-PII & credential redactions** scrubbed automatically before outbound API calls (`emails`, `CPFs`, and URL credentials).
- **Real findings surfaced:**
  - Flagged `no_tests_found`, missing Sentry `send_default_pii=False` scrubbing, and unredacted debug payloads already on **PR #1** (months before DevSecOps gates were added in `v6.8.0`).
  - Caught real **CI portability failures** on clean worktree checkouts (tests depending on untracked local fixtures `pedidos.json` and gitignored `.agents/skills/version_control/SKILL.md`), proving why isolated worktree verification prevents "works on my machine" CI breakage.
  - Verified live `hitl-demo` pause/resume on **PR #12** (`interrupt()` -> `Command(resume=...)`) with Hard Harness Override intact.

See the full empirical timeline in [reports/message_integration_timeline.md](./reports/message_integration_timeline.md) and [reports/metrics_summary.json](./reports/metrics_summary.json).

---

## Security & Pre-Release Governance

This project ships with a **4-Layer DevSecOps Gate** (`scripts/security_audit.sh` & `Makefile`) and strict LGPD Zero-PII boundary controls documented in [SECURITY.md](./SECURITY.md):

| Gate Layer | Tool | Scope | Command |
| :--- | :--- | :--- | :--- |
| **1. Secrets** | `TruffleHog` | Git commit history + `src/`, `scripts/`, `tests/`, `.github/`, `templates/` | `make security-secrets` |
| **2. SAST** | `Semgrep` | `src/` and `scripts/` against `config/semgrep_rules.yml` | `make security-sast` |
| **3. Supply Chain & CI** | `Trivy` | `uv.lock` (`HIGH`/`CRITICAL` CVEs) + GitHub Actions workflows | `make security-infra` |
| **4. Agent Skills** | `SkillSpector` | `.agents/skills/my_version_control` prompt-injection & bytecode scan | `make security-skills` |

---

## Quick Start & CLI Usage

```bash
# 1. Create isolated Python 3.12 virtualenv and install pinned dependencies
make setup

# 2. Run static lint, bytecode check, unit tests, and 6 Golden-Set evals
make check

# 3. Run full 4-layer DevSecOps audit
make security-audit

# 4. Run Time-Travel replay (use --offline for deterministic heuristic mode)
.venv/bin/python -m pr_analyser.cli replay --repo ../message_integration --pr 1 --offline

# 5. Run live HITL pause/resume demonstration
.venv/bin/python -m pr_analyser.cli hitl-demo --repo ../message_integration --pr 12 --offline

# 6. Manually re-review a GitHub PR and overwrite its sticky comment
#    (use --dry-run to preview locally, or --no-docker-sandbox to use host Python)
.venv/bin/python -m pr_analyser.cli recomment --repo owner/repo --pr 1 --dry-run --out-file reports/recomment_pr1.md
.venv/bin/python -m pr_analyser.cli recomment --repo owner/repo --pr 1 --out-file reports/recomment_pr1.md
```

<details>
<summary><b>View Available Makefile Commands (Click to expand)</b></summary>

| Command | Purpose |
| :--- | :--- |
| `make help` | Displays auto-documented CLI targets with current `VERSION`. |
| `make setup` | Creates `.venv` via `uv` and installs `requirements.txt` + editable `pr_analyser`. |
| `make lint` | Runs `ruff check src tests`. |
| `make test` | Runs unit and integration suites (`tests/ -k "not evals"`). |
| `make evals` | Runs the 6-scenario Golden-Set evaluation suite (`tests/evals/`). |
| `make check` | Runs `lint`, `compileall`, and full `pytest` verification. |
| `make replay` | Runs Time-Travel replay against `REPO` (default `../message_integration`). |
| `make serve` | Starts the local GitHub App webhook centralizer on `127.0.0.1:8787`. |
| `make queue-status` | Inspects recent webhook review jobs in the local SQLite queue. |
| `make tunnel` | Opens a 1-hour `ngrok` webhook tunnel on port `8787`. |
| `make build-sandbox` | Builds the isolated Docker `pytest` sandbox image (`pr-analyser-sandbox:py312`). |
| `make security-audit` | Runs all 4 DevSecOps layers (`TruffleHog + Semgrep + Trivy + SkillSpector`). |
| `make security-quick` | Runs fast pre-commit security checks (`Secrets + SAST + Skills`). |
| `make security-secrets` | Scans Git history and files via `TruffleHog`. |
| `make security-sast` | Runs static SAST analysis via `Semgrep`. |
| `make security-infra` | Scans `uv.lock` and workflow YAMLs via `Trivy`. |
| `make security-skills` | Audits `.agents/skills/my_version_control` via `SkillSpector`. |

</details>

---

## Technical Documentation & AI Agents

- **[Documentation Hub →](./docs/README.md)**
- **[Project Overview & Design Decisions →](./docs/project_overview.md)**
- **[System Architecture & State Contracts →](./docs/architecture.md)**
- **[Dependency Tree & Layer Rules →](./docs/project_dependency_tree.md)**
- **[SDD Formal Specifications (EARS + GIVEN/WHEN/THEN) →](./docs/sdd_specs.md)**
- **[Testing Guidelines (L1–L3 & Coverage) →](./docs/testing_guidelines.md)**
- **[Changelog (Keep a Changelog + SemVer) →](./docs/CHANGELOG.md)**
- **[Security Policy & LGPD Zero-PII →](./SECURITY.md)**
- **[Version Control Copilot Skill →](./.agents/skills/my_version_control/SKILL.md)**

---

## License

Licensed under the [MIT License](./LICENSE).
