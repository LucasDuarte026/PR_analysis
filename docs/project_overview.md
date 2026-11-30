# Project Overview & Architectural Decisions — PR_analyser

`PR_analyser` is an engineering-grade **Agentic Pull Request Reviewer & CI Gatekeeper** built on LangGraph to deliver auditable, deterministic-first code, security, and test-battery reviews.

## 1. Core Design Philosophy

Traditional LLM code-review bots fail in production for four predictable reasons:
1. **Unverified Optimism:** An LLM sees a clean-looking diff and says "LGTM" even though tests failed or an untracked fixture broke CI.
2. **Context Rot on Large PRs:** Dumping 300+ files (or vendor/compiled artifacts) into one giant prompt degrades precision and blows token budgets.
3. **PII & Secret Exposure:** Passing raw diffs and logs directly to external LLM APIs violates LGPD and secret-hygiene policies.
4. **Temporal Leakage in Historical Benchmarks:** Testing an agent against past PRs on the current `HEAD` working tree lets the agent "cheat" by reading code from the future.

`PR_analyser` addresses every one of these failure modes directly in its architecture.

## 2. Key Architectural Decisions (ADRs)

### ADR-01: Dual-Mode Execution (Local Time-Travel + GitHub Actions)
- **Decision:** Build one shared LangGraph engine invoked by both `cli.py replay` (historical PRs via detached `/tmp/` `git worktree` snapshots) and `cli.py ci-comment` (live PRs via `open_ref_snapshot` + JUnit XML + sticky GitHub comment upsert).
- **Benefit:** Enables rigorous historical validation without polluting closed GitHub PRs, while shipping production-ready GitHub Actions workflows.

### ADR-02: Deterministic Harness Before and After LLMs (Hard Harness Override)
- **Decision:** Run deterministic checks (`pytest` / JUnit XML, Semgrep SAST, TruffleHog secrets, SkillSpector, AST Hexagonal boundary checks) *before* LLM specialists, and enforce a deterministic `validator_node` *after* the Judge.
- **Benefit:** LLMs never guess whether tests pass, and `validator_node` deterministically overrides `"APPROVE"` to `"REQUEST_CHANGES"` whenever `has_blocking_failures` is true or `pytest` failed.

### ADR-03: Parallel `Send` Map-Reduce Specialists
- **Decision:** Dispatch 3 isolated workers (`security`, `architecture`, `testing`) concurrently via LangGraph `Send` and merge outputs via `Annotated[list, operator.add]`.
- **Benefit:** Prevents *context rot*, keeps each specialist focused on domain RAG chunks, and cuts wall-clock latency to roughly the slowest specialist rather than the sum of all three.

### ADR-04: Two-Layer Hybrid RAG Without Temporal Leakage
- **Decision:** Split retrieval into:
  1. `RulesVectorIndex`: SQLite + L2-normalized TF-IDF (`1-2` ngrams) over timeless engineering standards (`knowledge_base/*.md`), zero `pickle`.
  2. `SnapshotCodeSearch`: Path-confined lexical regex + Python AST symbol search operating strictly inside the active PR's detached `git worktree`.
- **Benefit:** Modern security/LGPD/architecture rules apply starting at PR `#1`, while code inspection sees strictly what existed at that PR's `head_sha`.

### ADR-05: Smart Diff Budgeting
- **Decision:** Keep complete `--numstat` and `--name-status` metadata for 100% of changed files, exclude bulk vendor/compiled directories (`.agents_export/`, `agents_corporativo*`, `html_compiled/`, `.coverage`, minified assets) from patch bodies, and sort remaining patches by engineering priority (`src/`, `scripts/`, `Dockerfile*`, `requirements.txt`, `tests/`, `docs/`) under `max_diff_chars=24000`.
- **Benefit:** Handles 300+ file migration PRs cleanly without truncating critical `src/` or infrastructure changes.

### ADR-06: Durable `SqliteSaver` Checkpoints & `interrupt()` HITL
- **Decision:** Compile the graph with `SqliteSaver` (sharing the exact checkpointer interface as `PostgresSaver`) and guard publishing with `interrupt()` when `require_human_approval=True`.
- **Benefit:** Supports cross-process pause/resume via `Command(resume=...)` without re-running specialists or deterministic tools, and provides a clear upgrade path to PostgreSQL in multi-tenant production.
