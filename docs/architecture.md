# System Architecture — PR_analyser

This document defines module boundaries, typed state contracts, temporal isolation guarantees, Smart Diff Budgeting, and trust boundaries.

## 1. Module Boundaries (`src/pr_analyser/`)

| Module | Responsibility | Strictly Out of Scope |
| :--- | :--- | :--- |
| `schemas.py` | Pydantic v2 contracts (`MergedPRRef`, `PRSnapshot`, `Finding`, `SpecialistReport`, `PRVerdict`, `DeterministicHarnessReport`, `TelemetryMetrics`). | I/O, network, Git subprocess calls. |
| `security/pii_redactor.py` | Deterministic scrubbing of emails, Brazilian CPFs, API keys (`nvapi-`, `sk-`, `ghp_`, `github_pat_`, `AIza`), DB credentials in URLs, and prompt-injection flagging. | LLM calls, file mutation. |
| `git_loader/time_travel.py` | Chronological PR extraction (`git log --merges --reverse`), detached `/tmp/` worktrees, and Smart Diff Budgeting. | Modifying target repo working tree or staging commits. |
| `harness/runner.py` | Deterministic verification: `pytest` (or JUnit XML), Semgrep SAST, TruffleHog secrets, SkillSpector skills, AST Hexagonal boundary checks, and governance checks. | Guessing test status via LLM. |
| `rag/rules_index.py` | SQLite-backed normalized `TfidfVectorizer` (1–2 ngrams) cosine vector store over `knowledge_base/*.md` filtered by domain. | Indexing future target-repo commits during replay. |
| `rag/snapshot_search.py` | Path-confined lexical regex search + Python AST symbol/import inspector operating strictly inside `snapshot.worktree_path`. | Reading files outside `worktree_path` (`..` traversal blocked). |
| `llm/client.py` | Local LiteLLM Gateway client (`http://127.0.0.1:4000/v1`, `maestro-primary` -> LiteLLM 4-tier cascade) with optional client-side alias fallback, CI `OPENAI_API_KEY` override, `<think>` stripper, Pydantic retry, and `DeterministicHeuristicLLMClient`. | Bypassing Zero-PII scrubbing before outbound HTTP or bypassing LiteLLM to direct NVIDIA NIM keys. |
| `graph/` (`state.py`, `prompts.py`, `nodes.py`, `workflow.py`) | LangGraph `StateGraph`, `Send` parallel fan-out, `operator.add` reducers, bounded validator retry loop, `SqliteSaver`, and `interrupt()` HITL gate. | Writing directly to GitHub without publisher adapter. |
| `publishers/` (`markdown_comment.py`, `github_poster.py`) | Sticky PR comment renderer (`<!-- pr-analyser-sticky-comment -->`) and GitHub REST API `GET`/`PATCH`/`POST` upsert client. | Embedding raw PII or unredacted secrets in comments. |
| `cli.py` | Entrypoint for `replay`, `ci-comment`, `hitl-demo`, and `inspect-thread`. | Hardcoding repo-specific secrets. |

---

## 2. Typed LangGraph State & Reducer Mechanics

LangGraph coordinates parallel branches through explicit reducers so concurrent specialist workers append without overwriting shared keys:

```python
class PRAnalyserState(TypedDict):
    pr_meta: dict[str, Any]
    changed_files: list[str]
    redacted_diff: str
    redaction_summary: dict[str, int]
    harness_report: dict[str, Any]
    specialist_outputs: Annotated[list[dict[str, Any]], operator.add]
    telemetry_events: Annotated[list[dict[str, Any]], operator.add]
    judge_verdict: dict[str, Any]
    validation_errors: list[str]
    validation_attempts: int
    require_human_approval: bool
    human_decision: dict[str, Any]
    final_comment_md: str
```

Each parallel worker dispatched via `Send("specialist_worker", SpecialistTaskState)` receives ONLY:
- Its assigned `domain` (`"security" | "architecture" | "testing"`),
- Domain-filtered RAG chunks from `RulesVectorIndex`,
- Targeted snapshot AST/lexical snippets from `SnapshotCodeSearch`,
- The `redacted_diff` and `harness_report`.

---

## 3. Temporal Isolation & Smart Diff Budgeting

### Zero Temporal Leakage (`git worktree`)
During Time-Travel replay on `projects/message_integration`:
1. Each PR `#N` is identified by its merge commit `P1..P2` (`P1 = base_sha`, `P2 = head_sha`).
2. `open_pr_snapshot` runs `git -C <repo> worktree add --detach /tmp/pr_analyser_wt_<pr>_<uuid> <head_sha>`.
3. All deterministic tools (`pytest`, Semgrep, TruffleHog, AST) and `SnapshotCodeSearch` execute strictly inside that worktree directory and are cleaned up in a `finally` block via `git -C <repo> worktree remove --force`.
4. The target repository's working tree and uncommitted local edits are **never** touched.

### Smart Diff Budgeting
Large historical PRs (such as PR `#06` with 381 files or PR `#14` with 294 files containing bulk `.agents_export/` or compiled HTML dumps) exceed context limits if passed raw:
1. Full `--numstat` and `--name-status` metadata is preserved for **all** changed files.
2. Bulk vendor/compiled paths (`.agents_export/`, `agents_corporativo*/`, `html_compiled/`, `.coverage`, lockfiles/minified assets) are excluded from raw patch bodies (while summarized in metadata).
3. Remaining patches are sorted by engineering priority (`src/`, `scripts/`, `Dockerfile*`, `docker-compose*`, `requirements.txt`, `.agents/skills/`, `tests/`, `docs/`) and truncated cleanly at `max_diff_chars` (`24,000` chars default).

---

## 4. Trust Boundaries & Deterministic Overrides

1. **Outbound LLM Trust Boundary:** `CascadingLLMClient` enforces `redact_pii_and_secrets()` on both `system_prompt` and `user_prompt` before any external HTTP call.
2. **Hallucination Guardrail:** `validator_node` verifies that every cited `file_path` in `PRVerdict.findings` is either `"<repository>"` or present in `changed_files` / `worktree` files. Invalid citations trigger a bounded self-correction loop (`judge_node` retry, max 2 attempts).
3. **Hard Harness Override:** If `DeterministicHarnessReport` records failed `pytest` cases or `CRITICAL`/`HIGH` SAST or verified secret findings, `validator_node` forbids `"APPROVE"`. If the Judge fails to converge to `"REQUEST_CHANGES"` within 2 retries, the validator deterministically overrides `verdict = "REQUEST_CHANGES"` and appends the deterministic blocker reason.
