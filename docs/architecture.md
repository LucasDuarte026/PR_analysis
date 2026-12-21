# System Architecture — PR_analyser

This document defines module boundaries, typed state contracts, temporal isolation guarantees, Smart Diff Budgeting, and trust boundaries.

## 1. Module Boundaries (`src/pr_analyser/`)

| Module | Responsibility | Strictly Out of Scope |
| :--- | :--- | :--- |
| `schemas.py` | Pydantic v2 contracts (`MergedPRRef`, `PRSnapshot`, `Finding`, `SpecialistReport`, `PRVerdict`, `DeterministicHarnessReport`, `TelemetryMetrics`). | I/O, network, Git subprocess calls. |
| `security/pii_redactor.py` | Deterministic scrubbing of emails, Mod-11 validated Brazilian CPFs, PEM/AWS/Slack/SendGrid/JWT & API keys (`nvapi-`, `sk-`, `ghp_`, `github_pat_`, `AIza`), DB credentials in URLs, and prompt-injection flagging. | LLM calls, file mutation. |
| `config_profile.py` | Loads optional per-repository `.pr-analyser.yml` profiles (custom `test_command`, `sandbox_image`, `rag_project_scope`, Dual-Run opt-in). | Network I/O or mutating target repo files. |
| `git_loader/time_travel.py` | Chronological PR extraction (`git log --merges --reverse`), detached `/tmp/` worktrees, and Smart Diff Budgeting. | Modifying target repo working tree or staging commits. |
| `git_loader/repo_cache.py` | Thread-safe bare Git mirror cache (`RepoCache`) with per-repo locks, `GIT_ASKPASS` transient auth, SSRF URL guard, `merge-base` resolution, and `/tmp/` worktrees. | Persisting tokens to `.git/config` or mutating bare mirrors outside cache root. |
| `github_app/auth.py` | RS256 JWT signer (`GitHubAppAuth`), `get_repo_installation_id()`, and cached per-installation access tokens. | Hardcoding private keys or leaking raw PEM/tokens in errors. |
| `harness/runner.py`, `docker_sandbox.py` | Deterministic verification: `pytest` (host, JUnit XML, or isolated Docker sandbox with `sandbox_env_error` & `[sandbox-missing-deps]` surfacing), `ruff --isolated --select E,F,B`, hybrid Test Tampering (static + opt-in Dual-Run), Semgrep SAST, TruffleHog secrets, SkillSpector skills, AST Hexagonal boundary checks, and governance checks (ignoring `file://` in Markdown code spans). | Guessing test status via LLM or leaking host secrets to target tests. |
| `rag/rules_index.py` | SQLite-backed normalized `TfidfVectorizer` (1–2 ngrams) cosine vector store over `knowledge_base/*.md` with project-scope isolation (`global` vs repo scope, auto-migrated SQLite schema), `min_score`, and `max_chars` budgeting. | Indexing future target-repo commits during replay. |
| `rag/snapshot_search.py` | Path-confined lexical regex search + domain-prioritized Python AST symbol/import inspector & `file_stats` operating strictly inside `snapshot.worktree_path`. | Reading files outside `worktree_path` (`..` traversal blocked). |
| `llm/client.py` | Local LiteLLM Gateway client (`http://127.0.0.1:4000/v1`, dynamic `/v1/models` discovery + PR-review ranking + optional `PR_ANALYSER_LITELLM_PREFERRED_MODELS` hints) with client-side cascade across permitted models, CI `OPENAI_API_KEY` override, `<think>` stripper, Pydantic retry, and `DeterministicHeuristicLLMClient`. | Bypassing Zero-PII scrubbing before outbound HTTP or bypassing LiteLLM to direct NVIDIA NIM keys. |
| `graph/` (`state.py`, `prompts.py`, `nodes.py`, `workflow.py`) | LangGraph `StateGraph`, `[L<n>]` `numbered_diff`, `valid_line_ranges` normalization, skipped-check prompt guidance, `Send` parallel fan-out, `operator.add` reducers, bounded validator retry loop (incl. cross-file citation swap guard & deterministic deduplication), `SqliteSaver`, and `interrupt()` HITL gate. | Writing directly to GitHub without publisher adapter. |
| `publishers/` (`markdown_comment.py`, `github_poster.py`) | Sticky PR comment renderer (`<!-- pr-analyser-sticky-comment -->`) and GitHub REST API `GET`/`PATCH`/`POST` upsert client. | Embedding raw PII or unredacted secrets in comments. |
| `server/` (`webhook_app.py`, `queue.py`) | FastAPI GitHub App webhook centralizer (`X-Hub-Signature-256` HMAC-SHA256) and SQLite `WAL` queue with `superseded` push debounce. | Processing unverified webhook payloads or blocking HTTP handlers synchronously. |
| `cli.py` | Entrypoint for `replay`, `ci-comment`, `hitl-demo`, `inspect-thread`, `serve`, `queue-status` (redacted), and `recomment`. | Hardcoding repo-specific secrets. |

---

## 2. Typed LangGraph State & Reducer Mechanics

LangGraph coordinates parallel branches through explicit reducers so concurrent specialist workers append without overwriting shared keys:

```python
class PRAnalyserState(TypedDict):
    pr_meta: dict[str, Any]
    changed_files: list[str]
    redacted_diff: str
    numbered_diff: str
    valid_line_ranges: dict[str, list[tuple[int, int]]]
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
2. **Hallucination & Cross-File Citation Guardrail:** `validator_node` verifies that every cited `file_path` in `PRVerdict.findings` is either `"<repository>"` or present in `changed_files` / `worktree` files. `_verify_or_reanchor_citation` also checks extracted code anchors (`_extract_code_anchors`) against the cited file's text and detects unique cross-file symbol swaps (triggering a retry when `attempts <= max_retries`, or deterministically re-anchoring `file_path` and re-normalizing `line` when retries are exhausted). In addition, `validator_node` normalizes `finding["line"]` to `None` when a cited line falls outside `valid_line_ranges[file_path]` (±3 lines), merges deterministic harness findings, and deduplicates overlapping/sandbox-dep findings (`_deduplicate_findings`).
3. **Hard Harness Override, Prompt-Injection Gate & Sandbox Policy:** If `DeterministicHarnessReport` records failed `pytest` cases or `CRITICAL`/`HIGH` SAST or verified secret findings, or if `injection_warnings` is non-empty (**Active Prompt-Injection Gate**), `validator_node` forbids `"APPROVE"` and forces `"REQUEST_CHANGES"` (marking `prompt_injection_escalated=True` in `pr_meta` when applicable). When `pytest_result.status == "sandbox_env_error"` without blocking failures, `"APPROVE"` is capped at `"COMMENT"` with `[Sandbox Notice]`.
