# Software Design Specifications (SDD — EARS & GIVEN/WHEN/THEN)

All production modules in `projects/PR_analyser` MUST satisfy these normative contracts.

---

## REQ-01: Independent & Non-Destructive Time-Travel Snapshots
The system SHALL inspect historical Pull Requests in detached temporary `git worktree` directories under `/tmp/` and SHALL leave the target repository's working tree, index, and branch state untouched.

#### Scenario: Historical PR Checkout with Dirty Target Working Tree
- **GIVEN** a target Git repository that has uncommitted local modifications in its main working tree
- **WHEN** `open_pr_snapshot` opens PR `#1` (`base_sha..head_sha`) and exits (normally or via exception)
- **THEN** the detached worktree exists only during the context manager block, `git status --porcelain` on the target repo remains identical, and `git worktree list` contains no leftover `/tmp/pr_analyser_wt_*` entries.

---

## REQ-02: Smart Diff Budgeting
The system SHALL preserve file-level change statistics for every changed file in a PR while filtering bulk vendor/compiled directories from raw patch bodies and capping patch text at the configured `max_diff_chars` budget.

#### Scenario: Bulk Export PR Does Not Overflow Context Window
- **GIVEN** a PR modifying both `src/core/telemetry.py` and 300 files under `.agents_export/` or `html_compiled/`
- **WHEN** `open_pr_snapshot` builds the `PRSnapshot` with `max_diff_chars=24000`
- **THEN** `snapshot.changed_files` lists all changed paths, `snapshot.excluded_bulk_files` counts the filtered bulk paths, `snapshot.diff_patch` prioritizes `src/` changes, and `len(snapshot.diff_patch) <= 24000`.

---

## REQ-03: LGPD Zero-PII & Secret Redaction at Trust Boundaries
The system SHALL deterministically redact emails, Brazilian CPFs, API tokens, bearer tokens, and URL-embedded credentials before sending text to external LLMs, saving reports, or emitting logs.

#### Scenario: Sensitive Payload in Diff or Logs
- **GIVEN** a diff containing `customer_email = "ana.silva@empresa.com.br"`, `cpf = "123.456.789-01"`, `nvapi-secretToken123456`, and `postgresql://admin:s3cr3t@db:5432/app`
- **WHEN** `redact_pii_and_secrets` processes the text
- **THEN** raw PII/secrets do not appear in `redacted_text`, `redaction_counts` accurately counts each category, and prompt-injection phrases (`ignore previous instructions`) are flagged in `injection_warnings`.

---

## REQ-04: Deterministic Verification Harness
The system SHALL execute deterministic code, security, and test checks (`pytest` or CI JUnit summary, Semgrep SAST, TruffleHog secrets, SkillSpector when `.agents/skills` exists, and AST Hexagonal boundary checks) prior to LLM review.

#### Scenario: Early PR Without Test Suite
- **GIVEN** a PR snapshot whose worktree has no `tests/` directory (e.g., `message_integration` PR `#1`)
- **WHEN** `DeterministicHarnessRunner.run(snapshot)` executes
- **THEN** `pytest_result.status` is `"no_tests_found"` (not an unhandled exception) and governance checks flag missing test coverage.

#### Scenario: Vulnerability Caught Deterministically
- **GIVEN** a worktree file with f-string SQL interpolation or `send_default_pii=True`
- **WHEN** `DeterministicHarnessRunner.run(snapshot)` runs Semgrep and AST checks
- **THEN** at least one `HIGH` or `CRITICAL` deterministic finding is emitted with exact `file_path` and `line`.

---

## REQ-05: Two-Layer Hybrid RAG Without Temporal Leakage
The system SHALL retrieve modern engineering standards from a persistent local vector index (`RulesVectorIndex`) while restricting codebase search (`SnapshotCodeSearch`) strictly to the active snapshot worktree.

#### Scenario: Domain-Filtered Standards Retrieval
- **GIVEN** indexed Markdown rules across `"security"`, `"architecture"`, and `"testing"` domains
- **WHEN** querying `"LGPD PII scrubbing Sentry"` with `domain="security"`
- **THEN** returned chunks belong strictly to `"security"` and rank LGPD/Sentry rules highest.

#### Scenario: Path-Traversal & Temporal Safety
- **GIVEN** a `SnapshotCodeSearch` bound to `/tmp/pr_analyser_wt_1`
- **WHEN** a caller queries a relative path `../../etc/passwd` or searches for a symbol introduced in a later PR
- **THEN** path traversal is rejected with `ValueError` and future-PR symbols are absent.

---

## REQ-06: Local LiteLLM Gateway & Cascading LLM Client
The system SHALL route primary LLM requests through the local LiteLLM Gateway (`http://127.0.0.1:4000/v1`, `maestro-primary`) with strict non-bypass failure (never falling back silently to direct NVIDIA NIM keys), support configured endpoint/alias cascades with automatic failover on HTTP/timeout/empty-content errors (short-circuiting remaining aliases on `ConnectError` for the same unreachable gateway), strip `<think>` blocks and Markdown fences, and validate responses against Pydantic v2 schemas.

#### Scenario: Primary Fails and Fallback Returns `<think>`-Wrapped JSON
- **GIVEN** a primary endpoint returning HTTP 503 and a fallback endpoint returning `<think>reasoning</think>\n```json\n{...}\n````
- **WHEN** `CascadingLLMClient.generate_structured` runs
- **THEN** it transparently returns the validated Pydantic model with `model_used` set to the fallback model and sanitized telemetry.

---

## REQ-07: Parallel Fan-Out / Fan-In via LangGraph `Send`
The system SHALL dispatch three domain specialists (`security`, `architecture`, `testing`) concurrently via LangGraph `Send` and merge their outputs deterministically using `Annotated[list, operator.add]`.

#### Scenario: Three Specialists Accumulate Without Overwriting
- **GIVEN** a PR snapshot entering the LangGraph `fan_out_specialists` conditional edge
- **WHEN** the graph executes all 3 `specialist_worker` invocations
- **THEN** `state["specialist_outputs"]` contains exactly 3 distinct domain reports (`security`, `architecture`, `testing`) before `judge_node` runs.

---

## REQ-08: Bounded Citation Validator & Hard Harness Override
The system SHALL validate Judge citations against actual PR/worktree paths and SHALL override optimistic verdicts whenever deterministic tests fail or critical security findings exist.

#### Scenario: Hallucinated Path Self-Correction
- **GIVEN** `judge_node` emits a finding referencing `src/nonexistent_ghost.py`
- **WHEN** `validator_node` checks paths
- **THEN** it routes back to `judge_node` with feedback (`validation_attempts <= 2`) until valid paths are produced or invalid findings are pruned.

#### Scenario: Hard Harness Override on Failing Tests
- **GIVEN** `harness_report.pytest_result.status == "failed"` while `judge_node` returns `"APPROVE"`
- **WHEN** `validator_node` evaluates the verdict
- **THEN** `"APPROVE"` is rejected and the final verdict is forced to `"REQUEST_CHANGES"`.

---

## REQ-09: Durable Checkpoints (`SqliteSaver`) & Human-in-the-Loop (`interrupt`)
The system SHALL persist graph state per `thread_id` in SQLite and pause before publishing when `require_human_approval=True` until resumed with `Command(resume=...)`.

#### Scenario: Pause and Resume Across Invocations
- **GIVEN** a compiled graph with `SqliteSaver` and `require_human_approval=True`
- **WHEN** invoked with `thread_id="pr-12-hitl"`
- **THEN** execution pauses with `__interrupt__`, and resuming with `Command(resume={"action": "approve"})` completes `publisher_node` without re-running specialists.

---

## REQ-10: Sticky GitHub Actions PR Comment & Test-Battery Verdict
The system SHALL render a single structured Markdown PR comment containing an explicit **GitHub Actions & Test Battery Status** section and support idempotent upsert (`PATCH` existing sticky comment or `POST` new).

---

## REQ-11: Dual-Mode CLI (`replay`, `ci-comment`, `hitl-demo`, `inspect-thread`)
The system SHALL expose a clean CLI supporting historical PR replay, CI comment generation/posting, HITL pause/resume demonstration, and SQLite checkpoint inspection.

---

## REQ-12: Golden-Set Evals & Telemetry
The system SHALL include an automated `pytest` Golden-Set evaluation suite measuring verdict accuracy, security detection, deterministic override, and runtime telemetry without leaking PII.
