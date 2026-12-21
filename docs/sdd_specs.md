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
The system SHALL deterministically redact emails, Mod-11 validated Brazilian CPFs, PEM private keys, AWS (`AKIA`/`ASIA`), Slack (`xoxb-`/`xoxp-`/`xoxa-`), SendGrid (`SG.`), JWT (`eyJ...`), API/bearer tokens, and URL-embedded credentials before sending text to external LLMs, saving reports, or emitting logs/CLI `queue-status` output. `RepoCache` SHALL use transient `GIT_ASKPASS` and SSRF URL validation.

#### Scenario: Sensitive Payload in Diff or Logs
- **GIVEN** a diff containing `customer_email = "ana.silva@empresa.com.br"`, `cpf = "123.456.789-01"`, `nvapi-secretToken123456`, and `postgresql://admin:s3cr3t@db:5432/app`
- **WHEN** `redact_pii_and_secrets` processes the text
- **THEN** raw PII/secrets do not appear in `redacted_text`, `redaction_counts` accurately counts each category, and prompt-injection phrases (`ignore previous instructions`) are flagged in `injection_warnings`.

---

## REQ-04: Deterministic Verification Harness
The system SHALL execute deterministic code, security, and test checks (`pytest` or CI JUnit summary, `ruff --isolated --select E,F,B`, Semgrep SAST, TruffleHog secrets, SkillSpector when `.agents/skills` exists, AST Hexagonal boundary checks, and hybrid Test Tampering static + opt-in Dual-Run) prior to LLM review, honoring optional `.pr-analyser.yml` profiles (`config_profile.py`).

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
The system SHALL retrieve modern engineering standards from a persistent local vector index (`RulesVectorIndex`) with project-scope isolation (`global` vs repo scope via auto-migrated SQLite schema), `min_score` thresholding, and `max_chars` budgeting, while restricting domain-prioritized codebase/AST/`file_stats` search (`SnapshotCodeSearch`) strictly to the active snapshot worktree.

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
The system SHALL discover permitted canonical `provider/model` identifiers dynamically from the local LiteLLM Gateway (`GET http://127.0.0.1:4000/v1/models`) using the virtual key (`PR_ANALYSER_LITELLM_API_KEY` / `LITELLM_API_KEY`) with strict non-bypass failure (never falling back silently to direct NVIDIA NIM keys and failing explicitly when `/v1/models` returns zero permitted models), rank available models by application preference (plus optional `PR_ANALYSER_LITELLM_PREFERRED_MODELS` hints), cascade locally across permitted endpoints on HTTP/timeout/empty-content errors (short-circuiting remaining endpoints on `ConnectError` for the same unreachable gateway), strip `<think>` blocks and Markdown fences, and validate responses against Pydantic v2 schemas.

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

## REQ-11: Multi-Mode CLI (`replay`, `ci-comment`, `hitl-demo`, `inspect-thread`, `serve`, `queue-status`, `recomment`)
The system SHALL expose a clean CLI supporting historical PR replay, CI comment generation/posting, HITL pause/resume demonstration, SQLite checkpoint inspection, local GitHub App webhook serving/queue inspection, and manual PR re-review (`recomment`) that overwrites the existing sticky PR comment (`PATCH`) using GitHub App or `GITHUB_TOKEN` credentials with a fresh `#manual-<timestamp>` `thread_id`.

---

## REQ-12: Golden-Set Evals & Telemetry
The system SHALL include an automated `pytest` Golden-Set evaluation suite measuring verdict accuracy, security detection, deterministic override, and runtime telemetry without leaking PII.

---

## REQ-13: Diff Line Precision, Harness-Aware Prompts & Sandbox Diagnostics
- `ingest_redact_node` SHALL annotate diff hunks with `[L<n>]` target line numbers (`numbered_diff`) and `valid_line_ranges`, and `validator_node` SHALL normalize out-of-range cited `line` numbers to `None`.
- `build_specialist_prompts` SHALL suppress `src/domain/` and SkillSpector demands when `architecture_checks` or `skills_result` are `skipped`, and SHALL direct the `testing` specialist to diagnose sandbox dependency gaps when `[sandbox-missing-deps]` appears in `pytest_result.summary`.
- `run_pytest_in_docker_sandbox` SHALL surface `ModuleNotFoundError`/`ImportError` details with `[sandbox-missing-deps]` and map missing-dependency failures to `sandbox_env_error` (capping `APPROVE` to `COMMENT` when no blocking failures exist), and `_collect_governance_warnings` SHALL ignore `file://` URIs inside Markdown inline/fenced code spans.

---

## REQ-14: Active Prompt-Injection Gate, Cross-File Swap Guard & Deduplication
- When `injection_warnings` is non-empty, `validator_node` SHALL force `REQUEST_CHANGES` (`[Prompt-Injection Gate]`), emit a `HIGH` security finding, and set `pr_meta["prompt_injection_escalated"] = True`.
- `validator_node` SHALL merge deterministic harness findings (`_merge_harness_findings`), detect cross-file symbol swaps via `_verify_or_reanchor_citation` (triggering retry while `attempts <= max_retries`, or deterministically re-anchoring `file_path` and re-normalizing `line` after retries are exhausted), and deduplicate overlapping/sandbox-dependency findings via `_deduplicate_findings`.
