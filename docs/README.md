# PR_analyser — Architecture & Engineering Documentation

`PR_analyser` is a dual-mode **LangGraph Pull Request Reviewer & CI Test-Battery Gatekeeper** built to enforce modern DevSecOps, LGPD Zero-PII, Hexagonal Architecture, and Automated Test standards from the very first Pull Request.

## Dual-Mode Execution

1. **Time-Travel Replay Mode (Local CLI):**
   - Replays historical merged PRs chronologically (`PR #1` -> `PR #16` in `projects/message_integration`) using detached temporary `git worktree` checkouts in `/tmp/`.
   - Each PR sees **only** code up to its own `head_sha`, while applying modern reference standards via 2-layer Hybrid RAG.
2. **GitHub Actions CI Mode:**
   - Runs inside a GitHub Actions workflow on `pull_request` events, reads test-battery results (`pytest` / JUnit XML or live run) plus SAST/Secrets gates, and posts or updates a sticky PR comment (`<!-- pr-analyser-sticky-comment -->`).

## High-Level LangGraph Topology

```mermaid
flowchart TD
    In["1. PR Ingestion\n(Worktree Snapshot or CI Event)"] --> PII["2. Zero-PII & Secret Redactor\n(Deterministic Scrubbing)"]
    PII --> Harness["3. Deterministic Harness\n(Pytest, Semgrep, TruffleHog, AST)"]
    Harness --> FanOut{"4. Parallel Fan-Out\n(LangGraph Send)"}

    FanOut --> Sec["5a. Security & LGPD Specialist\n(RAG: Security Rules)"]
    FanOut --> Arch["5b. Hexagonal Architecture Specialist\n(RAG: Architecture Rules)"]
    FanOut --> Test["5c. Tests & CI Specialist\n(RAG: Testing Guidelines + CI)"]

    Sec --> Judge["6. Judge & Synthesizer\n(Fan-In + Pydantic PRVerdict)"]
    Arch --> Judge
    Test --> Judge

    Judge --> Valid{"7. Deterministic Validator\n(Citations + Hard CI Override)"}
    Valid -->|"Invalid (retry <= 2)"| Judge
    Valid -->|"Valid"| HITL["8. HITL Checkpoint Gate\n(SqliteSaver + interrupt)"]
    HITL --> Pub["9. Sticky Comment / Report Publisher"]
```

## Documentation Tree (Simple Top -> Complex Down)

- [project_overview.md](project_overview.md) — Functional purpose and Architectural Decision Records (ADRs).
- [architecture.md](architecture.md) — Module boundaries, typed LangGraph state schemas, Smart Diff Budgeting, and trust boundaries.
- [project_dependency_tree.md](project_dependency_tree.md) — Visual module dependency graph and inward layer rules.
- [sdd_specs.md](sdd_specs.md) — Formal EARS requirements (`REQ-01`..`REQ-12`) and `GIVEN / WHEN / THEN` acceptance scenarios.
- [testing_guidelines.md](testing_guidelines.md) — 3-layer verification strategy (`L1` static, `L2` unit/mocks, `L3` Golden-Set evals).
- [phase2_references_and_skills_audit.md](phase2_references_and_skills_audit.md) — Context7-verified LangGraph patterns and skills governance audit.
- [CHANGELOG.md](CHANGELOG.md) — Keep a Changelog + SemVer release history (`v1.0.0`).

## Verification Entrypoints

```bash
./init.sh
make check
make security-audit
```
