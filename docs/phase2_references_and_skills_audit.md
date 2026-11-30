# Phase 2 — References, LangGraph Patterns & Skills Governance Audit

## 1. Context7-Verified LangGraph API Patterns (Python)

Verified directly against `/websites/langchain_oss_python_langgraph`:

| Concept | Verified API & Import | Application in `PR_analyser` |
| :--- | :--- | :--- |
| **State & Reducers** | `TypedDict` + `Annotated[list[dict], operator.add]` | Accumulates parallel `specialist_outputs` and `telemetry_events` without overwriting across concurrent branches. |
| **Parallel Map-Reduce** | `from langgraph.types import Send` | `fan_out_specialists` returns 3 `Send("specialist_worker", ...)` payloads (`security`, `architecture`, `testing`) in one superstep. |
| **Durable Persistence** | `from langgraph.checkpoint.sqlite import SqliteSaver` | Persists full graph state per `thread_id` in SQLite (`with SqliteSaver.from_conn_string(...) as cp:`); drop-in compatible with `PostgresSaver`. |
| **Human-in-the-Loop** | `from langgraph.types import Command, interrupt` | `hitl_node` calls `interrupt(payload)` when `require_human_approval=True` and resumes via `graph.invoke(Command(resume=...), config)`. |
| **Graph Compilation** | `StateGraph(PRAnalyserState)` + `.compile(checkpointer=...)` | Explicit deterministic + probabilistic transitions (`redact_pii` -> `harness` -> `Send` -> `judge` <-> `validator` -> `hitl` -> `publisher`). |

## 2. `my_evolve` 4-Tier Architecture & Skill Scout Findings

1. **Tier 1 (World Info / OSS):**
   - `LangGraph`: Stateful cyclic graph orchestrator with conditional edges and checkpoints.
   - `RAGFlow` / `LightRAG`: Structural Markdown heading chunking outperforms fixed token slicing on engineering specifications.
2. **Tier 2 (Local Engineering Arsenal):**
   - `eval-harness`: Golden-Set eval-driven development (`tests/evals/`) pairing deterministic assertions with structural verification.
   - `security-review` & `python-reviewer` (distilled from `message_integration/.agents_export/skills/`): SQL f-string injection prevention, `subprocess` list args, path-traversal guards, bare-except rejection, and mutable-default avoidance.
3. **Tier 3 & 4 (`my_context_inspector` Zero-Bloat Decision):**
   - **Decision:** Do NOT duplicate or copy external `SKILL.md` directories into `.agents/skills/` of `PR_analyser` (which would add Always-On/menu bloat and trigger SkillSpector hygiene issues). Instead, distill the actionable security, architecture, and testing checklists directly into `knowledge_base/*.md` (indexed by `RulesVectorIndex`) and deterministic `config/semgrep_rules.yml`.

## 3. Target Dependency Contract (`requirements.txt` for `F01`)

- `langgraph>=0.3.0`
- `langgraph-checkpoint-sqlite>=2.0.0`
- `langchain-core>=0.3.0`
- `pydantic>=2.7.0`
- `httpx>=0.27.0`
- `requests>=2.31.0`
- `python-dotenv>=1.0.0`
- `scikit-learn>=1.5.0`
- `numpy>=1.26.0`
- `pyyaml>=6.0.1`
- `pytest>=8.0.0`
- `pytest-cov>=5.0.0`
- `ruff>=0.6.0`
