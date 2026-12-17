# `graph` Module (Stateful LangGraph Orchestration)

## Objective
Coordinate deterministic gates, parallel specialist reviews (`Send`), bounded citation/verdict validation, durable checkpoints (`SqliteSaver`), and Human-in-the-Loop (`interrupt`) gating inside an explicit `StateGraph`.

## Files & Responsibilities
- **`__init__.py`**: Exports `PRAnalyserState`, `SpecialistTaskState`, `build_pr_analyser_graph`, and `format_sticky_pr_comment`.
- **`state.py`**: Defines `PRAnalyserState` (`Annotated[list, operator.add]` reducers for `specialist_outputs` and `telemetry_events`, plus `numbered_diff` and `valid_line_ranges`) and `SpecialistTaskState`.
- **`prompts.py`**: Builds concise, domain-focused prompts for `security`, `architecture`, and `testing` specialists (adapting to skipped harness checks and `[sandbox-missing-deps]` failures, and referencing `[L<n>]` diff lines) and the `judge` synthesizer.
- **`nodes.py`**: Implements `ingest_redact_node` (with `_annotate_diff_with_line_numbers`), `make_harness_node`, `fan_out_specialists`, `make_specialist_worker`, `make_judge_node`, `validator_node` (citation + hunk line-range normalization + **Hard Harness Override**), `route_after_validation`, `hitl_node` (`interrupt()` + `Command(resume=...)` guard), and `publisher_node`.
- **`workflow.py`**: Compiles `StateGraph(PRAnalyserState)` with optional `checkpointer` (`SqliteSaver` / `PostgresSaver`-compatible).

## Strict Auto-Documentation Directive
Whenever graph nodes, conditional edges, reducer keys, or validator overrides change, update this `README.md`, [../../../docs/architecture.md](../../../docs/architecture.md), and `tests/test_f03_llm_and_graph.py`.

## Dependencies
- Depends on `langgraph`, `pr_analyser.schemas`, `security`, `harness`, `rag`, `llm`, and `publishers.markdown_comment`.

## Future Enhancements
- Add optional `PostgresSaver` connection factory for multi-worker production deployments.
