"""LangGraph workflow compiler for PR_analyser."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from langgraph.graph import END, START, StateGraph

from pr_analyser.graph.nodes import (
    fan_out_specialists,
    hitl_node,
    ingest_redact_node,
    make_harness_node,
    make_judge_node,
    make_specialist_worker,
    publisher_node,
    route_after_validation,
    validator_node,
)
from pr_analyser.graph.state import PRAnalyserState
from pr_analyser.harness.runner import DeterministicHarnessRunner
from pr_analyser.llm.client import LLMProtocol
from pr_analyser.rag.rules_index import RulesVectorIndex


def build_pr_analyser_graph(
    llm_client: LLMProtocol,
    rules_index: RulesVectorIndex,
    harness_runner: DeterministicHarnessRunner | None = None,
    checkpointer: Any = None,
    junit_xml_path: Path | None = None,
    target_python: Path | None = None,
) -> Any:
    """Build and compile the stateful PR_analyser LangGraph workflow."""
    graph = StateGraph(PRAnalyserState)

    graph.add_node("ingest_redact", ingest_redact_node)
    graph.add_node(
        "harness",
        make_harness_node(
            harness_runner=harness_runner,
            junit_xml_path=junit_xml_path,
            target_python=target_python,
        ),
    )
    graph.add_node("specialist_worker", make_specialist_worker(llm_client, rules_index))
    graph.add_node("judge", make_judge_node(llm_client))
    graph.add_node("validator", validator_node)
    graph.add_node("hitl", hitl_node)
    graph.add_node("publisher", publisher_node)

    graph.add_edge(START, "ingest_redact")
    graph.add_edge("ingest_redact", "harness")
    graph.add_conditional_edges("harness", fan_out_specialists, ["specialist_worker"])
    graph.add_edge("specialist_worker", "judge")
    graph.add_edge("judge", "validator")
    graph.add_conditional_edges(
        "validator",
        route_after_validation,
        {"retry": "judge", "ok": "hitl"},
    )
    graph.add_edge("hitl", "publisher")
    graph.add_edge("publisher", END)

    return graph.compile(checkpointer=checkpointer)
