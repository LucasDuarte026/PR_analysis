"""Typed LangGraph state contracts and reducer annotations for PR_analyser."""

from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, NotRequired, TypedDict


class PRAnalyserState(TypedDict, total=False):
    """Top-level stateful workflow contract for PR_analyser."""

    # cli phase
    pr_meta: dict[str, Any]
    worktree_path: str
    changed_files: list[str]
    file_stats: list[dict[str, Any]]
    rag_scope: str
    raw_diff: str

    # ingest_redact_node phase
    redacted_diff: str
    numbered_diff: str
    valid_line_ranges: dict[str, list[tuple[int, int]]]
    redaction_summary: dict[str, int]
    injection_warnings: list[str]

    # Harness phase
    harness_report: dict[str, Any]

    # Fan_out_specialists phase and launch with the o SpecialistTaskState below
    specialist_outputs: Annotated[list[dict[str, Any]], operator.add] # summed by each worker
    telemetry_events: Annotated[list[dict[str, Any]], operator.add]

    # Judge_node phase that reads harness_report + the specialist reports
    # validador phase loop with judge
    judge_verdict: dict[str, Any]
    validation_errors: list[str]
    validation_attempts: int
    max_validation_retries: int

    # Human-in-the-Loop hitl phase to add human opinion
    require_human_approval: bool
    human_decision: dict[str, Any]

    # Publish node  phase
    final_comment_md: str


class SpecialistTaskState(TypedDict):
    """Isolated payload dispatched to each parallel specialist via LangGraph ``Send``."""

    domain: Literal["security", "architecture", "testing"]
    pr_meta: dict[str, Any]
    worktree_path: str
    changed_files: list[str]
    file_stats: NotRequired[list[dict[str, Any]]]
    rag_scope: NotRequired[str]
    redacted_diff: str
    numbered_diff: NotRequired[str]
    injection_warnings: list[str]
    harness_report: dict[str, Any]
