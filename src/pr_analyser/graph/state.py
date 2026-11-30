"""Typed LangGraph state contracts and reducer annotations for PR_analyser."""

from __future__ import annotations

import operator
from typing import Annotated, Any, Literal, TypedDict


class PRAnalyserState(TypedDict, total=False):
    """Top-level stateful workflow contract for PR_analyser."""

    pr_meta: dict[str, Any]
    worktree_path: str
    changed_files: list[str]
    raw_diff: str
    redacted_diff: str
    redaction_summary: dict[str, int]
    injection_warnings: list[str]
    harness_report: dict[str, Any]
    specialist_outputs: Annotated[list[dict[str, Any]], operator.add]
    telemetry_events: Annotated[list[dict[str, Any]], operator.add]
    judge_verdict: dict[str, Any]
    validation_errors: list[str]
    validation_attempts: int
    max_validation_retries: int
    require_human_approval: bool
    human_decision: dict[str, Any]
    final_comment_md: str


class SpecialistTaskState(TypedDict):
    """Isolated payload dispatched to each parallel specialist via LangGraph ``Send``."""

    domain: Literal["security", "architecture", "testing"]
    pr_meta: dict[str, Any]
    worktree_path: str
    changed_files: list[str]
    redacted_diff: str
    injection_warnings: list[str]
    harness_report: dict[str, Any]
