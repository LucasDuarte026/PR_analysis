"""Pydantic v2 data contracts for PR_analyser."""

from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field


class MergedPRRef(BaseModel):
    """Metadata identifying a merged pull request from Git history."""

    pr_number: int
    merge_sha: str
    base_sha: str
    head_sha: str
    merged_at: str
    title: str


class DiffFileStat(BaseModel):
    """Per-file change statistics and bulk-filter flag."""

    path: str
    additions: int
    deletions: int
    status: str
    excluded_bulk: bool = False


class PRSnapshot(BaseModel):
    """Isolated temporary worktree snapshot and budgeted diff for a PR."""

    pr_ref: MergedPRRef
    worktree_path: Path
    changed_files: list[str]
    file_stats: list[DiffFileStat]
    excluded_bulk_files: int
    diff_patch: str
    diff_truncated: bool


class RedactionResult(BaseModel):
    """Output of deterministic LGPD PII and secret redaction."""

    redacted_text: str
    redaction_counts: dict[str, int]
    injection_warnings: list[str]


class Finding(BaseModel):
    """Structured review or deterministic harness finding."""

    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    domain: Literal["security", "architecture", "testing", "harness"]
    file_path: str
    line: int | None = None
    title: str
    evidence: str
    recommendation: str


class DeterministicCheckResult(BaseModel):
    """Outcome of a single deterministic verification tool or check."""

    name: str
    status: Literal[
        "passed",
        "advisory",
        "failed",
        "no_tests_found",
        "skipped",
        "error",
        "sandbox_env_error",
    ]
    summary: str
    duration_ms: int = 0
    findings: list[Finding] = Field(default_factory=list)


class DeterministicHarnessReport(BaseModel):
    """Aggregated deterministic verification report across all harness checks."""

    pytest_result: DeterministicCheckResult
    lint_result: DeterministicCheckResult | None = None
    semgrep_result: DeterministicCheckResult
    secrets_result: DeterministicCheckResult
    skills_result: DeterministicCheckResult
    architecture_checks: DeterministicCheckResult
    governance_warnings: list[str] = Field(default_factory=list)
    has_blocking_failures: bool = False


class SpecialistReport(BaseModel):
    """Domain specialist analysis produced by parallel LangGraph workers."""

    domain: Literal["security", "architecture", "testing"]
    summary: str
    findings: list[Finding] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class PRVerdict(BaseModel):
    """Final pull request review verdict and test battery summary."""

    verdict: Literal["APPROVE", "REQUEST_CHANGES", "COMMENT"]
    summary: str
    test_battery_status: Literal[
        "passed",
        "failed",
        "no_tests_found",
        "sandbox_env_error",
        "unknown",
    ]
    test_battery_summary: str
    findings: list[Finding] = Field(default_factory=list)
    specialist_summaries: dict[str, str] = Field(default_factory=dict)


class TelemetryMetrics(BaseModel):
    """Per-node LLM and redaction telemetry metrics."""

    node_name: str
    model_used: str
    latency_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    fallback_used: bool = False
    redaction_counts: dict[str, int] = Field(default_factory=dict)
