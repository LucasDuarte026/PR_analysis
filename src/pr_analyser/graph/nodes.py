"""LangGraph workflow nodes and deterministic validation/publishing helpers."""

from __future__ import annotations

import copy
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any, Literal

from langgraph.config import get_config
from langgraph.types import Send, interrupt

from pr_analyser.graph.prompts import build_judge_prompts, build_specialist_prompts
from pr_analyser.graph.state import PRAnalyserState, SpecialistTaskState
from pr_analyser.harness.runner import DeterministicHarnessRunner
from pr_analyser.llm.client import LLMProtocol
from pr_analyser.publishers.markdown_comment import render_sticky_pr_comment
from pr_analyser.rag.rules_index import RulesVectorIndex
from pr_analyser.rag.snapshot_search import SnapshotCodeSearch
from pr_analyser.schemas import MergedPRRef, PRSnapshot, PRVerdict, SpecialistReport
from pr_analyser.security.pii_redactor import redact_pii_and_secrets

_SPECIALIST_DOMAINS: tuple[Literal["security", "architecture", "testing"], ...] = (
    "security",
    "architecture",
    "testing",
)


def ingest_redact_node(state: PRAnalyserState) -> dict[str, Any]:
    """Scrub PII/secrets from the PR diff and initialize validation counters."""
    raw_text = state.get("raw_diff") or state.get("redacted_diff") or ""
    redaction = redact_pii_and_secrets(raw_text)
    return {
        "redacted_diff": redaction.redacted_text,
        "redaction_summary": dict(redaction.redaction_counts),
        "injection_warnings": list(redaction.injection_warnings),
        "validation_attempts": 0,
        "max_validation_retries": int(state.get("max_validation_retries", 2)),
        "validation_errors": [],
    }


def make_harness_node(
    harness_runner: DeterministicHarnessRunner | None = None,
    junit_xml_path: Path | None = None,
    target_python: Path | None = None,
) -> Callable[[PRAnalyserState], dict[str, Any]]:
    """Create the deterministic harness node preserving precomputed reports when supplied."""
    runner = harness_runner if harness_runner is not None else DeterministicHarnessRunner()

    def harness_node(state: PRAnalyserState) -> dict[str, Any]:
        existing = state.get("harness_report")
        if isinstance(existing, dict) and existing:
            return {"harness_report": dict(existing)}

        pr_meta = state.get("pr_meta", {})
        pr_ref = MergedPRRef(
            pr_number=int(pr_meta.get("pr_number", 0)),
            merge_sha=str(pr_meta.get("merge_sha", "HEAD")),
            base_sha=str(pr_meta.get("base_sha", "HEAD~1")),
            head_sha=str(pr_meta.get("head_sha", "HEAD")),
            merged_at=str(pr_meta.get("merged_at", "")),
            title=str(pr_meta.get("title", "Pull Request")),
        )
        snapshot = PRSnapshot(
            pr_ref=pr_ref,
            worktree_path=Path(state.get("worktree_path") or "."),
            changed_files=list(state.get("changed_files", [])),
            file_stats=[],
            excluded_bulk_files=0,
            diff_patch=state.get("redacted_diff", ""),
            diff_truncated=False,
        )
        report = runner.run(
            snapshot,
            junit_xml_path=junit_xml_path,
            target_python=target_python,
        )
        return {"harness_report": report.model_dump()}

    return harness_node


def fan_out_specialists(state: PRAnalyserState) -> list[Send]:
    """Dispatch the three domain specialists concurrently via LangGraph ``Send``."""
    return [
        Send(
            "specialist_worker",
            SpecialistTaskState(
                domain=domain,
                pr_meta=dict(state.get("pr_meta", {})),
                worktree_path=str(state.get("worktree_path", "")),
                changed_files=list(state.get("changed_files", [])),
                redacted_diff=str(state.get("redacted_diff", "")),
                injection_warnings=list(state.get("injection_warnings", [])),
                harness_report=dict(state.get("harness_report", {})),
            ),
        )
        for domain in _SPECIALIST_DOMAINS
    ]


def make_specialist_worker(
    llm_client: LLMProtocol,
    rules_index: RulesVectorIndex,
) -> Callable[[SpecialistTaskState], dict[str, Any]]:
    """Create the parallel specialist worker node backed by 2-layer RAG and ``LLMProtocol``."""

    def specialist_worker(state: SpecialistTaskState) -> dict[str, Any]:
        domain = state["domain"]
        pr_meta = dict(state.get("pr_meta", {}))
        changed_files = list(state.get("changed_files", []))
        redacted_diff = str(state.get("redacted_diff", ""))
        harness_report = dict(state.get("harness_report", {}))
        injection_warnings = list(state.get("injection_warnings", []))
        worktree_str = str(state.get("worktree_path", ""))

        domain_hints = {
            "security": "LGPD PII secrets Sentry injection path traversal",
            "architecture": "hexagonal domain ports complexity SkillSpector",
            "testing": "pytest CI JUnit tests coverage deliverability",
        }.get(domain, domain)
        query_text = " ".join(
            [
                domain_hints,
                str(pr_meta.get("title", "")),
                " ".join(changed_files[:10]),
                redacted_diff[:800],
            ]
        )
        rag_chunks = rules_index.query(query_text, domain=domain, top_k=4)

        code_context: list[dict[str, Any]] = []
        if worktree_str:
            wt_path = Path(worktree_str)
            if wt_path.is_dir():
                searcher = SnapshotCodeSearch(wt_path)
                py_files = [path for path in changed_files if path.endswith(".py")]
                if py_files:
                    try:
                        summaries = searcher.inspect_python_symbols(py_files, max_files=6)
                        code_context = [asdict(item) for item in summaries]
                    except (ValueError, OSError):
                        code_context = []

        sys_prompt, user_prompt = build_specialist_prompts(
            domain=domain,
            pr_meta=pr_meta,
            changed_files=changed_files,
            redacted_diff=redacted_diff,
            harness_report=harness_report,
            rag_chunks=rag_chunks,
            code_context=code_context,
            injection_warnings=injection_warnings,
        )
        report, metrics = llm_client.generate_structured(
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
            response_model=SpecialistReport,
            node_name=f"specialist:{domain}",
        )
        report.domain = domain
        return {
            "specialist_outputs": [report.model_dump()],
            "telemetry_events": [metrics.model_dump()],
        }

    return specialist_worker


def make_judge_node(llm_client: LLMProtocol) -> Callable[[PRAnalyserState], dict[str, Any]]:
    """Create the synthesizing Judge node."""

    def judge_node(state: PRAnalyserState) -> dict[str, Any]:
        sys_prompt, user_prompt = build_judge_prompts(
            pr_meta=dict(state.get("pr_meta", {})),
            changed_files=list(state.get("changed_files", [])),
            harness_report=dict(state.get("harness_report", {})),
            specialist_outputs=list(state.get("specialist_outputs", [])),
            validation_errors=list(state.get("validation_errors", [])),
        )
        verdict, metrics = llm_client.generate_structured(
            system_prompt=sys_prompt,
            user_prompt=user_prompt,
            response_model=PRVerdict,
            node_name="judge",
        )
        attempts = int(state.get("validation_attempts", 0)) + 1
        return {
            "judge_verdict": verdict.model_dump(),
            "validation_attempts": attempts,
            "telemetry_events": [metrics.model_dump()],
        }

    return judge_node


def _is_valid_citation(
    file_path: str,
    changed_files: set[str],
    worktree_root: Path | None,
) -> bool:
    if not file_path:
        return False
    if file_path == "<repository>" or file_path in changed_files:
        return True
    if worktree_root is not None:
        try:
            candidate = (worktree_root / file_path).resolve()
            return candidate.is_relative_to(worktree_root) and candidate.is_file()
        except OSError:
            return False
    return False


def validator_node(state: PRAnalyserState) -> dict[str, Any]:
    """Validate Judge citations, sync test-battery fields, and enforce Hard Harness Override."""
    verdict = copy.deepcopy(state.get("judge_verdict", {}))
    changed_files = set(state.get("changed_files", []))
    harness_report = state.get("harness_report", {})

    worktree_str = str(state.get("worktree_path", ""))
    worktree_root: Path | None = None
    if worktree_str:
        wt_candidate = Path(worktree_str)
        if wt_candidate.is_dir():
            worktree_root = wt_candidate.resolve()

    pytest_result = harness_report.get("pytest_result")
    if isinstance(pytest_result, dict) and pytest_result:
        raw_status = str(pytest_result.get("status", "unknown"))
        verdict["test_battery_status"] = (
            raw_status if raw_status in ("passed", "failed", "no_tests_found") else "unknown"
        )
        if pytest_result.get("summary"):
            verdict["test_battery_summary"] = str(pytest_result["summary"])

    errors: list[str] = []
    raw_findings = verdict.get("findings") or []
    for finding in raw_findings:
        if not isinstance(finding, dict):
            continue
        file_path = str(finding.get("file_path", ""))
        if not _is_valid_citation(file_path, changed_files, worktree_root):
            errors.append(
                f"Invalid cited file_path '{file_path}': not present in changed_files or worktree."
            )

    blocking = bool(harness_report.get("has_blocking_failures")) or (
        isinstance(pytest_result, dict) and pytest_result.get("status") == "failed"
    )
    if blocking and verdict.get("verdict") == "APPROVE":
        errors.append(
            "Hard Harness Override: cannot APPROVE while deterministic tests or "
            "CRITICAL/HIGH security checks fail."
        )

    max_retries = int(state.get("max_validation_retries", 2))
    attempts = int(state.get("validation_attempts", 0))

    if errors and attempts <= max_retries:
        return {
            "judge_verdict": verdict,
            "validation_errors": errors,
        }

    if errors:
        verdict["findings"] = [
            finding
            for finding in raw_findings
            if isinstance(finding, dict)
            and _is_valid_citation(
                str(finding.get("file_path", "")),
                changed_files,
                worktree_root,
            )
        ]
        if blocking and verdict.get("verdict") != "REQUEST_CHANGES":
            verdict["verdict"] = "REQUEST_CHANGES"
            override_note = (
                "[Hard Harness Override] Verdict forced to REQUEST_CHANGES because "
                "deterministic tests failed or CRITICAL/HIGH checks triggered. "
            )
            existing_summary = str(verdict.get("summary", ""))
            if not existing_summary.startswith("[Hard Harness Override]"):
                verdict["summary"] = f"{override_note}{existing_summary}".strip()

    return {
        "judge_verdict": verdict,
        "validation_errors": [],
    }


def route_after_validation(state: PRAnalyserState) -> Literal["retry", "ok"]:
    """Route back to Judge when validation errors remain, otherwise proceed to HITL."""
    return "retry" if state.get("validation_errors") else "ok"


def hitl_node(state: PRAnalyserState) -> dict[str, Any]:
    """Pause with ``interrupt()`` when ``require_human_approval=True`` and apply decision."""
    if not state.get("require_human_approval"):
        return {"human_decision": {"action": "auto_approved"}}

    judge_verdict = copy.deepcopy(state.get("judge_verdict", {}))
    decision = interrupt(
        {
            "pr_meta": state.get("pr_meta", {}),
            "proposed_verdict": judge_verdict.get("verdict"),
            "findings_count": len(judge_verdict.get("findings", [])),
            "question": "Approve PR_analyser review publication?",
        }
    )

    harness_report = state.get("harness_report", {})
    pytest_result = harness_report.get("pytest_result")
    blocking = bool(harness_report.get("has_blocking_failures")) or (
        isinstance(pytest_result, dict) and pytest_result.get("status") == "failed"
    )

    if isinstance(decision, dict):
        decision_copy = dict(decision)
        override = decision_copy.get("override_verdict")
        if override in ("APPROVE", "REQUEST_CHANGES", "COMMENT"):
            if blocking and override == "APPROVE":
                judge_verdict["verdict"] = "REQUEST_CHANGES"
                decision_copy["hard_harness_override"] = True
            else:
                judge_verdict["verdict"] = override
            return {
                "judge_verdict": judge_verdict,
                "human_decision": decision_copy,
            }
        return {"human_decision": decision_copy}

    return {"human_decision": {"action": str(decision)}}


def format_sticky_pr_comment(
    state: PRAnalyserState,
    thread_id: str | None = None,
) -> str:
    """Delegate sticky Markdown PR comment rendering to ``publishers.markdown_comment``."""
    return render_sticky_pr_comment(
        pr_meta=dict(state.get("pr_meta", {})),
        judge_verdict=dict(state.get("judge_verdict", {})),
        harness_report=dict(state.get("harness_report", {})),
        telemetry_events=list(state.get("telemetry_events", [])),
        redaction_summary=dict(state.get("redaction_summary", {})),
        human_decision=dict(state.get("human_decision", {})),
        thread_id=thread_id,
    )


def publisher_node(state: PRAnalyserState) -> dict[str, Any]:
    """Render the final Zero-PII sticky Markdown PR comment into state."""
    resolved_thread: str | None = None
    try:
        cfg = get_config()
    except RuntimeError:
        cfg = {}
    if isinstance(cfg, dict):
        configurable = cfg.get("configurable")
        if isinstance(configurable, dict) and configurable.get("thread_id") is not None:
            resolved_thread = str(configurable["thread_id"])
    return {"final_comment_md": format_sticky_pr_comment(state, thread_id=resolved_thread)}
