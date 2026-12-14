"""LangGraph workflow nodes and deterministic validation/publishing helpers."""

from __future__ import annotations

import copy
import re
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
_SECURITY_PATH_TOKENS: tuple[str, ...] = (
    "auth",
    "sec",
    "cache",
    "server",
    "cli",
    "db",
    "http",
    "pii",
    "token",
)


def _prioritize_python_files(py_files: list[str], domain: str) -> list[str]:
    """Order changed Python files by relevance to the specialist domain."""
    if domain == "testing":
        return sorted(
            py_files,
            key=lambda p: (
                0
                if (p.startswith("tests/") or "/tests/" in p)
                else (1 if (p.startswith("src/") or "/src/" in p) else 2)
            ),
        )
    if domain == "security":
        return sorted(
            py_files,
            key=lambda p: 0 if any(tok in p.lower() for tok in _SECURITY_PATH_TOKENS) else 1,
        )
    if domain == "architecture":
        return sorted(
            py_files,
            key=lambda p: 0 if (p.startswith("src/") or "/src/" in p) else 1,
        )
    return list(py_files)


_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def _annotate_diff_with_line_numbers(
    diff_text: str,
) -> tuple[str, dict[str, list[tuple[int, int]]]]:
    """Prefix target-file hunk lines with ``[L<n>]`` and collect valid line ranges per file."""
    if not diff_text:
        return "", {}

    annotated: list[str] = []
    valid_ranges: dict[str, list[tuple[int, int]]] = {}
    current_file: str | None = None
    cur_line: int | None = None

    for line in diff_text.splitlines():
        if line.startswith("+++ "):
            target = line[4:].strip()
            if target == "/dev/null":
                current_file = None
            elif target.startswith("b/"):
                current_file = target[2:]
            else:
                current_file = target
            cur_line = None
            annotated.append(line)
            continue

        if line.startswith("diff --git "):
            cur_line = None
            annotated.append(line)
            continue

        hunk_match = _HUNK_HEADER_RE.match(line)
        if hunk_match:
            start = int(hunk_match.group(1))
            count_raw = hunk_match.group(2)
            count = int(count_raw) if count_raw is not None else 1
            cur_line = start
            if current_file and count > 0:
                end = start + count - 1
                valid_ranges.setdefault(current_file, []).append((start, end))
            elif current_file and count == 0:
                valid_ranges.setdefault(current_file, []).append((start, start))
            annotated.append(line)
            continue

        if cur_line is not None:
            if line.startswith("+") and not line.startswith("+++"):
                annotated.append(f"[L{cur_line}] {line}")
                cur_line += 1
                continue
            if line.startswith(" "):
                annotated.append(f"[L{cur_line}] {line}")
                cur_line += 1
                continue
            if line.startswith("-") or line.startswith("\\"):
                annotated.append(line)
                continue
            cur_line = None

        annotated.append(line)

    return "\n".join(annotated), valid_ranges


def ingest_redact_node(state: PRAnalyserState) -> dict[str, Any]:
    """Scrub PII/secrets from the PR diff and initialize validation counters."""
    raw_text = state.get("raw_diff") or state.get("redacted_diff") or ""
    redaction = redact_pii_and_secrets(raw_text)
    numbered_diff, valid_line_ranges = _annotate_diff_with_line_numbers(
        redaction.redacted_text
    )
    return {
        "redacted_diff": redaction.redacted_text,
        "numbered_diff": numbered_diff,
        "valid_line_ranges": valid_line_ranges,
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
                file_stats=list(state.get("file_stats", [])),
                rag_scope=str(state.get("rag_scope") or "global"),
                redacted_diff=str(state.get("redacted_diff", "")),
                numbered_diff=str(
                    state.get("numbered_diff") or state.get("redacted_diff", "")
                ),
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
        file_stats = list(state.get("file_stats", []))
        rag_scope = str(state.get("rag_scope") or "global")
        redacted_diff = str(state.get("redacted_diff", ""))
        numbered_diff = str(state.get("numbered_diff") or "")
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
        rag_chunks = rules_index.query(
            query_text,
            domain=domain,
            top_k=6,
            scope=rag_scope,
            min_score=0.08,
            max_chars=3200,
        )

        code_context: list[dict[str, Any]] = []
        if worktree_str:
            wt_path = Path(worktree_str)
            if wt_path.is_dir():
                searcher = SnapshotCodeSearch(wt_path)
                py_files = [path for path in changed_files if path.endswith(".py")]
                if py_files:
                    ordered_py_files = _prioritize_python_files(py_files, domain)
                    try:
                        summaries = searcher.inspect_python_symbols(
                            ordered_py_files, max_files=8
                        )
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
            numbered_diff=numbered_diff or None,
            file_stats=file_stats,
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


_EXPLICIT_DOTTED_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z0-9_.]+\b")
_EXPLICIT_SNAKE_RE = re.compile(
    r"\b(?:_[A-Za-z0-9_]{4,}|[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+)\b"
)
_EXCLUDED_PATH_EXTS: tuple[str, ...] = (".py", ".md", ".yml", ".yaml", ".json", ".txt")
_SANDBOX_DEP_TOKENS: tuple[str, ...] = (
    "modulenotfounderror",
    "langgraph",
    "sandbox-missing-deps",
    "dockerfile.sandbox",
)


def _is_code_identifier(token: str) -> bool:
    """Return True if token looks like a code symbol rather than a file path or prose."""
    if len(token) < 4 or "/" in token or any(ch.isspace() for ch in token):
        return False
    if token.lower().endswith(_EXCLUDED_PATH_EXTS):
        return False
    has_camel = any(ch.isupper() for ch in token) and any(ch.islower() for ch in token)
    return "_" in token or "." in token or has_camel


def _extract_code_anchors(finding: dict[str, Any]) -> list[str]:
    """Extract up to 6 distinct code identifiers from finding title and evidence."""
    text = f"{finding.get('title') or ''} {finding.get('evidence') or ''}"
    anchors: list[str] = []
    seen: set[str] = set()

    def _add(candidate: str) -> None:
        cleaned = candidate.strip()
        if cleaned and cleaned not in seen and _is_code_identifier(cleaned):
            seen.add(cleaned)
            anchors.append(cleaned)

    for span in re.findall(r"`([^`]+)`", text):
        _add(span)
    for dotted in _EXPLICIT_DOTTED_RE.findall(text):
        if len(dotted) >= 5:
            _add(dotted)
    for snake in _EXPLICIT_SNAKE_RE.findall(text):
        if len(snake) >= 5:
            _add(snake)

    return anchors[:6]


def _read_worktree_text(worktree_root: Path, rel_path: str) -> str | None:
    """Safely read a UTF-8 file confined inside worktree_root."""
    try:
        candidate = (worktree_root / rel_path).resolve()
        if not candidate.is_relative_to(worktree_root) or not candidate.is_file():
            return None
        return candidate.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def _verify_or_reanchor_citation(
    finding: dict[str, Any],
    changed_files: set[str],
    worktree_root: Path | None,
    valid_line_ranges: dict[str, list[tuple[int, int]]],
) -> tuple[str | None, str | None]:
    """Detect cross-file symbol swaps and return (error_msg, target_file) if unique."""
    _ = valid_line_ranges
    file_path = str(finding.get("file_path", ""))
    if (
        worktree_root is None
        or not worktree_root.is_dir()
        or not file_path
        or file_path == "<repository>"
        or file_path not in changed_files
    ):
        return (None, None)

    file_text = _read_worktree_text(worktree_root, file_path)
    if not file_text:
        return (None, None)

    anchors = _extract_code_anchors(finding)
    if not anchors or any(anchor in file_text for anchor in anchors):
        return (None, None)

    all_matches: list[str] = []
    any_matches: list[str] = []
    for other_path in sorted(changed_files):
        if not other_path or other_path in (file_path, "<repository>"):
            continue
        other_text = _read_worktree_text(worktree_root, other_path)
        if not other_text:
            continue
        hits = sum(1 for anchor in anchors if anchor in other_text)
        if hits == len(anchors):
            all_matches.append(other_path)
        elif hits > 0:
            any_matches.append(other_path)

    candidates = all_matches if all_matches else any_matches
    if len(candidates) == 1:
        other_path = candidates[0]
        msg = (
            f"Cited '{file_path}' for symbol(s) {', '.join(anchors[:2])}, "
            f"which actually belong to '{other_path}'."
        )
        return (msg, other_path)
    return (None, None)


def _is_sandbox_dep_finding(finding: dict[str, Any]) -> bool:
    """Return True if finding reports a missing sandbox dependency."""
    combined = " ".join(
        str(finding.get(k) or "")
        for k in ("title", "evidence", "recommendation", "file_path")
    ).lower()
    return any(tok in combined for tok in _SANDBOX_DEP_TOKENS)


def _finding_priority_key(finding: dict[str, Any], sandbox_dep: bool) -> tuple[int, int]:
    """Return sort key (severity_rank, domain_rank) where smaller is higher priority."""
    sev_rank = _SEVERITY_ORDER.get(str(finding.get("severity", "INFO")).upper(), 99)
    domain = str(finding.get("domain", "")).lower()
    if sandbox_dep:
        dom_rank = 0 if domain == "testing" else (1 if domain == "security" else 2)
    else:
        dom_rank = 0 if domain == "security" else (1 if domain == "testing" else 2)
    return (sev_rank, dom_rank)


def _deduplicate_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate findings by (file_path, line, title_prefix) or sandbox-dep cluster."""
    buckets: dict[Any, dict[str, Any]] = {}
    order: list[Any] = []

    for item in findings:
        if not isinstance(item, dict):
            continue
        is_sandbox = _is_sandbox_dep_finding(item)
        if is_sandbox:
            key: Any = ("__sandbox_missing_dep__",)
        else:
            title_norm = re.sub(
                r"\s+", " ", str(item.get("title") or "").strip().lower()
            )[:48]
            key = (str(item.get("file_path", "")), item.get("line"), title_norm)

        if key not in buckets:
            buckets[key] = item
            order.append(key)
        else:
            existing = buckets[key]
            if _finding_priority_key(item, is_sandbox) < _finding_priority_key(
                existing, is_sandbox
            ):
                buckets[key] = item

    deduped = [buckets[k] for k in order]
    deduped.sort(
        key=lambda item: _SEVERITY_ORDER.get(
            str(item.get("severity", "INFO")).upper(),
            99,
        )
    )
    return deduped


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


def _is_skipped_hexagonal_noise(
    finding: dict[str, Any],
    harness_report: dict[str, Any],
) -> bool:
    """Return True if an architecture finding demands Hexagonal/src/domain when AST was skipped."""
    arch_check = harness_report.get("architecture_checks")
    if not isinstance(arch_check, dict) or arch_check.get("status") != "skipped":
        return False
    if finding.get("domain") != "architecture":
        return False
    combined = " ".join(
        str(finding.get(k) or "") for k in ("title", "evidence", "recommendation")
    ).lower()
    return "src/domain" in combined or "hexagonal" in combined


_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

_HARNESS_FINDING_CHECKS: tuple[str, ...] = (
    "semgrep_result",
    "secrets_result",
    "skills_result",
    "architecture_checks",
    "lint_result",
    "pytest_result",
)


def _merge_harness_findings(
    raw_findings: list[dict[str, Any]],
    harness_report: dict[str, Any],
    changed_files: set[str],
    worktree_root: Path | None,
) -> list[dict[str, Any]]:
    merged = list(raw_findings)
    for check_key in _HARNESS_FINDING_CHECKS:
        check = harness_report.get(check_key)
        if not isinstance(check, dict):
            continue
        for hf in check.get("findings") or []:
            if not isinstance(hf, dict):
                continue
            hf_path = str(hf.get("file_path", ""))
            if not _is_valid_citation(hf_path, changed_files, worktree_root):
                continue
            hf_line = hf.get("line")
            hf_title_low = str(hf.get("title", "")).lower()
            is_dup = any(
                (
                    str(ex.get("file_path", "")) == hf_path
                    and hf_line is not None
                    and ex.get("line") == hf_line
                )
                or (
                    str(ex.get("file_path", "")) == hf_path
                    and str(ex.get("title", "")).lower() == hf_title_low
                )
                for ex in merged
                if isinstance(ex, dict)
            )
            if not is_dup:
                merged.append(dict(hf))

    merged.sort(
        key=lambda item: _SEVERITY_ORDER.get(
            str(item.get("severity", "INFO")).upper(),
            99,
        )
    )
    return merged[:12]


def validator_node(state: PRAnalyserState) -> dict[str, Any]:
    """Validate Judge citations, sync test-battery fields, and enforce Hard Harness Override."""
    verdict = copy.deepcopy(state.get("judge_verdict", {}))
    changed_files = set(state.get("changed_files", []))
    harness_report = state.get("harness_report", {})
    injection_warnings = list(state.get("injection_warnings") or [])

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
            raw_status
            if raw_status in ("passed", "failed", "no_tests_found", "sandbox_env_error")
            else "unknown"
        )
        if pytest_result.get("summary"):
            verdict["test_battery_summary"] = str(pytest_result["summary"])

    errors: list[str] = []
    valid_line_ranges = state.get("valid_line_ranges") or {}
    raw_findings = [
        finding
        for finding in (verdict.get("findings") or [])
        if not (isinstance(finding, dict) and _is_skipped_hexagonal_noise(finding, harness_report))
    ]
    if injection_warnings:
        pi_title = "Prompt injection pattern detected in PR diff"
        has_pi = any(
            isinstance(f, dict)
            and f.get("file_path") == "<repository>"
            and str(f.get("title", "")).lower() == pi_title.lower()
            for f in raw_findings
        )
        if not has_pi:
            raw_findings.append(
                {
                    "severity": "HIGH",
                    "domain": "security",
                    "file_path": "<repository>",
                    "line": None,
                    "title": pi_title,
                    "evidence": "; ".join(str(w) for w in injection_warnings)[:300],
                    "recommendation": (
                        "Remove prompt-injection text and require human security review."
                    ),
                }
            )

    max_retries = int(state.get("max_validation_retries", 2))
    attempts = int(state.get("validation_attempts", 0))

    for finding in raw_findings:
        if not isinstance(finding, dict):
            continue
        file_path = str(finding.get("file_path", ""))
        if not _is_valid_citation(file_path, changed_files, worktree_root):
            errors.append(
                f"Invalid cited file_path '{file_path}': not present in changed_files or worktree."
            )
            continue
        swap_err, other_path = _verify_or_reanchor_citation(
            finding,
            changed_files,
            worktree_root,
            valid_line_ranges,
        )
        if swap_err and other_path:
            if attempts <= max_retries:
                errors.append(swap_err)
            else:
                finding["file_path"] = other_path
                file_path = other_path
        line_val = finding.get("line")
        if isinstance(line_val, int) and file_path in valid_line_ranges:
            ranges = valid_line_ranges[file_path]
            if ranges and not any(start - 3 <= line_val <= end + 3 for start, end in ranges):
                finding["line"] = None

    raw_findings = _merge_harness_findings(
        raw_findings,
        harness_report,
        changed_files,
        worktree_root,
    )
    raw_findings = _deduplicate_findings(raw_findings)
    verdict["findings"] = raw_findings

    blocking = (
        bool(harness_report.get("has_blocking_failures"))
        or (isinstance(pytest_result, dict) and pytest_result.get("status") == "failed")
        or bool(injection_warnings)
    )
    if injection_warnings and verdict.get("verdict") != "REQUEST_CHANGES":
        verdict["verdict"] = "REQUEST_CHANGES"
        pi_note = (
            "[Prompt-Injection Gate] Verdict forced to REQUEST_CHANGES because "
            "prompt-injection patterns were detected in the PR diff. "
        )
        existing_summary = str(verdict.get("summary", ""))
        if not existing_summary.startswith("[Prompt-Injection Gate]"):
            verdict["summary"] = f"{pi_note}{existing_summary}".strip()

    if blocking and verdict.get("verdict") == "APPROVE":
        errors.append(
            "Hard Harness Override: cannot APPROVE while deterministic tests or "
            "CRITICAL/HIGH security checks fail."
        )
    elif (
        not blocking
        and isinstance(pytest_result, dict)
        and pytest_result.get("status") == "sandbox_env_error"
        and verdict.get("verdict") == "APPROVE"
    ):
        verdict["verdict"] = "COMMENT"
        sandbox_notice = (
            "[Sandbox Notice] Verdict capped at COMMENT because Docker sandbox "
            "missed project dependencies; configure .pr-analyser.yml. "
        )
        existing_summary = str(verdict.get("summary", ""))
        if not existing_summary.startswith("[Sandbox Notice]"):
            verdict["summary"] = f"{sandbox_notice}{existing_summary}".strip()

    if errors and attempts <= max_retries:
        retry_out: dict[str, Any] = {
            "judge_verdict": verdict,
            "validation_errors": errors,
        }
        if injection_warnings:
            retry_out["pr_meta"] = {
                **state.get("pr_meta", {}),
                "prompt_injection_escalated": True,
            }
        return retry_out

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

    final_out: dict[str, Any] = {
        "judge_verdict": verdict,
        "validation_errors": [],
    }
    if injection_warnings:
        final_out["pr_meta"] = {
            **state.get("pr_meta", {}),
            "prompt_injection_escalated": True,
        }
    return final_out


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
            elif (
                not blocking
                and isinstance(pytest_result, dict)
                and pytest_result.get("status") == "sandbox_env_error"
                and override == "APPROVE"
            ):
                judge_verdict["verdict"] = "COMMENT"
                decision_copy["sandbox_cap_override"] = True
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
