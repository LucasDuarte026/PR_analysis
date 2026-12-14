"""Sticky Markdown PR comment renderer with test-battery box and Zero-PII telemetry."""

from __future__ import annotations

from typing import Any

from pr_analyser.security.pii_redactor import redact_pii_and_secrets

STICKY_COMMENT_MARKER = "<!-- pr-analyser-sticky-comment -->"

_VERDICT_BADGE_MAP: dict[str, str] = {
    "APPROVE": "✅ APPROVED",
    "REQUEST_CHANGES": "❌ CHANGES REQUESTED",
    "COMMENT": "💬 REVIEW COMMENT",
}

_SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

_HARNESS_CHECK_LABELS: tuple[tuple[str, str], ...] = (
    ("semgrep_result", "Semgrep SAST"),
    ("secrets_result", "TruffleHog Secrets"),
    ("skills_result", "SkillSpector"),
    ("architecture_checks", "AST Hexagonal Architecture"),
)

_SPECIALIST_LABELS: tuple[tuple[str, str], ...] = (
    ("security", "Security & LGPD"),
    ("architecture", "Hexagonal Architecture"),
    ("testing", "Tests & CI"),
)

_REDACTION_KEYS: tuple[str, ...] = ("email", "cpf", "secret", "url_credentials")


def _escape_table_cell(value: Any) -> str:
    return " ".join(str(value or "").splitlines()).replace("|", "\\|").strip()


def _aggregate_redactions(
    redaction_summary: dict[str, int],
    telemetry_events: list[dict[str, Any]],
) -> dict[str, int]:
    aggregated: dict[str, int] = {key: 0 for key in _REDACTION_KEYS}
    for key, val in redaction_summary.items():
        aggregated[key] = max(aggregated.get(key, 0), int(val))
    for ev in telemetry_events:
        if not isinstance(ev, dict):
            continue
        ev_counts = ev.get("redaction_counts")
        if not isinstance(ev_counts, dict):
            continue
        for key, val in ev_counts.items():
            aggregated[key] = max(aggregated.get(key, 0), int(val))
    return aggregated


def render_sticky_pr_comment(
    pr_meta: dict[str, Any],
    judge_verdict: dict[str, Any],
    harness_report: dict[str, Any],
    telemetry_events: list[dict[str, Any]] | None = None,
    redaction_summary: dict[str, int] | None = None,
    human_decision: dict[str, Any] | None = None,
    thread_id: str | None = None,
) -> str:
    """Render a sticky Markdown PR comment with CI test-battery box and LGPD audit."""
    events = list(telemetry_events or [])
    redactions = _aggregate_redactions(dict(redaction_summary or {}), events)
    decision = dict(human_decision or {})

    pr_number = pr_meta.get("pr_number", "N/A")
    pr_title = str(pr_meta.get("title") or "Pull Request Review")

    verdict_code = str(judge_verdict.get("verdict") or "COMMENT")
    verdict_badge = _VERDICT_BADGE_MAP.get(verdict_code, f"💬 {verdict_code}")

    pytest_raw = harness_report.get("pytest_result")
    pytest_dict = pytest_raw if isinstance(pytest_raw, dict) else {}
    test_status = str(
        pytest_dict.get("status")
        or judge_verdict.get("test_battery_status")
        or "unknown"
    )
    test_summary = (
        str(pytest_dict.get("summary") or "")
        or str(judge_verdict.get("test_battery_summary") or "")
        or "No test summary available."
    )

    lines: list[str] = [
        STICKY_COMMENT_MARKER,
        f"# PR_analyser Review — PR #{pr_number}: {pr_title}",
        "",
        f"**Verdict:** {verdict_badge} (`{verdict_code}`)",
        "",
        str(judge_verdict.get("summary") or "No review summary available."),
        "",
        "## GitHub Actions & Test Battery Status",
        "",
        "| Check | Status | Summary |",
        "| :--- | :--- | :--- |",
        (
            f"| **Test Battery (`pytest` / JUnit)** | `{test_status}` | "
            f"{_escape_table_cell(test_summary)} |"
        ),
    ]

    lint_raw = harness_report.get("lint_result")
    if isinstance(lint_raw, dict):
        lint_status = str(lint_raw.get("status") or "unknown")
        lint_summary = _escape_table_cell(lint_raw.get("summary") or "")
        lines.append(f"| **Ruff Static Lint** | `{lint_status}` | {lint_summary} |")

    for check_key, label in _HARNESS_CHECK_LABELS:
        check = harness_report.get(check_key)
        if isinstance(check, dict):
            check_status = str(check.get("status") or "unknown")
            check_summary = _escape_table_cell(check.get("summary") or "")
        else:
            check_status = "skipped"
            check_summary = "Not executed."
        lines.append(f"| **{label}** | `{check_status}` | {check_summary} |")

    governance_warnings = harness_report.get("governance_warnings")
    if isinstance(governance_warnings, list) and governance_warnings:
        lines.append("")
        lines.append("**Governance Warnings:**")
        for warning in governance_warnings:
            lines.append(f"- {warning}")

    raw_findings = [
        item for item in (judge_verdict.get("findings") or []) if isinstance(item, dict)
    ]
    sorted_findings = sorted(
        raw_findings,
        key=lambda item: (
            _SEVERITY_ORDER.get(str(item.get("severity", "INFO")).upper(), 99),
            str(item.get("domain", "")),
            str(item.get("file_path", "")),
            int(item["line"]) if isinstance(item.get("line"), int) else 0,
        ),
    )

    lines.extend(["", "## Prioritized Findings"])
    if sorted_findings:
        lines.extend(
            [
                "",
                "| Severity | Domain | File:Line | Issue & Recommendation |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for item in sorted_findings:
            sev = str(item.get("severity", "INFO")).upper()
            dom = _escape_table_cell(item.get("domain", ""))
            fpath = str(item.get("file_path") or "<repository>")
            line_no = item.get("line")
            location = f"`{fpath}:{line_no}`" if line_no is not None else f"`{fpath}`"
            title = _escape_table_cell(item.get("title", ""))
            rec = _escape_table_cell(item.get("recommendation", ""))
            if title and rec:
                issue_rec = f"**{title}** — {rec}"
            elif title:
                issue_rec = f"**{title}**"
            else:
                issue_rec = rec
            lines.append(f"| `{sev}` | {dom} | {location} | {issue_rec} |")
    else:
        lines.extend(["", "Zero findings reported across all domains."])

    specialist_summaries = judge_verdict.get("specialist_summaries")
    summaries_map = specialist_summaries if isinstance(specialist_summaries, dict) else {}
    lines.extend(["", "## Specialist Summaries", ""])
    rendered_domains: set[str] = set()
    for domain_key, label in _SPECIALIST_LABELS:
        rendered_domains.add(domain_key)
        summary_text = str(summaries_map.get(domain_key) or "No specialist summary recorded.")
        lines.append(f"- **{label} (`{domain_key}`):** {summary_text}")
    for extra_key, extra_val in summaries_map.items():
        if extra_key not in rendered_domains:
            lines.append(f"- **{extra_key}:** {extra_val}")

    total_latency = sum(
        float(ev.get("latency_ms", 0.0)) for ev in events if isinstance(ev, dict)
    )
    total_prompt_tokens = sum(
        int(ev.get("prompt_tokens", 0)) for ev in events if isinstance(ev, dict)
    )
    total_completion_tokens = sum(
        int(ev.get("completion_tokens", 0)) for ev in events if isinstance(ev, dict)
    )
    models_used = sorted(
        {
            str(ev.get("model_used"))
            for ev in events
            if isinstance(ev, dict) and ev.get("model_used")
        }
    )

    human_action = str(decision.get("action") or "auto_approved")
    reviewer = decision.get("reviewer")
    human_status_text = (
        f"human_decision={human_action} (reviewer: {reviewer})"
        if reviewer
        else f"human_decision={human_action}"
    )
    resolved_thread_id = thread_id or str(pr_meta.get("thread_id") or "N/A")
    total_redacted = sum(redactions.values())

    lines.extend(
        [
            "",
            "## Telemetry & LGPD Audit",
            "",
            f"- **Models Used:** `{', '.join(models_used) or 'none'}`",
            f"- **Total Latency:** `{total_latency:.1f} ms`",
            (
                f"- **Tokens (Prompt / Completion):** "
                f"`{total_prompt_tokens}` / `{total_completion_tokens}`"
            ),
            f"- **Thread ID:** `{resolved_thread_id}`",
            f"- **Human Decision:** `{human_status_text}`",
            (
                f"- **Zero-PII Redactions (`total={total_redacted}`):** "
                f"email=`{redactions['email']}`, "
                f"cpf=`{redactions['cpf']}`, "
                f"secret=`{redactions['secret']}`, "
                f"url_credentials=`{redactions['url_credentials']}`"
            ),
        ]
    )

    rendered = "\n".join(lines)
    return redact_pii_and_secrets(rendered).redacted_text
