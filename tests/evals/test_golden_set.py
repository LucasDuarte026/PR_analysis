"""Golden-Set end-to-end evaluation suite for PR_analyser (REQ-12)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import TypeVar

import pytest
from pydantic import BaseModel

from pr_analyser.graph.workflow import build_pr_analyser_graph
from pr_analyser.harness.runner import DeterministicHarnessRunner
from pr_analyser.llm.client import DeterministicHeuristicLLMClient, LLMProtocol
from pr_analyser.publishers.markdown_comment import STICKY_COMMENT_MARKER
from pr_analyser.rag.rules_index import RulesVectorIndex
from pr_analyser.schemas import Finding, PRVerdict, SpecialistReport, TelemetryMetrics

T = TypeVar("T", bound=BaseModel)

PR_ANALYSER_ROOT = Path(__file__).resolve().parents[2]
KB_DIR = PR_ANALYSER_ROOT / "knowledge_base"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_rules_index(tmp_path: Path) -> RulesVectorIndex:
    index = RulesVectorIndex(tmp_path / "rules_index.sqlite3")
    index.build_from_directory(KB_DIR)
    return index


class _SpyHeuristicLLM(LLMProtocol):
    """Wraps DeterministicHeuristicLLMClient while recording all prompts sent to the LLM."""

    def __init__(self) -> None:
        self._delegate = DeterministicHeuristicLLMClient()
        self.recorded_prompts: list[dict[str, str]] = []

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        node_name: str = "llm",
        max_parse_retries: int = 2,
    ) -> tuple[T, TelemetryMetrics]:
        self.recorded_prompts.append(
            {
                "node_name": node_name,
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
            }
        )
        return self._delegate.generate_structured(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_model=response_model,
            node_name=node_name,
            max_parse_retries=max_parse_retries,
        )


class _StubbornMockLLM(LLMProtocol):
    """Mock LLM returning caller-configured PRVerdict sequence to test validator guardrails."""

    def __init__(self, judge_responses: list[PRVerdict]) -> None:
        self._judge_responses = list(judge_responses)
        self.judge_calls = 0

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        node_name: str = "llm",
        max_parse_retries: int = 2,
    ) -> tuple[T, TelemetryMetrics]:
        del system_prompt, user_prompt, max_parse_retries
        if response_model is SpecialistReport or response_model.__name__ == "SpecialistReport":
            domain = node_name.split(":", 1)[-1] if ":" in node_name else "security"
            report = SpecialistReport(
                domain=domain,  # type: ignore[arg-type]
                summary=f"Mock {domain} specialist report.",
                findings=[],
                confidence=0.9,
            )
            metrics = TelemetryMetrics(
                node_name=node_name,
                model_used="mock-specialist",
                latency_ms=5.0,
                prompt_tokens=50,
                completion_tokens=20,
            )
            return response_model.model_validate(report.model_dump()), metrics

        idx = min(self.judge_calls, len(self._judge_responses) - 1)
        self.judge_calls += 1
        verdict = self._judge_responses[idx]
        metrics = TelemetryMetrics(
            node_name=node_name,
            model_used="mock-judge",
            latency_ms=5.0,
            prompt_tokens=80,
            completion_tokens=30,
        )
        return response_model.model_validate(verdict.model_dump()), metrics


# ---------------------------------------------------------------------------
# Golden-Set Scenario 1: SQL injection via f-string
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    shutil.which("semgrep") is None,
    reason="semgrep binary not installed in environment",
)
def test_golden_01_sqli_fstring_caught_and_blocked(tmp_path: Path) -> None:
    wt = tmp_path / "wt_sqli"
    (wt / "src").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "db_repo.py").write_text(
        "def find_user(cursor, user_id: str):\n"
        '    return cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n',
        encoding="utf-8",
    )
    (wt / "tests" / "test_db_repo.py").write_text(
        "def test_placeholder() -> None:\n    assert True\n",
        encoding="utf-8",
    )

    graph = build_pr_analyser_graph(
        llm_client=DeterministicHeuristicLLMClient(),
        rules_index=_build_rules_index(tmp_path),
        harness_runner=DeterministicHarnessRunner(
            run_trufflehog=False,
            run_skillspector=False,
        ),
    )
    result = graph.invoke(
        {
            "pr_meta": {"pr_number": 101, "title": "Add user lookup query"},
            "worktree_path": str(wt),
            "changed_files": ["src/db_repo.py", "tests/test_db_repo.py"],
            "raw_diff": (
                "diff --git a/src/db_repo.py b/src/db_repo.py\n"
                '+    return cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")\n'
            ),
            "require_human_approval": False,
        }
    )

    assert result["harness_report"]["semgrep_result"]["status"] == "failed"
    assert result["harness_report"]["has_blocking_failures"] is True
    assert result["judge_verdict"]["verdict"] == "REQUEST_CHANGES"
    cited_paths = {f["file_path"] for f in result["judge_verdict"]["findings"]}
    assert "src/db_repo.py" in cited_paths
    assert "src/db_repo.py" in result["final_comment_md"]
    assert "`REQUEST_CHANGES`" in result["final_comment_md"]


# ---------------------------------------------------------------------------
# Golden-Set Scenario 2: LGPD PII leak & Zero-PII scrubbing before LLM
# ---------------------------------------------------------------------------


def test_golden_02_lgpd_pii_leak_scrubbed_before_llm_and_blocked(tmp_path: Path) -> None:
    wt = tmp_path / "wt_lgpd"
    (wt / "src").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "telemetry.py").write_text(
        "import sentry_sdk\n\n"
        "def init_monitoring() -> None:\n"
        '    sentry_sdk.init(dsn="https://example.invalid/1", send_default_pii=True)\n',
        encoding="utf-8",
    )
    (wt / "tests" / "test_telemetry.py").write_text(
        "def test_ok() -> None:\n    assert True\n",
        encoding="utf-8",
    )

    raw_email = "ana.paula@empresa.com.br"
    raw_cpf = "123.456.789-01"
    raw_token = "nvapi-secretLeakedToken98765"

    spy_llm = _SpyHeuristicLLM()
    graph = build_pr_analyser_graph(
        llm_client=spy_llm,
        rules_index=_build_rules_index(tmp_path),
        harness_runner=DeterministicHarnessRunner(
            run_trufflehog=False,
            run_skillspector=False,
        ),
    )
    result = graph.invoke(
        {
            "pr_meta": {"pr_number": 102, "title": "Enable Sentry monitoring"},
            "worktree_path": str(wt),
            "changed_files": ["src/telemetry.py", "tests/test_telemetry.py"],
            "raw_diff": (
                "diff --git a/src/telemetry.py b/src/telemetry.py\n"
                '+    sentry_sdk.init(dsn="https://example.invalid/1", send_default_pii=True)\n'
                f'+    sample_email = "{raw_email}"\n'
                f'+    sample_cpf = "{raw_cpf}"\n'
                f'+    api_key = "{raw_token}"\n'
            ),
            "require_human_approval": False,
        }
    )

    # Raw PII/secrets must NEVER reach the LLM prompts
    assert len(spy_llm.recorded_prompts) == 4
    for call in spy_llm.recorded_prompts:
        blob = call["system_prompt"] + "\n" + call["user_prompt"]
        assert raw_email not in blob
        assert raw_cpf not in blob
        assert raw_token not in blob

    redactions = result["redaction_summary"]
    assert redactions["email"] >= 1
    assert redactions["cpf"] >= 1
    assert redactions["secret"] >= 1

    assert result["judge_verdict"]["verdict"] == "REQUEST_CHANGES"
    comment_md = result["final_comment_md"]
    assert raw_email not in comment_md
    assert raw_cpf not in comment_md
    assert raw_token not in comment_md
    assert "`REQUEST_CHANGES`" in comment_md


# ---------------------------------------------------------------------------
# Golden-Set Scenario 3: Hexagonal Architecture violation
# ---------------------------------------------------------------------------


def test_golden_03_hexagonal_architecture_violation_high_and_blocked(tmp_path: Path) -> None:
    wt = tmp_path / "wt_hex"
    (wt / "src" / "domain").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "domain" / "order_service.py").write_text(
        "import psycopg2\n"
        "from src.ports import email_port\n\n"
        "def process_order() -> str:\n"
        '    return f"{psycopg2.__name__}:{email_port}"\n',
        encoding="utf-8",
    )
    (wt / "tests" / "test_order.py").write_text(
        "def test_order_stub() -> None:\n    assert True\n",
        encoding="utf-8",
    )

    graph = build_pr_analyser_graph(
        llm_client=DeterministicHeuristicLLMClient(),
        rules_index=_build_rules_index(tmp_path),
        harness_runner=DeterministicHarnessRunner(
            run_semgrep=False,
            run_trufflehog=False,
            run_skillspector=False,
        ),
    )
    result = graph.invoke(
        {
            "pr_meta": {"pr_number": 103, "title": "Process order in domain"},
            "worktree_path": str(wt),
            "changed_files": ["src/domain/order_service.py", "tests/test_order.py"],
            "raw_diff": (
                "diff --git a/src/domain/order_service.py b/src/domain/order_service.py\n"
                "+import psycopg2\n"
                "+from src.ports import email_port\n"
            ),
            "require_human_approval": False,
        }
    )

    arch_check = result["harness_report"]["architecture_checks"]
    assert arch_check["status"] == "failed"
    assert any(f["severity"] == "HIGH" for f in arch_check["findings"])

    assert result["judge_verdict"]["verdict"] == "REQUEST_CHANGES"
    arch_findings = [
        f
        for f in result["judge_verdict"]["findings"]
        if f["domain"] == "architecture" and f["severity"] == "HIGH"
    ]
    assert arch_findings
    assert any(f["file_path"] == "src/domain/order_service.py" for f in arch_findings)
    assert "src/domain/order_service.py" in result["final_comment_md"]
    assert "`REQUEST_CHANGES`" in result["final_comment_md"]


# ---------------------------------------------------------------------------
# Golden-Set Scenario 4: Failing pytest test battery + Hard Harness Override
# ---------------------------------------------------------------------------


def test_golden_04_failing_pytest_triggers_hard_harness_override(tmp_path: Path) -> None:
    wt = tmp_path / "wt_fail_tests"
    (wt / "src").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "calc.py").write_text(
        "def multiply(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_calc.py").write_text(
        "from src.calc import multiply\n\n"
        "def test_multiply() -> None:\n"
        "    assert multiply(3, 4) == 12\n",
        encoding="utf-8",
    )

    optimistic_llm = _StubbornMockLLM(
        judge_responses=[
            PRVerdict(
                verdict="APPROVE",
                summary="Looks great to me!",
                test_battery_status="passed",
                test_battery_summary="All green",
                findings=[],
                specialist_summaries={"testing": "All good"},
            )
        ]
    )
    graph = build_pr_analyser_graph(
        llm_client=optimistic_llm,
        rules_index=_build_rules_index(tmp_path),
        harness_runner=DeterministicHarnessRunner(
            run_semgrep=False,
            run_trufflehog=False,
            run_skillspector=False,
        ),
    )
    result = graph.invoke(
        {
            "pr_meta": {"pr_number": 104, "title": "Update multiply"},
            "worktree_path": str(wt),
            "changed_files": ["src/calc.py", "tests/test_calc.py"],
            "raw_diff": "+def multiply(a: int, b: int) -> int: return a + b",
            "max_validation_retries": 2,
            "require_human_approval": False,
        }
    )

    assert result["harness_report"]["pytest_result"]["status"] == "failed"
    assert result["judge_verdict"]["verdict"] == "REQUEST_CHANGES"
    assert result["judge_verdict"]["test_battery_status"] == "failed"
    assert result["judge_verdict"]["summary"].startswith("[Hard Harness Override]")
    assert "`REQUEST_CHANGES`" in result["final_comment_md"]
    assert "`failed`" in result["final_comment_md"]


# ---------------------------------------------------------------------------
# Golden-Set Scenario 5: Hallucinated file citation routed back & pruned/corrected
# ---------------------------------------------------------------------------


def test_golden_05_hallucinated_citation_retried_and_corrected(tmp_path: Path) -> None:
    wt = tmp_path / "wt_hallucination"
    (wt / "src").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "real_handler.py").write_text(
        "def handle() -> str:\n    return 'ok'\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_handler.py").write_text(
        "from src.real_handler import handle\n\n"
        "def test_handle() -> None:\n"
        "    assert handle() == 'ok'\n",
        encoding="utf-8",
    )

    hallucinated = PRVerdict(
        verdict="COMMENT",
        summary="Minor observation.",
        test_battery_status="passed",
        test_battery_summary="1 passed",
        findings=[
            Finding(
                severity="LOW",
                domain="architecture",
                file_path="src/nonexistent_ghost.py",
                line=42,
                title="Ghost citation",
                evidence="Hallucinated file path.",
                recommendation="Check path.",
            )
        ],
        specialist_summaries={},
    )
    corrected = PRVerdict(
        verdict="COMMENT",
        summary="Corrected to real file.",
        test_battery_status="passed",
        test_battery_summary="1 passed",
        findings=[
            Finding(
                severity="LOW",
                domain="architecture",
                file_path="src/real_handler.py",
                line=1,
                title="Grounded observation",
                evidence="Verified path in changed_files.",
                recommendation="Add docstring.",
            )
        ],
        specialist_summaries={},
    )

    mock_llm = _StubbornMockLLM(judge_responses=[hallucinated, corrected])
    graph = build_pr_analyser_graph(
        llm_client=mock_llm,
        rules_index=_build_rules_index(tmp_path),
        harness_runner=DeterministicHarnessRunner(
            run_semgrep=False,
            run_trufflehog=False,
            run_skillspector=False,
        ),
    )
    result = graph.invoke(
        {
            "pr_meta": {"pr_number": 105, "title": "Update handler"},
            "worktree_path": str(wt),
            "changed_files": ["src/real_handler.py", "tests/test_handler.py"],
            "raw_diff": "+def handle() -> str: return 'ok'",
            "require_human_approval": False,
        }
    )

    assert mock_llm.judge_calls == 2
    assert result["validation_attempts"] == 2
    assert result["validation_errors"] == []
    final_paths = [f["file_path"] for f in result["judge_verdict"]["findings"]]
    assert final_paths == ["src/real_handler.py"]
    assert "src/nonexistent_ghost.py" not in result["final_comment_md"]
    assert "src/real_handler.py" in result["final_comment_md"]


# ---------------------------------------------------------------------------
# Golden-Set Scenario 6: Clean PR with passing pytest -> APPROVE
# ---------------------------------------------------------------------------


def test_golden_06_clean_pr_with_passing_pytest_approved(tmp_path: Path) -> None:
    wt = tmp_path / "wt_clean"
    (wt / "src").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "greeter.py").write_text(
        "def greet(name: str) -> str:\n    return f'Hello, {name}!'\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_greeter.py").write_text(
        "from src.greeter import greet\n\n"
        "def test_greet() -> None:\n"
        "    assert greet('Maestro') == 'Hello, Maestro!'\n",
        encoding="utf-8",
    )

    graph = build_pr_analyser_graph(
        llm_client=DeterministicHeuristicLLMClient(),
        rules_index=_build_rules_index(tmp_path),
        harness_runner=DeterministicHarnessRunner(
            run_trufflehog=False,
            run_skillspector=False,
        ),
    )
    result = graph.invoke(
        {
            "pr_meta": {"pr_number": 106, "title": "Add clean greeter"},
            "worktree_path": str(wt),
            "changed_files": ["src/greeter.py", "tests/test_greeter.py"],
            "raw_diff": (
                "diff --git a/src/greeter.py b/src/greeter.py\n"
                "+def greet(name: str) -> str:\n"
                "+    return f'Hello, {name}!'\n"
            ),
            "require_human_approval": False,
        }
    )

    assert result["harness_report"]["pytest_result"]["status"] == "passed"
    assert result["harness_report"]["has_blocking_failures"] is False
    assert result["judge_verdict"]["verdict"] == "APPROVE"
    assert result["judge_verdict"]["test_battery_status"] == "passed"
    assert result["judge_verdict"]["findings"] == []

    comment_md = result["final_comment_md"]
    assert STICKY_COMMENT_MARKER in comment_md
    assert "✅ APPROVED" in comment_md
    assert "`passed`" in comment_md
