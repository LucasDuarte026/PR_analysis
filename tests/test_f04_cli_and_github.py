"""Independent QA & Spec Compliance tests for Stage F04 (REQ-10, REQ-11, CLI & GitHub CI)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from pr_analyser import cli
from pr_analyser.publishers.github_poster import GitHubCommentPoster
from pr_analyser.publishers.markdown_comment import (
    STICKY_COMMENT_MARKER,
    render_sticky_pr_comment,
)

PR_ANALYSER_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_YML = PR_ANALYSER_ROOT / ".github" / "workflows" / "pr_analyser.yml"
TEMPLATE_YML = PR_ANALYSER_ROOT / "templates" / "message_integration_pr_analyser.yml"
KB_DIR = PR_ANALYSER_ROOT / "knowledge_base"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        return self._payload


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout


def _create_synthetic_pr_repo(tmp_path: Path) -> Path:
    """Create a synthetic Git repo with 2 merged PRs (#1 passing, #2 failing test)."""
    repo = tmp_path / "synthetic_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "QA Tester")
    _git(repo, "config", "user.email", "qa@example.com")

    (repo / "README.md").write_text("# Synthetic Repo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "chore: initial commit")

    # PR #1: Clean module + passing test
    _git(repo, "checkout", "-b", "feat/pr-1")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "math_ops.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_math_ops.py").write_text(
        "from src.math_ops import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    _git(repo, "add", "src/math_ops.py", "tests/test_math_ops.py")
    _git(repo, "commit", "-m", "feat: add math_ops with tests")
    _git(repo, "checkout", "main")
    _git(repo, "merge", "--no-ff", "feat/pr-1", "-m", "Merge pull request #1 from feat/pr-1")

    # PR #2: Failing test
    _git(repo, "checkout", "-b", "fix/pr-2")
    (repo / "src" / "math_ops.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    _git(repo, "add", "src/math_ops.py")
    _git(repo, "commit", "-m", "fix: introduce regression in add")
    _git(repo, "checkout", "main")
    _git(repo, "merge", "--no-ff", "fix/pr-2", "-m", "Merge pull request #2 from fix/pr-2")

    return repo


# ---------------------------------------------------------------------------
# 1. render_sticky_pr_comment (REQ-10 & Defense-in-Depth Zero-PII)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("verdict_code", "expected_badge", "test_status"),
    [
        ("APPROVE", "✅ APPROVED", "passed"),
        ("REQUEST_CHANGES", "❌ CHANGES REQUESTED", "failed"),
        ("COMMENT", "💬 REVIEW COMMENT", "no_tests_found"),
    ],
)
def test_render_sticky_pr_comment_badges_and_test_battery_statuses(
    verdict_code: str,
    expected_badge: str,
    test_status: str,
) -> None:
    md = render_sticky_pr_comment(
        pr_meta={"pr_number": 42, "title": "Update core pipeline"},
        judge_verdict={
            "verdict": verdict_code,
            "summary": "Review summary text.",
            "test_battery_status": test_status,
            "test_battery_summary": f"Battery status: {test_status}",
            "findings": [],
            "specialist_summaries": {
                "security": "No security leaks.",
                "architecture": "Hexagonal boundaries respected.",
                "testing": "Coverage checked.",
            },
        },
        harness_report={
            "pytest_result": {"status": test_status, "summary": f"pytest={test_status}"},
            "semgrep_result": {"status": "passed", "summary": "0 findings"},
            "secrets_result": {"status": "passed", "summary": "0 secrets"},
            "skills_result": {"status": "skipped", "summary": "No skills"},
            "architecture_checks": {"status": "passed", "summary": "0 violations"},
            "governance_warnings": ["Check docs coverage."],
        },
        telemetry_events=[
            {
                "node_name": "specialist:security",
                "model_used": "model-a",
                "latency_ms": 100.5,
                "prompt_tokens": 300,
                "completion_tokens": 50,
                "redaction_counts": {"email": 1, "cpf": 0, "secret": 0, "url_credentials": 0},
            },
            {
                "node_name": "judge",
                "model_used": "model-b",
                "latency_ms": 200.5,
                "prompt_tokens": 500,
                "completion_tokens": 120,
                "redaction_counts": {"email": 1, "cpf": 2, "secret": 1, "url_credentials": 0},
            },
        ],
        redaction_summary={"email": 1, "cpf": 1, "secret": 0, "url_credentials": 1},
        human_decision={"action": "approve", "reviewer": "StaffEng"},
        thread_id="pr-42-thread",
    )

    assert md.startswith(STICKY_COMMENT_MARKER)
    assert "# PR_analyser Review — PR #42: Update core pipeline" in md
    assert f"**Verdict:** {expected_badge} (`{verdict_code}`)" in md
    assert "## GitHub Actions & Test Battery Status" in md
    assert f"| **Test Battery (`pytest` / JUnit)** | `{test_status}` |" in md
    assert "| **Semgrep SAST** | `passed` | 0 findings |" in md
    assert "| **TruffleHog Secrets** | `passed` | 0 secrets |" in md
    assert "| **SkillSpector** | `skipped` | No skills |" in md
    assert "| **AST Hexagonal Architecture** | `passed` | 0 violations |" in md
    assert "**Governance Warnings:**" in md
    assert "- Check docs coverage." in md
    assert "## Prioritized Findings" in md
    assert "Zero findings reported across all domains." in md
    assert "## Specialist Summaries" in md
    assert "- **Security & LGPD (`security`):** No security leaks." in md
    assert "- **Hexagonal Architecture (`architecture`):** Hexagonal boundaries respected." in md
    assert "- **Tests & CI (`testing`):** Coverage checked." in md
    assert "## Telemetry & LGPD Audit" in md
    assert "`model-a, model-b`" in md
    assert "`301.0 ms`" in md
    assert "`800` / `170`" in md
    assert "`pr-42-thread`" in md
    assert "`human_decision=approve (reviewer: StaffEng)`" in md
    assert "total=5" in md
    assert "email=`1`, cpf=`2`, secret=`1`, url_credentials=`1`" in md


def test_render_sticky_pr_comment_sorts_findings_by_severity_and_scrubs_pii() -> None:
    leaked_email = "leaked.user@empresa.com.br"
    leaked_cpf = "123.456.789-01"
    leaked_token = "nvapi-SecretLeakToken123456"
    leaked_dsn = "postgresql://admin:s3cr3tPass@db.internal:5432/prod"

    md = render_sticky_pr_comment(
        pr_meta={"pr_number": 9, "title": f"Fix {leaked_email}"},
        judge_verdict={
            "verdict": "REQUEST_CHANGES",
            "summary": f"Contact {leaked_email} and token {leaked_token}",
            "findings": [
                {
                    "severity": "LOW",
                    "domain": "testing",
                    "file_path": "tests/test_a.py",
                    "line": 10,
                    "title": "Low issue | pipe",
                    "recommendation": "Minor tweak",
                },
                {
                    "severity": "CRITICAL",
                    "domain": "security",
                    "file_path": "src/secrets.py",
                    "line": 3,
                    "title": f"Hardcoded {leaked_token}",
                    "recommendation": f"Remove {leaked_dsn}",
                },
                {
                    "severity": "INFO",
                    "domain": "architecture",
                    "file_path": "<repository>",
                    "line": None,
                    "title": "Info note",
                    "recommendation": "FYI",
                },
                {
                    "severity": "HIGH",
                    "domain": "security",
                    "file_path": "src/lgpd.py",
                    "line": 25,
                    "title": f"CPF {leaked_cpf} logged",
                    "recommendation": "Scrub CPF",
                },
                {
                    "severity": "MEDIUM",
                    "domain": "architecture",
                    "file_path": "src/ports.py",
                    "line": 8,
                    "title": "Medium coupling",
                    "recommendation": "Extract interface",
                },
            ],
            "specialist_summaries": {
                "security": f"Found {leaked_cpf}",
                "extra_domain": "Extra summary",
            },
        },
        harness_report={},
    )

    # Severity ordering check
    pos_critical = md.index("| `CRITICAL` |")
    pos_high = md.index("| `HIGH` |")
    pos_medium = md.index("| `MEDIUM` |")
    pos_low = md.index("| `LOW` |")
    pos_info = md.index("| `INFO` |")
    assert pos_critical < pos_high < pos_medium < pos_low < pos_info

    # Table pipe escaping check
    assert "Low issue \\| pipe" in md
    assert "- **extra_domain:** Extra summary" in md

    # Defense-in-depth Zero-PII scrubbing check
    assert leaked_email not in md
    assert leaked_cpf not in md
    assert leaked_token not in md
    assert "s3cr3tPass" not in md
    assert "[REDACTED_EMAIL]" in md
    assert "[REDACTED_CPF]" in md
    assert "[REDACTED_SECRET]" in md
    assert "[REDACTED_CREDENTIALS]" in md


# ---------------------------------------------------------------------------
# 2. GitHubCommentPoster.upsert_pr_comment (REQ-10)
# ---------------------------------------------------------------------------


def test_github_poster_dry_run_writes_file_without_http(tmp_path: Path) -> None:
    called = False

    def fail_if_called(*args: Any, **kwargs: Any) -> Any:
        nonlocal called
        called = True
        raise AssertionError("HTTP should not be called in dry-run mode")

    poster = GitHubCommentPoster(http_request=fail_if_called)
    out_file = tmp_path / "nested" / "comment.md"
    body = f"{STICKY_COMMENT_MARKER}\n# Review"
    result = poster.upsert_pr_comment(
        repo="owner/repo",
        pr_number=5,
        body=body,
        token=None,
        dry_run_path=out_file,
    )

    assert called is False
    assert result["action"] == "dry_run"
    assert result["pr_number"] == 5
    assert out_file.read_text(encoding="utf-8") == body


def test_github_poster_creates_comment_when_no_sticky_exists() -> None:
    calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def fake_http(method: str, url: str, **kwargs: Any) -> _FakeResponse:
        calls.append((method, url, kwargs.get("json")))
        if method == "GET":
            return _FakeResponse(
                200,
                [{"id": 101, "body": "Unrelated human comment without marker"}],
            )
        if method == "POST":
            return _FakeResponse(
                201,
                {"id": 202, "html_url": "https://github.com/org/repo/pull/7#issuecomment-202"},
            )
        raise AssertionError(f"Unexpected method: {method}")

    poster = GitHubCommentPoster(http_request=fake_http)
    body = f"{STICKY_COMMENT_MARKER}\nHello PR"
    res = poster.upsert_pr_comment(
        repo="org/repo",
        pr_number=7,
        body=body,
        token="ghp_testToken1234567890",
    )

    assert res == {
        "action": "created",
        "comment_id": 202,
        "html_url": "https://github.com/org/repo/pull/7#issuecomment-202",
    }
    assert [c[0] for c in calls] == ["GET", "POST"]
    assert calls[0][1] == "https://api.github.com/repos/org/repo/issues/7/comments?per_page=100"
    assert calls[1][1] == "https://api.github.com/repos/org/repo/issues/7/comments"
    assert calls[1][2] == {"body": body}


def test_github_poster_patches_existing_sticky_comment() -> None:
    calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def fake_http(method: str, url: str, **kwargs: Any) -> _FakeResponse:
        calls.append((method, url, kwargs.get("json")))
        if method == "GET":
            return _FakeResponse(
                200,
                [
                    {"id": 10, "body": "Other comment"},
                    {"id": 999, "body": f"{STICKY_COMMENT_MARKER}\nOld review"},
                ],
            )
        if method == "PATCH":
            return _FakeResponse(
                200,
                {"id": 999, "html_url": "https://github.com/org/repo/pull/7#issuecomment-999"},
            )
        raise AssertionError(f"Unexpected method: {method}")

    poster = GitHubCommentPoster(http_request=fake_http)
    new_body = f"{STICKY_COMMENT_MARKER}\nUpdated review"
    res = poster.upsert_pr_comment(
        repo="org/repo",
        pr_number=7,
        body=new_body,
        token="ghp_testToken1234567890",
    )

    assert res == {
        "action": "updated",
        "comment_id": 999,
        "html_url": "https://github.com/org/repo/pull/7#issuecomment-999",
    }
    assert [c[0] for c in calls] == ["GET", "PATCH"]
    assert calls[1][1] == "https://api.github.com/repos/org/repo/issues/comments/999"
    assert calls[1][2] == {"body": new_body}


@pytest.mark.parametrize(
    ("repo", "pr_number", "token"),
    [
        ("org/repo", 1, None),
        ("org/repo", 1, "   "),
        ("invalid_repo_slug", 1, "ghp_validToken123456"),
        ("org/repo/extra", 1, "ghp_validToken123456"),
        ("org/repo", 0, "ghp_validToken123456"),
        ("org/repo", -3, "ghp_validToken123456"),
    ],
)
def test_github_poster_validation_errors_never_leak_token(
    repo: str,
    pr_number: int,
    token: str | None,
) -> None:
    poster = GitHubCommentPoster(http_request=lambda *a, **kw: _FakeResponse(200, []))
    with pytest.raises(ValueError) as exc_info:
        poster.upsert_pr_comment(repo=repo, pr_number=pr_number, body="hi", token=token)
    if token and token.strip():
        assert token.strip() not in str(exc_info.value)


def test_github_poster_http_and_transport_errors_scrub_tokens() -> None:
    secret_token = "ghp_superSecretTokenLeakCheck999"

    def fail_transport(*args: Any, **kwargs: Any) -> Any:
        raise httpx.ConnectError(f"Connection error with {secret_token}")

    poster_transport = GitHubCommentPoster(http_request=fail_transport)
    with pytest.raises(RuntimeError) as exc_t:
        poster_transport.upsert_pr_comment(
            repo="org/repo",
            pr_number=1,
            body="test",
            token=secret_token,
        )
    assert secret_token not in str(exc_t.value)
    assert "[REDACTED_SECRET]" in str(exc_t.value)

    def fail_http(*args: Any, **kwargs: Any) -> _FakeResponse:
        return _FakeResponse(401, text=f"Unauthorized for {secret_token}")

    poster_http = GitHubCommentPoster(http_request=fail_http)
    with pytest.raises(RuntimeError) as exc_h:
        poster_http.upsert_pr_comment(
            repo="org/repo",
            pr_number=1,
            body="test",
            token=secret_token,
        )
    assert secret_token not in str(exc_h.value)
    assert "HTTP 401" in str(exc_h.value)


# ---------------------------------------------------------------------------
# 3. Dual-Mode CLI End-to-End (REQ-11)
# ---------------------------------------------------------------------------


def test_cli_replay_offline_on_synthetic_repo(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _create_synthetic_pr_repo(tmp_path)
    out_dir = tmp_path / "out_replay"
    db_path = tmp_path / "state" / "checkpoints.sqlite3"

    exit_code = cli.main(
        [
            "replay",
            "--repo",
            str(repo),
            "--start-pr",
            "1",
            "--end-pr",
            "2",
            "--out-dir",
            str(out_dir),
            "--db",
            str(db_path),
            "--kb-dir",
            str(KB_DIR),
            "--offline",
        ]
    )

    assert exit_code == 0
    stdout_payload = json.loads(capsys.readouterr().out)
    assert stdout_payload["total_prs"] == 2
    assert stdout_payload["offline"] is True
    assert [p["verdict"] for p in stdout_payload["prs"]] == ["APPROVE", "REQUEST_CHANGES"]
    assert [p["test_battery"] for p in stdout_payload["prs"]] == ["passed", "failed"]

    assert (out_dir / "pr_01_review.md").is_file()
    assert (out_dir / "pr_02_review.md").is_file()
    timeline_md = (out_dir / "message_integration_timeline.md").read_text(encoding="utf-8")
    assert "| #1 |" in timeline_md
    assert "| #2 |" in timeline_md
    assert "`APPROVE`" in timeline_md
    assert "`REQUEST_CHANGES`" in timeline_md
    assert (out_dir / "metrics_summary.json").is_file()
    assert db_path.is_file()


def test_cli_ci_comment_offline_and_fail_on_changes_requested(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _create_synthetic_pr_repo(tmp_path)

    # Clean PR #1 (HEAD~1..HEAD~0? No, main^1 is PR #1 merge, main^1^1..main^1 is PR #1)
    pr1_base = _git(repo, "rev-parse", "main^1^1").strip()
    pr1_head = _git(repo, "rev-parse", "main^1^2").strip()
    out_pass = tmp_path / "ci_pass" / "comment.md"

    code_pass = cli.main(
        [
            "ci-comment",
            "--repo",
            str(repo),
            "--base-ref",
            pr1_base,
            "--head-ref",
            pr1_head,
            "--pr-number",
            "1",
            "--out-file",
            str(out_pass),
            "--db",
            str(tmp_path / "ci_pass" / "cp.sqlite3"),
            "--kb-dir",
            str(KB_DIR),
            "--offline",
            "--fail-on-changes-requested",
        ]
    )
    assert code_pass == 0
    pass_summary = json.loads(capsys.readouterr().out)
    assert pass_summary["verdict"] == "APPROVE"
    pass_md = out_pass.read_text(encoding="utf-8")
    assert STICKY_COMMENT_MARKER in pass_md
    assert "`passed`" in pass_md

    # Failing PR #2 (main^1..main) with JUnit XML and --fail-on-changes-requested
    junit_xml = tmp_path / "junit_fail.xml"
    junit_xml.write_text(
        '<testsuite tests="2" failures="1" errors="0" skipped="0">'
        '<testcase name="test_add"><failure message="assert 2+3 == 5"/></testcase>'
        "</testsuite>",
        encoding="utf-8",
    )
    pr2_base = _git(repo, "rev-parse", "main^1").strip()
    pr2_head = _git(repo, "rev-parse", "main").strip()
    out_fail = tmp_path / "ci_fail" / "comment.md"

    code_fail = cli.main(
        [
            "ci-comment",
            "--repo",
            str(repo),
            "--base-ref",
            pr2_base,
            "--head-ref",
            pr2_head,
            "--pr-number",
            "2",
            "--junit-xml",
            str(junit_xml),
            "--out-file",
            str(out_fail),
            "--db",
            str(tmp_path / "ci_fail" / "cp.sqlite3"),
            "--kb-dir",
            str(KB_DIR),
            "--offline",
            "--fail-on-changes-requested",
        ]
    )
    assert code_fail == 1
    fail_summary = json.loads(capsys.readouterr().out)
    assert fail_summary["verdict"] == "REQUEST_CHANGES"
    fail_md = out_fail.read_text(encoding="utf-8")
    assert "`failed`" in fail_md
    assert "JUnit XML: 2 tests, 1 failures" in fail_md


def test_cli_ci_comment_post_uses_github_poster(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _create_synthetic_pr_repo(tmp_path)
    pr1_base = _git(repo, "rev-parse", "main^1^1").strip()
    pr1_head = _git(repo, "rev-parse", "main^1^2").strip()
    out_file = tmp_path / "ci_post" / "comment.md"

    posted_calls: list[dict[str, Any]] = []

    def fake_upsert(
        self: GitHubCommentPoster,
        repo: str,
        pr_number: int,
        body: str,
        token: str | None = None,
        dry_run_path: Path | None = None,
    ) -> dict[str, Any]:
        del self, dry_run_path
        posted_calls.append(
            {"repo": repo, "pr_number": pr_number, "body": body, "token": token}
        )
        return {"action": "created", "comment_id": 777, "html_url": "https://example.test/777"}

    monkeypatch.setattr(GitHubCommentPoster, "upsert_pr_comment", fake_upsert)
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_mockCiToken123456")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/synthetic")

    code = cli.main(
        [
            "ci-comment",
            "--repo",
            str(repo),
            "--base-ref",
            pr1_base,
            "--head-ref",
            pr1_head,
            "--pr-number",
            "1",
            "--out-file",
            str(out_file),
            "--db",
            str(tmp_path / "ci_post" / "cp.sqlite3"),
            "--kb-dir",
            str(KB_DIR),
            "--post",
            "--offline",
        ]
    )
    assert code == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["posted"]["action"] == "created"
    assert summary["posted"]["comment_id"] == 777
    assert len(posted_calls) == 1
    assert posted_calls[0]["repo"] == "owner/synthetic"
    assert STICKY_COMMENT_MARKER in posted_calls[0]["body"]


def test_cli_hitl_demo_and_inspect_thread(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repo = _create_synthetic_pr_repo(tmp_path)
    out_dir = tmp_path / "hitl_out"
    db_path = out_dir / "checkpoints.sqlite3"

    code = cli.main(
        [
            "hitl-demo",
            "--repo",
            str(repo),
            "--pr",
            "1",
            "--decision",
            "approve",
            "--out-dir",
            str(out_dir),
            "--db",
            str(db_path),
            "--kb-dir",
            str(KB_DIR),
            "--offline",
        ]
    )
    assert code == 0

    raw_stdout = capsys.readouterr().out.strip()
    first_line, rest = raw_stdout.split("\n", 1)
    paused_evt = json.loads(first_line)
    resumed_evt = json.loads(rest)

    assert paused_evt["event"] == "paused"
    assert paused_evt["interrupt"]
    assert resumed_evt["event"] == "resumed"
    thread_id = resumed_evt["thread_id"]
    assert resumed_evt["verdict"] == "APPROVE"
    assert resumed_evt["human_decision"]["reviewer"] == "CLI-HITL-Demo"
    assert (out_dir / "hitl_demo_pr_01.md").is_file()

    inspect_code = cli.main(
        [
            "inspect-thread",
            "--db",
            str(db_path),
            "--thread-id",
            thread_id,
        ]
    )
    assert inspect_code == 0
    inspect_payload = json.loads(capsys.readouterr().out)
    assert inspect_payload["thread_id"] == thread_id
    assert inspect_payload["next"] == []
    assert inspect_payload["judge_verdict"]["verdict"] == "APPROVE"
    assert inspect_payload["telemetry_count"] == 4


def test_cli_inspect_thread_missing_db_raises_file_not_found(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        cli.main(
            [
                "inspect-thread",
                "--db",
                str(tmp_path / "nonexistent.sqlite3"),
                "--thread-id",
                "missing",
            ]
        )


# ---------------------------------------------------------------------------
# 4. GitHub Actions Workflow & Template YAML Validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("yaml_path", "job_key"),
    [
        (WORKFLOW_YML, "pr-analyser-review"),
        (TEMPLATE_YML, "pr-analyser"),
    ],
)
def test_github_workflow_yaml_contracts(yaml_path: Path, job_key: str) -> None:
    assert yaml_path.is_file(), f"Missing workflow file: {yaml_path}"
    data = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)

    # PyYAML (YAML 1.1) parses unquoted 'on:' as boolean True.
    triggers = data.get("on") if "on" in data else data.get(True)
    assert isinstance(triggers, dict)
    assert "pull_request" in triggers
    pr_types = triggers["pull_request"].get("types", [])
    assert {"opened", "synchronize", "reopened"}.issubset(set(pr_types))

    permissions = data.get("permissions", {})
    assert permissions.get("pull-requests") == "write"
    assert permissions.get("contents") == "read"

    jobs = data.get("jobs", {})
    assert job_key in jobs
    steps = jobs[job_key]["steps"]
    combined_runs = "\n".join(str(step.get("run", "")) for step in steps)

    assert "pytest --junitxml=reports/pytest.xml" in combined_runs
    assert "pr_analyser.cli ci-comment" in combined_runs
    assert "--junit-xml reports/pytest.xml" in combined_runs
    assert "--post" in combined_runs
    assert "--fail-on-changes-requested" in combined_runs


def test_cli_recomment_dry_run_and_live_overwrite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from contextlib import contextmanager

    from pr_analyser import cli
    from pr_analyser.git_loader.repo_cache import RepoCache
    from pr_analyser.publishers.github_poster import GitHubCommentPoster
    from pr_analyser.schemas import MergedPRRef, PRSnapshot

    wt = tmp_path / "wt"
    wt.mkdir()
    (wt / "src").mkdir()
    (wt / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")

    monkeypatch.setattr(cli, "_resolve_recomment_token", lambda repo, dry_run: "ghs_test_token")
    monkeypatch.setattr(
        cli,
        "_fetch_github_pr_metadata",
        lambda repo, pr_number, token=None: {
            "base_sha": "1111aaaa",
            "head_sha": "2222bbbbcccc",
            "base_ref": "main",
            "title": "Test PR",
        },
    )

    @contextmanager
    def fake_open_pr_worktree(self, **_kwargs):  # type: ignore[no-untyped-def]
        yield PRSnapshot(
            pr_ref=MergedPRRef(
                pr_number=1,
                merge_sha="2222bbbbcccc",
                base_sha="1111aaaa",
                head_sha="2222bbbbcccc",
                merged_at="",
                title="Test PR",
            ),
            worktree_path=wt,
            changed_files=["src/app.py"],
            file_stats=[],
            excluded_bulk_files=0,
            diff_patch=(
                "diff --git a/src/app.py b/src/app.py\n"
                "+++ b/src/app.py\n"
                "@@ -1,1 +1,1 @@\n"
                "+x = 1\n"
            ),
            diff_truncated=False,
        )

    monkeypatch.setattr(RepoCache, "open_pr_worktree", fake_open_pr_worktree)

    posted_calls: list[dict[str, object]] = []

    def fake_upsert(self, *, repo: str, pr_number: int, body: str, token: str | None = None):  # type: ignore[no-untyped-def]
        posted_calls.append({"repo": repo, "pr_number": pr_number, "body": body, "token": token})
        return {"action": "updated", "comment_id": 999, "html_url": "https://github.com/o/r/pull/1#issuecomment-999"}

    monkeypatch.setattr(GitHubCommentPoster, "upsert_pr_comment", fake_upsert)

    out_md = tmp_path / "recomment.md"
    rc_dry = cli.main(
        [
            "recomment",
            "--repo",
            "owner/repo",
            "--pr",
            "1",
            "--db",
            str(tmp_path / "checkpoints.sqlite3"),
            "--out-file",
            str(out_md),
            "--no-docker-sandbox",
            "--offline",
            "--dry-run",
        ]
    )
    assert rc_dry == 0
    assert posted_calls == []
    assert out_md.is_file()
    dry_payload = json.loads(capsys.readouterr().out)
    assert dry_payload["action"] == "dry_run"
    assert "#manual-" in dry_payload["thread_id"]

    rc_live = cli.main(
        [
            "recomment",
            "--repo",
            "owner/repo",
            "--pr",
            "1",
            "--db",
            str(tmp_path / "checkpoints.sqlite3"),
            "--no-docker-sandbox",
            "--offline",
        ]
    )
    assert rc_live == 0
    assert len(posted_calls) == 1
    assert posted_calls[0]["repo"] == "owner/repo"
    assert posted_calls[0]["pr_number"] == 1
    live_payload = json.loads(capsys.readouterr().out)
    assert live_payload["action"] == "updated"
    assert live_payload["comment_id"] == 999


def test_cmd_queue_status_redacts_pii_and_secrets(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import sqlite3

    from pr_analyser.server.queue import WebhookJobQueue

    db_path = tmp_path / "webhook_jobs.sqlite3"
    queue = WebhookJobQueue(db_path)
    secret = "ghp_1234567890abcdef1234567890"
    email = "alice@example.com"
    job, reason = queue.enqueue(
        delivery_id="del-42",
        repo_full_name="owner/repo",
        pr_number=42,
        base_sha="1111aaaa",
        head_sha="2222bbbb",
        installation_id=7,
        pr_title="Normal title",
        base_ref="main",
    )
    assert job is not None
    assert reason == "queued"

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE review_jobs SET pr_title = ?, error_message = ? WHERE job_id = ?",
            (f"Fix auth for {email}", f"leaked {secret}", job.job_id),
        )
        conn.commit()

    rc = cli.main(["queue-status", "--db", str(db_path), "--limit", "5"])
    assert rc == 0
    out = capsys.readouterr().out
    assert email not in out
    assert secret not in out
    assert "[REDACTED_EMAIL]" in out
    assert "[REDACTED_SECRET]" in out
    parsed = json.loads(out)
    assert parsed["counts"]["queued"] == 1



def test_cli_module_entrypoint_help_has_no_circular_import() -> None:
    import subprocess
    import sys

    proc = subprocess.run(
        [sys.executable, "-m", "pr_analyser.cli", "--help"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert "recomment" in proc.stdout
    assert "serve" in proc.stdout
