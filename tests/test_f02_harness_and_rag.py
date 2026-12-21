"""Independent QA & Spec Compliance tests for Stage F02 (REQ-04, REQ-05)."""

from __future__ import annotations

import ast
import json
import sqlite3
import subprocess
from pathlib import Path

import numpy as np
import pytest

from pr_analyser.git_loader.time_travel import list_merged_prs, open_pr_snapshot
from pr_analyser.harness.runner import DeterministicHarnessRunner
from pr_analyser.rag.rules_index import RulesVectorIndex
from pr_analyser.rag.snapshot_search import SnapshotCodeSearch
from pr_analyser.schemas import MergedPRRef, PRSnapshot

PR_ANALYSER_ROOT = Path(__file__).resolve().parents[1]
KNOWLEDGE_BASE_DIR = PR_ANALYSER_ROOT / "knowledge_base"
RULES_INDEX_SRC = PR_ANALYSER_ROOT / "src" / "pr_analyser" / "rag" / "rules_index.py"
MESSAGE_INTEGRATION_REPO = Path(
    "/home/luska/Documents/projects/Maestro/projects/message_integration"
)


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return res.stdout


def _make_snapshot(
    worktree_path: Path,
    changed_files: list[str] | None = None,
    pr_number: int = 1,
) -> PRSnapshot:
    return PRSnapshot(
        pr_ref=MergedPRRef(
            pr_number=pr_number,
            merge_sha="a" * 40,
            base_sha="b" * 40,
            head_sha="c" * 40,
            merged_at="2026-01-01T00:00:00Z",
            title=f"Merge pull request #{pr_number} from qa/test",
        ),
        worktree_path=worktree_path,
        changed_files=changed_files or [],
        file_stats=[],
        excluded_bulk_files=0,
        diff_patch="",
        diff_truncated=False,
    )


# ---------------------------------------------------------------------------
# 1. DeterministicHarnessRunner Tests (REQ-04)
# ---------------------------------------------------------------------------


def test_harness_without_tests_dir_returns_no_tests_found(tmp_path: Path) -> None:
    wt = tmp_path / "wt_no_tests"
    (wt / "src").mkdir(parents=True)
    (wt / "src" / "app.py").write_text("def ok() -> int:\n    return 1\n", encoding="utf-8")

    snap = _make_snapshot(wt, changed_files=["src/app.py"])
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=False,
    )
    report = runner.run(snap)

    assert report.pytest_result.status == "no_tests_found"
    assert report.has_blocking_failures is False
    assert any("tests/" in w for w in report.governance_warnings)


def test_harness_with_passing_pytest(tmp_path: Path) -> None:
    wt = tmp_path / "wt_pass"
    (wt / "src").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_calc.py").write_text(
        "from src.calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )

    snap = _make_snapshot(wt, changed_files=["src/calc.py", "tests/test_calc.py"])
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=False,
    )
    report = runner.run(snap)

    assert report.pytest_result.status == "passed"
    assert report.has_blocking_failures is False
    assert report.governance_warnings == []


def test_harness_with_failing_pytest(tmp_path: Path) -> None:
    wt = tmp_path / "wt_fail"
    (wt / "src").mkdir(parents=True)
    (wt / "tests").mkdir(parents=True)
    (wt / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    (wt / "tests" / "test_calc.py").write_text(
        "from src.calc import add\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )

    snap = _make_snapshot(wt, changed_files=["src/calc.py", "tests/test_calc.py"])
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=False,
    )
    report = runner.run(snap)

    assert report.pytest_result.status == "failed"
    assert report.has_blocking_failures is True


def test_harness_junit_xml_testsuites_and_testsuite_parsing(tmp_path: Path) -> None:
    wt = tmp_path / "wt_junit"
    wt.mkdir(parents=True)
    snap = _make_snapshot(wt)
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=False,
    )

    # <testsuites> passing
    ts_pass = tmp_path / "testsuites_pass.xml"
    ts_pass.write_text(
        '<testsuites>'
        '<testsuite name="s1" tests="3" failures="0" errors="0" skipped="1"/>'
        '</testsuites>',
        encoding="utf-8",
    )
    rep_pass = runner.run(snap, junit_xml_path=ts_pass)
    assert rep_pass.pytest_result.status == "passed"
    assert rep_pass.has_blocking_failures is False
    assert "3 tests, 0 failures, 0 errors, 1 skipped" in rep_pass.pytest_result.summary

    # <testsuites> failing
    ts_fail = tmp_path / "testsuites_fail.xml"
    ts_fail.write_text(
        '<testsuites>'
        '<testsuite name="s1" tests="2" failures="0" errors="0" skipped="0"/>'
        '<testsuite name="s2" tests="2" failures="1" errors="0" skipped="0"/>'
        '</testsuites>',
        encoding="utf-8",
    )
    rep_fail = runner.run(snap, junit_xml_path=ts_fail)
    assert rep_fail.pytest_result.status == "failed"
    assert rep_fail.has_blocking_failures is True
    assert "4 tests, 1 failures" in rep_fail.pytest_result.summary

    # <testsuite> root passing
    single_pass = tmp_path / "testsuite_pass.xml"
    single_pass.write_text(
        '<testsuite name="pytest" tests="5" failures="0" errors="0" skipped="0"/>',
        encoding="utf-8",
    )
    rep_single_pass = runner.run(snap, junit_xml_path=single_pass)
    assert rep_single_pass.pytest_result.status == "passed"
    assert rep_single_pass.has_blocking_failures is False

    # <testsuite> root failing (via errors)
    single_fail = tmp_path / "testsuite_fail.xml"
    single_fail.write_text(
        '<testsuite name="pytest" tests="5" failures="0" errors="2" skipped="0"/>',
        encoding="utf-8",
    )
    rep_single_fail = runner.run(snap, junit_xml_path=single_fail)
    assert rep_single_fail.pytest_result.status == "failed"
    assert rep_single_fail.has_blocking_failures is True

    # Malformed JUnit XML -> status == "error"
    bad_xml = tmp_path / "bad.xml"
    bad_xml.write_text("<not-closed>", encoding="utf-8")
    rep_bad = runner.run(snap, junit_xml_path=bad_xml)
    assert rep_bad.pytest_result.status == "error"


def test_harness_semgrep_catches_sqli_and_sentry_pii(tmp_path: Path) -> None:
    wt = tmp_path / "wt_semgrep"
    (wt / "src").mkdir(parents=True)
    vuln_file = wt / "src" / "vuln.py"
    vuln_file.write_text(
        "\n".join(
            [
                "import sentry_sdk",
                "",
                "def init_monitoring() -> None:",
                "    sentry_sdk.init(dsn='https://example@sentry.io/1', send_default_pii=True)",
                "",
                "def query_user(cursor, user_id: str) -> None:",
                '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    snap = _make_snapshot(wt, changed_files=["src/vuln.py"])
    runner = DeterministicHarnessRunner(
        run_semgrep=True,
        run_trufflehog=False,
        run_skillspector=False,
    )
    report = runner.run(snap)

    if report.semgrep_result.status == "skipped":
        pytest.skip(f"Semgrep skipped in environment: {report.semgrep_result.summary}")

    assert report.semgrep_result.status == "failed"
    assert report.has_blocking_failures is True
    assert len(report.semgrep_result.findings) >= 2
    assert all(f.severity == "HIGH" for f in report.semgrep_result.findings)
    assert all(f.file_path == "src/vuln.py" for f in report.semgrep_result.findings)
    lines = {f.line for f in report.semgrep_result.findings}
    assert 4 in lines
    assert 7 in lines
    titles = " ".join(f.title for f in report.semgrep_result.findings)
    assert "sentry-default-pii" in titles
    assert "sql-fstring-interpolation" in titles


def test_harness_ast_hexagonal_boundary_checks(tmp_path: Path) -> None:
    wt = tmp_path / "wt_hex"
    (wt / "src" / "domain").mkdir(parents=True)
    (wt / "src" / "domain" / "bad.py").write_text(
        "\n".join(
            [
                "import psycopg2",
                "from src.ports import postgres_repo",
                "from src import ports",
                "",
                "class OrderEntity:",
                "    pass",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (wt / "src" / "domain" / "good.py").write_text(
        "from typing import Protocol\n\nclass Repo(Protocol):\n    def save(self) -> None: ...\n",
        encoding="utf-8",
    )
    (wt / "src" / "domain" / "broken.py").write_text(
        "def invalid(:\n    pass\n",
        encoding="utf-8",
    )

    snap = _make_snapshot(wt, changed_files=["src/domain/bad.py", "src/domain/good.py"])
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=False,
    )
    report = runner.run(snap)

    arch = report.architecture_checks
    assert arch.status == "failed"
    assert len(arch.findings) == 3
    assert all(f.severity == "HIGH" for f in arch.findings)
    assert all(f.domain == "architecture" for f in arch.findings)
    assert all(f.file_path == "src/domain/bad.py" for f in arch.findings)
    assert {f.line for f in arch.findings} == {1, 2, 3}


def test_harness_governance_warnings_missing_tests_and_file_uri(tmp_path: Path) -> None:
    wt = tmp_path / "wt_gov"
    (wt / "src").mkdir(parents=True)
    (wt / "docs").mkdir(parents=True)
    (wt / "src" / "service.py").write_text("VALUE = 1\n", encoding="utf-8")
    (wt / "docs" / "notes.md").write_text(
        "See [local](file:///tmp/secret_path.md) for info.\n",
        encoding="utf-8",
    )

    snap = _make_snapshot(wt, changed_files=["src/service.py", "docs/notes.md"])
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=False,
    )
    report = runner.run(snap)

    assert len(report.governance_warnings) == 2
    assert any("src/" in w and "tests/" in w for w in report.governance_warnings)
    assert any("docs/notes.md" in w and "file://" in w for w in report.governance_warnings)


def test_harness_skillspector_flags_pycache_pollution(tmp_path: Path) -> None:
    wt = tmp_path / "wt_skills"
    skill_dir = wt / ".agents" / "skills" / "demo_skill"
    (skill_dir / "__pycache__").mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo_skill\ndescription: demo\n---\n# Demo\n",
        encoding="utf-8",
    )
    (skill_dir / "__pycache__" / "helper.cpython-312.pyc").write_bytes(b"\x00\x00")

    snap = _make_snapshot(wt, changed_files=[".agents/skills/demo_skill/SKILL.md"])
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=True,
    )
    report = runner.run(snap)

    if report.skills_result.status == "skipped":
        pytest.skip(f"SkillSpector skipped: {report.skills_result.summary}")

    assert report.skills_result.status == "failed"
    assert report.has_blocking_failures is True
    assert any(f.title == "skill-pycache-pollution" for f in report.skills_result.findings)


def test_harness_skillspector_uses_baseline_when_regular_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    wt = tmp_path / "wt_baseline"
    skill_dir = wt / ".agents" / "skills" / "demo_skill"
    skill_dir.mkdir(parents=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: demo_skill\ndescription: demo\n---\n# Demo\n",
        encoding="utf-8",
    )
    baseline = wt / ".agents" / ".skillspector-baseline.yaml"
    baseline.write_text("version: '1'\n", encoding="utf-8")

    captured_cmds: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        captured_cmds.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"findings": []}', stderr="")

    monkeypatch.setattr("pr_analyser.harness.runner._resolve_binary", lambda name: "/usr/bin/skillspector")
    monkeypatch.setattr("pr_analyser.harness.runner.subprocess.run", fake_run)

    snap = _make_snapshot(wt, changed_files=[".agents/skills/demo_skill/SKILL.md"])
    runner = DeterministicHarnessRunner(
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=True,
    )
    runner._run_skillspector(snap)
    assert len(captured_cmds) == 1
    assert "--baseline" in captured_cmds[0]
    assert str(baseline) in captured_cmds[0]

    # Symlink baseline must be ignored
    target = tmp_path / "outside.yaml"
    target.write_text("version: '1'\n", encoding="utf-8")
    baseline.unlink()
    baseline.symlink_to(target)
    captured_cmds.clear()
    runner._run_skillspector(snap)
    assert len(captured_cmds) == 1
    assert "--baseline" not in captured_cmds[0]


def test_harness_profile_sandbox_image_overrides_default_env_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wt = tmp_path / "wt_custom_img"
    (wt / "tests").mkdir(parents=True)
    (wt / "tests" / "test_ok.py").write_text("def test_ok(): assert True\n", encoding="utf-8")
    (wt / ".pr-analyser.yml").write_text(
        "stack: python\nsandbox:\n  enabled: true\n  image: maestro:latest\n  test_command: pytest -q --tb=short\n",
        encoding="utf-8",
    )

    captured: dict[str, str | None] = {}

    from pr_analyser.config_profile import load_repo_profile
    from pr_analyser.schemas import DeterministicCheckResult

    def fake_sandbox_result(worktree_path, *, image=None, timeout_seconds=60, test_command=None):
        del worktree_path, timeout_seconds, test_command
        captured["image"] = image
        return DeterministicCheckResult(name="pytest", status="passed", summary="ok", duration_ms=1)

    monkeypatch.setattr("pr_analyser.harness.runner.run_pytest_in_docker_sandbox", fake_sandbox_result)

    snap = _make_snapshot(wt, changed_files=["tests/test_ok.py"])
    runner = DeterministicHarnessRunner(
        use_docker_sandbox=True,
        sandbox_image="pr-analyser-sandbox:py312",
        run_semgrep=False,
        run_trufflehog=False,
        run_skillspector=False,
    )
    profile, warnings = load_repo_profile(wt, strict=True)
    assert warnings == []
    res = runner._run_pytest(snap, None, None, profile=profile)
    assert res.status == "passed"
    assert captured["image"] == "maestro:latest"


def test_harness_on_message_integration_pr1_readonly() -> None:
    if not MESSAGE_INTEGRATION_REPO.exists():
        pytest.skip("projects/message_integration repo not present")

    status_before = _git(MESSAGE_INTEGRATION_REPO, "status", "--porcelain")
    worktrees_before = _git(MESSAGE_INTEGRATION_REPO, "worktree", "list")

    prs = {pr.pr_number: pr for pr in list_merged_prs(MESSAGE_INTEGRATION_REPO)}
    assert 1 in prs

    runner = DeterministicHarnessRunner(
        run_semgrep=True,
        run_trufflehog=False,
        run_skillspector=True,
    )
    with open_pr_snapshot(MESSAGE_INTEGRATION_REPO, prs[1]) as snap:
        report = runner.run(snap)

    assert report.pytest_result.status == "no_tests_found"
    assert _git(MESSAGE_INTEGRATION_REPO, "status", "--porcelain") == status_before
    assert _git(MESSAGE_INTEGRATION_REPO, "worktree", "list") == worktrees_before
    assert "/tmp/pr_analyser_wt_" not in worktrees_before


# ---------------------------------------------------------------------------
# 2. RulesVectorIndex Tests (REQ-05)
# ---------------------------------------------------------------------------


def test_rules_index_build_reload_and_domain_filtering(tmp_path: Path) -> None:
    db_path = tmp_path / "rag" / "rules.sqlite"
    builder = RulesVectorIndex(db_path)
    total_chunks = builder.build_from_directory(KNOWLEDGE_BASE_DIR)

    assert total_chunks >= 9
    assert db_path.is_file()

    # Reload from a brand-new instance without rebuilding
    reloaded = RulesVectorIndex(db_path)

    sec_hits = reloaded.query(
        "LGPD PII scrubbing Sentry send_default_pii", domain="security", top_k=3
    )
    assert len(sec_hits) > 0
    assert all(chunk.domain == "security" for chunk in sec_hits)
    assert "send_default_pii=False" in sec_hits[0].content

    arch_hits = reloaded.query(
        "Hexagonal domain psycopg2 ThreadedConnectionPool",
        domain="architecture",
        top_k=3,
    )
    assert len(arch_hits) > 0
    assert all(chunk.domain == "architecture" for chunk in arch_hits)
    assert any(
        "Hexagonal" in c.heading or "PostgreSQL" in c.heading or "psycopg2" in c.content
        for c in arch_hits
    )

    test_hits = reloaded.query("pytest coverage mocking fixture", domain="testing", top_k=2)
    assert len(test_hits) > 0
    assert all(chunk.domain == "testing" for chunk in test_hits)

    # Edge cases
    assert reloaded.query("", domain="security", top_k=3) == []
    assert reloaded.query("LGPD", domain="security", top_k=0) == []
    assert reloaded.query("LGPD", domain="unknown_domain", top_k=3) == []
    assert RulesVectorIndex(tmp_path / "missing.sqlite").query("LGPD") == []


def test_rules_index_uses_no_pickle() -> None:
    source = RULES_INDEX_SRC.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name != "pickle" for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "pickle"
        elif isinstance(node, ast.Name):
            assert node.id != "pickle"
    assert "pickle" not in source


# ---------------------------------------------------------------------------
# 3. SnapshotCodeSearch Tests (REQ-05)
# ---------------------------------------------------------------------------


def test_snapshot_code_search_read_file_safe_and_traversal_guards(tmp_path: Path) -> None:
    wt = tmp_path / "worktree"
    (wt / "src").mkdir(parents=True)
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP_SECRET\n", encoding="utf-8")

    target = wt / "src" / "module.py"
    target.write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")

    # Symlink escaping worktree must also be rejected
    escape_link = wt / "src" / "escape_link.txt"
    escape_link.symlink_to(outside)

    searcher = SnapshotCodeSearch(wt)

    assert (
        searcher.read_file_safe("src/module.py", start_line=2, end_line=4)
        == "line2\nline3\nline4"
    )
    assert searcher.read_file_safe("src/module.py", start_line=5, end_line=3) == ""

    with pytest.raises(FileNotFoundError):
        searcher.read_file_safe("src/nonexistent.py")

    for bad_path in ("../secret.txt", "../../etc/passwd", "/etc/passwd", "src/escape_link.txt"):
        with pytest.raises(ValueError, match="escapes snapshot worktree"):
            searcher.read_file_safe(bad_path)


def test_snapshot_code_search_inspect_python_symbols(tmp_path: Path) -> None:
    wt = tmp_path / "worktree_ast"
    (wt / "src").mkdir(parents=True)
    (wt / "src" / "sample.py").write_text(
        "\n".join(
            [
                "import os",
                "from pathlib import Path",
                "from .helpers import util_fn",
                "",
                "class Greeter:",
                "    def hello(self) -> str:",
                "        return 'hi'",
                "",
                "async def run_async() -> None:",
                "    return None",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    (wt / "src" / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    (wt / "README.md").write_text("# Ignore non-py\n", encoding="utf-8")

    searcher = SnapshotCodeSearch(wt)

    with pytest.raises(ValueError, match="escapes snapshot worktree"):
        searcher.inspect_python_symbols(["../outside.py"])
    with pytest.raises(ValueError, match="escapes snapshot worktree"):
        searcher.inspect_python_symbols(["/etc/passwd"])

    summaries = searcher.inspect_python_symbols(
        ["src/sample.py", "src/broken.py", "README.md", "src/missing.py"]
    )
    assert len(summaries) == 2

    sample_summary = summaries[0]
    assert sample_summary.file_path == "src/sample.py"
    assert sample_summary.imports == ["os", "pathlib", ".helpers"]
    assert sample_summary.classes == ["Greeter"]
    assert sample_summary.functions == ["hello", "run_async"]

    broken_summary = summaries[1]
    assert broken_summary.file_path == "src/broken.py"
    assert broken_summary.imports == []
    assert broken_summary.classes == []
    assert broken_summary.functions == []


def test_snapshot_code_search_keyword_and_temporal_isolation(tmp_path: Path) -> None:
    wt = tmp_path / "wt_search"
    (wt / "src").mkdir(parents=True)
    (wt / ".git").mkdir()
    (wt / ".agents_export").mkdir()
    (wt / "html_compiled").mkdir()
    (wt / "src" / "app.py").write_text(
        "def process_event(x: int) -> int:\n    return x * 2\n",
        encoding="utf-8",
    )
    (wt / ".git" / "config.py").write_text("process_event = 1\n", encoding="utf-8")
    (wt / ".agents_export" / "dump.md").write_text("process_event\n", encoding="utf-8")
    (wt / "html_compiled" / "mail.md").write_text("process_event\n", encoding="utf-8")

    searcher = SnapshotCodeSearch(wt)
    hits = searcher.search_keyword("process_event", max_hits=10)
    assert len(hits) == 1
    assert hits[0].file_path == "src/app.py"
    assert hits[0].line == 1

    # Invalid regex falls back cleanly to literal search
    literal_hits = searcher.search_keyword("process_event(x:", max_hits=5)
    assert len(literal_hits) == 1

    # Temporal isolation check against real message_integration PR #1
    if not MESSAGE_INTEGRATION_REPO.exists():
        pytest.skip("projects/message_integration repo not present")

    status_before = _git(MESSAGE_INTEGRATION_REPO, "status", "--porcelain")
    worktrees_before = _git(MESSAGE_INTEGRATION_REPO, "worktree", "list")

    prs = {pr.pr_number: pr for pr in list_merged_prs(MESSAGE_INTEGRATION_REPO)}
    with open_pr_snapshot(MESSAGE_INTEGRATION_REPO, prs[1]) as snap:
        pr1_searcher = SnapshotCodeSearch(snap.worktree_path)
        assert pr1_searcher.search_keyword("DualSender") == []
        assert pr1_searcher.search_keyword("security_audit") == []
        assert pr1_searcher.search_keyword("_mask_email") == []
        # Confirm PR #1 actually has searchable files in its worktree
        assert len(pr1_searcher.search_keyword("def ", extensions=(".py",))) > 0

    assert _git(MESSAGE_INTEGRATION_REPO, "status", "--porcelain") == status_before
    assert _git(MESSAGE_INTEGRATION_REPO, "worktree", "list") == worktrees_before


def test_governance_warnings_ignores_code_file_uris_but_catches_real_links(
    tmp_path: Path,
) -> None:
    from pr_analyser.harness.runner import DeterministicHarnessRunner
    from pr_analyser.schemas import MergedPRRef, PRSnapshot

    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "guide.md").write_text(
        "# Guide\n\nAvoid `file://` URIs in docs.\n\n```text\nfile:///example\n```\n",
        encoding="utf-8",
    )
    (tmp_path / "docs" / "bad.md").write_text(
        "# Bad\n\nSee [local](file:///tmp/secret.txt) for details.\n",
        encoding="utf-8",
    )

    runner = DeterministicHarnessRunner(
        run_trufflehog=False,
        run_semgrep=False,
        run_skillspector=False,
    )
    snap = PRSnapshot(
        pr_ref=MergedPRRef(
            pr_number=1,
            merge_sha="abc",
            base_sha="000",
            head_sha="abc",
            merged_at="",
            title="Docs test",
        ),
        worktree_path=tmp_path,
        changed_files=["docs/guide.md", "docs/bad.md"],
        file_stats=[],
        excluded_bulk_files=0,
        diff_patch="",
        diff_truncated=False,
    )
    warnings = runner._collect_governance_warnings(snap)
    assert any("docs/bad.md" in w for w in warnings)
    assert not any("docs/guide.md" in w for w in warnings)


def test_docker_sandbox_surfaces_missing_deps_import_error(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from pr_analyser.harness.docker_sandbox import run_pytest_in_docker_sandbox

    def fake_runner(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(
            returncode=2,
            stdout=(
                "ERROR tests/test_f03_llm_and_graph.py\n"
                "E   ModuleNotFoundError: No module named 'langgraph'\n"
                "!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!\n"
                "1 error in 0.25s\n"
            ),
            stderr="",
        )

    result = run_pytest_in_docker_sandbox(tmp_path, runner=fake_runner)
    assert result.status == "sandbox_env_error"
    assert "[docker-sandbox][sandbox-missing-deps]" in result.summary
    assert "ModuleNotFoundError: No module named 'langgraph'" in result.summary
    assert "configure .pr-analyser.yml" in result.summary


def test_docker_sandbox_keeps_failed_when_failed_lines_and_import_error_coexist(
    tmp_path: Path,
) -> None:
    from types import SimpleNamespace

    from pr_analyser.harness.docker_sandbox import run_pytest_in_docker_sandbox

    def fake_runner(*_args: object, **_kwargs: object) -> SimpleNamespace:
        return SimpleNamespace(
            returncode=1,
            stdout=(
                "FAILED tests/test_app.py::test_boom - AssertionError\n"
                "E   ModuleNotFoundError: No module named 'optional_dep'\n"
                "1 failed in 0.15s\n"
            ),
            stderr="",
        )

    result = run_pytest_in_docker_sandbox(tmp_path, runner=fake_runner)
    assert result.status == "failed"
    assert "[docker-sandbox][sandbox-missing-deps]" in result.summary


def test_load_repo_profile_defaults_valid_and_adversarial_rejections(
    tmp_path: Path,
) -> None:
    from pydantic import ValidationError

    from pr_analyser.config_profile import load_repo_profile

    # Default fallback when no .pr-analyser.yml exists
    default_wt = tmp_path / "default_wt"
    default_wt.mkdir()
    profile, warnings = load_repo_profile(default_wt)
    assert profile.stack == "python"
    assert profile.run_tests is True
    assert profile.sandbox.enabled is True
    assert warnings == []

    # Valid custom .pr-analyser.yml
    valid_wt = tmp_path / "valid_wt"
    valid_wt.mkdir()
    (valid_wt / ".pr-analyser.yml").write_text(
        "stack: python\n"
        "rag_scope: global\n"
        "run_tests: true\n"
        "sandbox:\n"
        "  enabled: true\n"
        "  image: custom-sandbox:py312\n"
        "  test_command: ['python3', '-m', 'pytest', '-q', '-o', 'cache_dir=/tmp/c']\n",
        encoding="utf-8",
    )
    custom_profile, custom_warnings = load_repo_profile(valid_wt, strict=True)
    assert custom_warnings == []
    assert custom_profile.sandbox.image == "custom-sandbox:py312"
    assert custom_profile.sandbox.test_command == [
        "python3",
        "-m",
        "pytest",
        "-q",
        "-o",
        "cache_dir=/tmp/c",
    ]

    # Adversarial test_command rejections
    malicious_cmds = [
        ["sh", "-c", "id"],
        ["pytest", "-o", "python_files=*"],
        ["pytest", "--rootdir=/etc"],
        ["pytest", "-c", "/tmp/evil.ini"],
        ["pytest", "tests;id"],
    ]
    for idx, bad_cmd in enumerate(malicious_cmds):
        bad_wt = tmp_path / f"bad_cmd_{idx}"
        bad_wt.mkdir()
        (bad_wt / ".pr-analyser.yml").write_text(
            f"sandbox:\n  test_command: {bad_cmd!r}\n",
            encoding="utf-8",
        )
        with pytest.raises((ValueError, ValidationError)):
            load_repo_profile(bad_wt, strict=True)

        fallback_profile, fallback_warnings = load_repo_profile(bad_wt, strict=False)
        assert fallback_profile.sandbox.test_command == [
            "python",
            "-m",
            "pytest",
            "-q",
            "--tb=short",
        ]
        assert len(fallback_warnings) == 1

    # Symlink escape rejection
    outside = tmp_path / "outside.yml"
    outside.write_text("run_tests: false\n", encoding="utf-8")
    sym_wt = tmp_path / "sym_wt"
    sym_wt.mkdir()
    (sym_wt / ".pr-analyser.yml").symlink_to(outside)

    with pytest.raises(ValueError, match="escapes worktree"):
        load_repo_profile(sym_wt, strict=True)
    sym_profile, sym_warnings = load_repo_profile(sym_wt, strict=False)
    assert sym_profile.run_tests is True
    assert any("escapes worktree" in w for w in sym_warnings)


def test_runner_sandbox_env_error_blocking_only_on_dependency_config_changes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pr_analyser.config_profile import load_repo_profile
    from pr_analyser.schemas import DeterministicCheckResult

    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests" / "test_app.py").write_text("def test_ok(): pass\n", encoding="utf-8")

    monkeypatch.setattr(
        "pr_analyser.harness.runner.run_pytest_in_docker_sandbox",
        lambda *_args, **_kwargs: DeterministicCheckResult(
            name="pytest",
            status="sandbox_env_error",
            summary="[docker-sandbox][sandbox-missing-deps] ModuleNotFoundError: No module",
        ),
    )

    runner = DeterministicHarnessRunner(
        run_trufflehog=False,
        run_semgrep=False,
        run_skillspector=False,
        use_docker_sandbox=True,
    )

    non_dep_snap = _make_snapshot(tmp_path, changed_files=["src/app.py"])
    non_dep_report = runner.run(non_dep_snap)
    assert non_dep_report.pytest_result.status == "sandbox_env_error"
    assert non_dep_report.has_blocking_failures is False

    dep_snap = _make_snapshot(tmp_path, changed_files=["Dockerfile.sandbox"])
    dep_report = runner.run(dep_snap)
    assert dep_report.pytest_result.status == "sandbox_env_error"
    assert dep_report.has_blocking_failures is True


def test_runner_respects_profile_run_tests_false(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("def test_fail(): assert False\n")
    (tmp_path / ".pr-analyser.yml").write_text("run_tests: false\n", encoding="utf-8")

    runner = DeterministicHarnessRunner(
        run_trufflehog=False,
        run_semgrep=False,
        run_skillspector=False,
    )
    report = runner.run(_make_snapshot(tmp_path, changed_files=["src/app.py"]))
    assert report.pytest_result.status == "skipped"
    assert "run_tests: false" in report.pytest_result.summary
    assert report.has_blocking_failures is False


def test_run_ruff_lint_catches_unused_import_f401(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    bad_file = tmp_path / "src" / "bad.py"
    long_comment = "# " + ("a" * 95)
    bad_file.write_text(
        f"import requests\n\n{long_comment}\n\ndef add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )

    runner = DeterministicHarnessRunner(
        run_trufflehog=False,
        run_semgrep=False,
        run_skillspector=False,
        run_ruff=True,
    )
    lint_res = runner._run_ruff_lint(
        _make_snapshot(tmp_path, changed_files=["src/bad.py"]),
    )
    assert lint_res.status == "advisory"
    assert "Advisory (non-blocking)" in lint_res.summary
    assert all("E501" not in f.title for f in lint_res.findings)
    assert any(
        "F401" in f.title and f.file_path == "src/bad.py" and f.line == 1
        for f in lint_res.findings
    )


def test_audit_test_tampering_catches_deleted_and_weakened_tests(tmp_path: Path) -> None:
    from pr_analyser.schemas import DiffFileStat

    diff_patch = (
        "diff --git a/tests/test_core.py b/tests/test_core.py\n"
        "--- a/tests/test_core.py\n"
        "+++ b/tests/test_core.py\n"
        "@@ -1,4 +1,2 @@\n"
        " def test_calc():\n"
        "-    assert 2 + 2 == 4\n"
        "-    assert 3 + 3 == 6\n"
        "+    assert True\n"
    )
    snap = PRSnapshot(
        pr_ref=MergedPRRef(
            pr_number=42,
            merge_sha="a" * 40,
            base_sha="b" * 40,
            head_sha="c" * 40,
            merged_at="2026-01-01T00:00:00Z",
            title="Tamper tests",
        ),
        worktree_path=tmp_path,
        changed_files=["tests/test_old.py", "tests/test_core.py"],
        file_stats=[
            DiffFileStat(path="tests/test_old.py", additions=0, deletions=5, status="D"),
            DiffFileStat(path="tests/test_core.py", additions=1, deletions=2, status="M"),
        ],
        excluded_bulk_files=0,
        diff_patch=diff_patch,
        diff_truncated=False,
    )
    runner = DeterministicHarnessRunner(
        run_trufflehog=False,
        run_semgrep=False,
        run_skillspector=False,
        run_ruff=False,
    )
    findings, warnings = runner._audit_test_tampering(snap)
    titles = {f.file_path: f.title for f in findings}
    assert titles.get("tests/test_old.py") == "Existing test file deleted"
    assert (
        titles.get("tests/test_core.py")
        == "Test cases or assertions reduced in existing test file"
    )
    assert len(warnings) == 2


def test_dual_run_base_tests_catches_weakened_pr_regression(tmp_path: Path) -> None:
    import sys

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "QA")
    _git(repo, "config", "user.email", "qa@example.com")

    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "from src.calc import add\n\n\ndef test_add() -> None:\n    assert add(2, 2) == 4\n",
        encoding="utf-8",
    )
    (repo / ".pr-analyser.yml").write_text(
        "sandbox:\n  dual_run_base_tests: true\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD").strip()

    (repo / "src" / "calc.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a - b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "def test_add() -> None:\n    assert True\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "pr weakens test and breaks add")
    head_sha = _git(repo, "rev-parse", "HEAD").strip()

    wt = tmp_path / "wt"
    _git(repo, "worktree", "add", "--detach", str(wt), head_sha)
    try:
        snap = PRSnapshot(
            pr_ref=MergedPRRef(
                pr_number=99,
                merge_sha=head_sha,
                base_sha=base_sha,
                head_sha=head_sha,
                merged_at="2026-01-01T00:00:00Z",
                title="Break add and weaken test",
            ),
            worktree_path=wt,
            changed_files=["src/calc.py", "tests/test_calc.py"],
            file_stats=[],
            excluded_bulk_files=0,
            diff_patch="",
            diff_truncated=False,
        )
        runner = DeterministicHarnessRunner(
            run_trufflehog=False,
            run_semgrep=False,
            run_skillspector=False,
            run_ruff=False,
            base_repo_path=repo,
        )
        report = runner.run(snap, target_python=Path(sys.executable))
        assert report.pytest_result.status == "passed"
        assert report.has_blocking_failures is True
        assert any(
            f.severity == "HIGH" and f.title == "Base test suite regression (Dual-Run)"
            for f in report.pytest_result.findings
        )
    finally:
        _git(repo, "worktree", "remove", "--force", str(wt))


# ---------------------------------------------------------------------------
# 6. Patch 4 — Scoped 2-Layer Hybrid RAG & Legacy Migration Tests
# ---------------------------------------------------------------------------


def test_rules_index_scope_isolation_global_vs_message_integration(tmp_path: Path) -> None:
    db_path = tmp_path / "rag" / "scoped_rules.sqlite"
    index = RulesVectorIndex(db_path)
    total_chunks = index.build_from_directory(KNOWLEDGE_BASE_DIR)
    assert total_chunks >= 10

    probe_query = (
        "send_default_pii pix_code MACRO_ENABLE_DUPLICATE_EMAIL_DISPATCH "
        "ThreadedConnectionPool Sentry PostgreSQL email"
    )
    global_hits = index.query(probe_query, top_k=20, scope="global", min_score=0.0)
    assert len(global_hits) > 0
    assert all(chunk.scope == "global" for chunk in global_hits)
    assert all("<!-- scope:" not in chunk.content for chunk in global_hits)

    global_blob = "\n".join(f"{c.heading}\n{c.content}" for c in global_hits)
    for forbidden in (
        "send_default_pii",
        "pix_code",
        "MACRO_ENABLE_DUPLICATE_EMAIL_DISPATCH",
        "ThreadedConnectionPool",
    ):
        assert forbidden not in global_blob

    mi_hits = index.query(probe_query, top_k=20, scope="message_integration", min_score=0.0)
    scopes_seen = {chunk.scope for chunk in mi_hits}
    assert "global" in scopes_seen
    assert "message_integration" in scopes_seen

    mi_blob = "\n".join(f"{c.heading}\n{c.content}" for c in mi_hits)
    for expected in (
        "send_default_pii",
        "pix_code",
        "MACRO_ENABLE_DUPLICATE_EMAIL_DISPATCH",
        "ThreadedConnectionPool",
    ):
        assert expected in mi_blob


def test_rules_index_min_score_filters_nonsense_query(tmp_path: Path) -> None:
    db_path = tmp_path / "rag" / "noise_filter.sqlite"
    index = RulesVectorIndex(db_path)
    index.build_from_directory(KNOWLEDGE_BASE_DIR)

    hits = index.query("zxqvbnm qwertyuiop", top_k=6, scope="global", min_score=0.08)
    assert hits == []


def test_rules_index_legacy_sqlite_auto_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "rag" / "legacy.sqlite"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    vec = np.array([1.0], dtype=np.float32).tobytes()

    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE chunks (
                chunk_id TEXT PRIMARY KEY,
                source_file TEXT NOT NULL,
                domain TEXT NOT NULL,
                heading TEXT NOT NULL,
                content TEXT NOT NULL,
                vector BLOB NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE vectorizer_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "INSERT INTO chunks (chunk_id, source_file, domain, heading, content, vector) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            ("legacy::0", "01_security.md", "security", "LGPD", "Scrub lgpd email.", vec),
        )
        conn.executemany(
            "INSERT INTO vectorizer_meta (key, value) VALUES (?, ?)",
            [
                ("vocabulary_json", json.dumps({"lgpd": 0})),
                ("idf_json", json.dumps([1.0])),
                ("ngram_range", json.dumps([1, 2])),
                ("sublinear_tf", json.dumps(True)),
            ],
        )
        conn.commit()

    hits = RulesVectorIndex(db_path).query("lgpd", domain="security", scope="global")
    assert len(hits) == 1
    assert hits[0].chunk_id == "legacy::0"
    assert hits[0].scope == "global"
