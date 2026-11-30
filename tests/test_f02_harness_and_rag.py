"""Independent QA & Spec Compliance tests for Stage F02 (REQ-04, REQ-05)."""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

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
