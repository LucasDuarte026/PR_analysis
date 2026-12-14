"""Deterministic verification harness (pytest/JUnit, Semgrep, TruffleHog, SkillSpector, AST)."""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Literal

from pr_analyser.harness.docker_sandbox import run_pytest_in_docker_sandbox
from pr_analyser.schemas import (
    DeterministicCheckResult,
    DeterministicHarnessReport,
    Finding,
    PRSnapshot,
)
from pr_analyser.security.pii_redactor import redact_pii_and_secrets

_Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_SEMGREP_SEVERITY_MAP: dict[str, _Severity] = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}

_VALID_SEVERITIES: set[str] = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

_FORBIDDEN_DOMAIN_ROOTS: frozenset[str] = frozenset(
    {"psycopg2", "requests", "httpx", "flask", "smtplib", "sqlite3", "ports"}
)

_TRUFFLEHOG_TARGETS: tuple[str, ...] = (
    "src",
    "scripts",
    "tests",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.prod.yml",
)


_SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {"PATH", "HOME", "LANG", "LC_ALL", "TERM", "USER", "TMPDIR"}
)


def _sanitized_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal allowlisted env so host secrets never leak to child processes."""
    env = {key: val for key, val in os.environ.items() if key in _SAFE_ENV_KEYS}
    if extra:
        env.update(extra)
    return env


def _elapsed_ms(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)


def _resolve_binary(name: str) -> str | None:
    local_bin = Path(f"/home/luska/.local/bin/{name}")
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)
    return shutil.which(name)


def _relative_to_worktree(raw_path: str, worktree_path: Path) -> str:
    if not raw_path:
        return "<repository>"
    wt_root = worktree_path.resolve()
    candidate = Path(raw_path)
    try:
        resolved = (
            candidate.resolve()
            if candidate.is_absolute()
            else (wt_root / candidate).resolve()
        )
        if resolved.is_relative_to(wt_root):
            return resolved.relative_to(wt_root).as_posix()
    except OSError:
        pass
    return candidate.as_posix()


def _read_source_line(worktree_path: Path, rel_path: str, line_no: int | None) -> str:
    if line_no is None or line_no < 1:
        return ""
    wt_root = worktree_path.resolve()
    try:
        target = (wt_root / rel_path).resolve()
        if not target.is_relative_to(wt_root) or not target.is_file():
            return ""
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
        if line_no <= len(lines):
            return lines[line_no - 1].strip()
    except OSError:
        return ""
    return ""


def _is_forbidden_domain_import(module_name: str) -> bool:
    if not module_name:
        return False
    if module_name == "src.ports" or module_name.startswith("src.ports."):
        return True
    root = module_name.split(".", 1)[0]
    return root in _FORBIDDEN_DOMAIN_ROOTS


def _parse_junit_xml(junit_xml_path: Path) -> tuple[int, int, int, int]:
    tree = ET.parse(junit_xml_path)
    root = tree.getroot()

    tests = failures = errors = skipped = 0
    if root.tag == "testsuites":
        suites = root.findall("testsuite")
        if suites:
            for suite in suites:
                tests += int(suite.attrib.get("tests", 0))
                failures += int(suite.attrib.get("failures", 0))
                errors += int(suite.attrib.get("errors", 0))
                skipped += int(suite.attrib.get("skipped", 0))
        else:
            tests = int(root.attrib.get("tests", 0))
            failures = int(root.attrib.get("failures", 0))
            errors = int(root.attrib.get("errors", 0))
            skipped = int(root.attrib.get("skipped", 0))
    elif root.tag == "testsuite":
        tests = int(root.attrib.get("tests", 0))
        failures = int(root.attrib.get("failures", 0))
        errors = int(root.attrib.get("errors", 0))
        skipped = int(root.attrib.get("skipped", 0))
    else:
        raise ValueError(f"Unsupported JUnit XML root element: <{root.tag}>")

    if tests == 0:
        cases = root.findall(".//testcase")
        if cases:
            tests = len(cases)
            failures = len(root.findall(".//testcase/failure"))
            errors = len(root.findall(".//testcase/error"))
            skipped = len(root.findall(".//testcase/skipped"))

    return tests, failures, errors, skipped


class DeterministicHarnessRunner:
    """Runs deterministic test, SAST, secrets, skill hygiene, and AST boundary checks."""

    def __init__(
        self,
        semgrep_config: Path | None = None,
        run_trufflehog: bool = True,
        run_semgrep: bool = True,
        run_skillspector: bool = True,
        timeout_seconds: int = 45,
        use_docker_sandbox: bool = False,
        sandbox_image: str | None = None,
        scan_changed_files_only: bool = False,
    ) -> None:
        self.semgrep_config: Path = (
            semgrep_config
            if semgrep_config is not None
            else Path(__file__).resolve().parents[3] / "config" / "semgrep_rules.yml"
        )
        self.run_trufflehog = run_trufflehog
        self.run_semgrep = run_semgrep
        self.run_skillspector = run_skillspector
        self.timeout_seconds = timeout_seconds
        self.use_docker_sandbox = use_docker_sandbox
        self.sandbox_image = sandbox_image
        self.scan_changed_files_only = scan_changed_files_only

    def run(
        self,
        snapshot: PRSnapshot,
        junit_xml_path: Path | None = None,
        target_python: Path | None = None,
    ) -> DeterministicHarnessReport:
        """Execute all deterministic harness checks against an isolated PR snapshot."""
        pytest_result = self._run_pytest(snapshot, junit_xml_path, target_python)
        semgrep_result = self._run_semgrep(snapshot)
        secrets_result = self._run_trufflehog(snapshot)
        skills_result = self._run_skillspector(snapshot)
        architecture_checks = self._run_architecture_ast(snapshot)
        governance_warnings = self._collect_governance_warnings(snapshot)

        has_blocking_failures = pytest_result.status == "failed" or any(
            finding.severity in ("CRITICAL", "HIGH")
            for check in (semgrep_result, secrets_result, skills_result)
            for finding in check.findings
        )

        return DeterministicHarnessReport(
            pytest_result=pytest_result,
            semgrep_result=semgrep_result,
            secrets_result=secrets_result,
            skills_result=skills_result,
            architecture_checks=architecture_checks,
            governance_warnings=governance_warnings,
            has_blocking_failures=has_blocking_failures,
        )

    def _run_pytest(
        self,
        snapshot: PRSnapshot,
        junit_xml_path: Path | None,
        target_python: Path | None,
    ) -> DeterministicCheckResult:
        t0 = time.perf_counter()

        if junit_xml_path is not None and junit_xml_path.exists():
            try:
                tests, failures, errors, skipped = _parse_junit_xml(junit_xml_path)
            except (ET.ParseError, ValueError, OSError) as exc:
                return DeterministicCheckResult(
                    name="pytest",
                    status="error",
                    summary=f"Failed to parse JUnit XML '{junit_xml_path}': {exc}",
                    duration_ms=_elapsed_ms(t0),
                )

            if tests == 0:
                status: Literal["passed", "failed", "no_tests_found"] = "no_tests_found"
            elif failures + errors > 0:
                status = "failed"
            else:
                status = "passed"
            return DeterministicCheckResult(
                name="pytest",
                status=status,
                summary=(
                    f"JUnit XML: {tests} tests, {failures} failures, "
                    f"{errors} errors, {skipped} skipped."
                ),
                duration_ms=_elapsed_ms(t0),
            )

        tests_dir = snapshot.worktree_path / "tests"
        has_tests = tests_dir.is_dir() and (
            any(tests_dir.rglob("test_*.py")) or any(tests_dir.rglob("*_test.py"))
        )
        if not has_tests:
            return DeterministicCheckResult(
                name="pytest",
                status="no_tests_found",
                summary="No tests/ suite present in snapshot.",
                duration_ms=_elapsed_ms(t0),
            )

        if self.use_docker_sandbox:
            return run_pytest_in_docker_sandbox(
                snapshot.worktree_path,
                image=self.sandbox_image,
                timeout_seconds=max(self.timeout_seconds, 60),
            )

        if target_python is not None and target_python.exists():
            py_exe = target_python
        elif (snapshot.worktree_path / ".venv/bin/python").exists():
            py_exe = snapshot.worktree_path / ".venv/bin/python"
        else:
            py_exe = Path(sys.executable)

        env = _sanitized_subprocess_env({"PYTHONPATH": str(snapshot.worktree_path)})
        try:
            proc = subprocess.run(
                [str(py_exe), "-m", "pytest", "-q", "--tb=short"],
                cwd=snapshot.worktree_path,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return DeterministicCheckResult(
                name="pytest",
                status="error",
                summary=f"pytest timed out after {self.timeout_seconds}s.",
                duration_ms=_elapsed_ms(t0),
            )
        except OSError as exc:
            return DeterministicCheckResult(
                name="pytest",
                status="error",
                summary=f"pytest execution error: {exc}",
                duration_ms=_elapsed_ms(t0),
            )

        raw_output = (proc.stdout or proc.stderr or "").strip()
        tail = "\n".join(raw_output.splitlines()[-6:]) if raw_output else f"exit={proc.returncode}"
        safe_summary = redact_pii_and_secrets(tail).redacted_text[:500]

        if proc.returncode == 0:
            pytest_status: Literal["passed", "failed", "no_tests_found"] = "passed"
        elif proc.returncode == 5:
            pytest_status = "no_tests_found"
        else:
            pytest_status = "failed"

        return DeterministicCheckResult(
            name="pytest",
            status=pytest_status,
            summary=safe_summary,
            duration_ms=_elapsed_ms(t0),
        )

    def _run_semgrep(self, snapshot: PRSnapshot) -> DeterministicCheckResult:
        t0 = time.perf_counter()
        if not self.run_semgrep:
            return DeterministicCheckResult(
                name="semgrep",
                status="skipped",
                summary="Semgrep disabled.",
                duration_ms=_elapsed_ms(t0),
            )

        semgrep_bin = _resolve_binary("semgrep")
        if semgrep_bin is None:
            return DeterministicCheckResult(
                name="semgrep",
                status="skipped",
                summary="semgrep binary not found.",
                duration_ms=_elapsed_ms(t0),
            )

        if not self.semgrep_config.is_file():
            return DeterministicCheckResult(
                name="semgrep",
                status="skipped",
                summary=f"Semgrep config not found: {self.semgrep_config}",
                duration_ms=_elapsed_ms(t0),
            )

        if self.scan_changed_files_only:
            wt_root = snapshot.worktree_path.resolve()
            scan_dirs = []
            for rel in snapshot.changed_files:
                if not rel.endswith(".py"):
                    continue
                candidate = (wt_root / rel).resolve()
                if candidate.is_relative_to(wt_root) and candidate.is_file():
                    scan_dirs.append(candidate)
            if not scan_dirs:
                return DeterministicCheckResult(
                    name="semgrep",
                    status="skipped",
                    summary="No changed Python files in PR snapshot.",
                    duration_ms=_elapsed_ms(t0),
                )
        else:
            scan_dirs = [
                d
                for d in (snapshot.worktree_path / "src", snapshot.worktree_path / "scripts")
                if d.is_dir() and any(d.rglob("*.py"))
            ]
            if not scan_dirs:
                return DeterministicCheckResult(
                    name="semgrep",
                    status="skipped",
                    summary="No Python files under src/ or scripts/.",
                    duration_ms=_elapsed_ms(t0),
                )

        env = _sanitized_subprocess_env({"SEMGREP_SEND_METRICS": "off"})
        try:
            proc = subprocess.run(
                [
                    semgrep_bin,
                    "scan",
                    "--config",
                    str(self.semgrep_config),
                    "--json",
                    "--quiet",
                    *[str(d) for d in scan_dirs],
                ],
                cwd=snapshot.worktree_path,
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return DeterministicCheckResult(
                name="semgrep",
                status="error",
                summary=f"Semgrep timed out after {self.timeout_seconds}s.",
                duration_ms=_elapsed_ms(t0),
            )
        except OSError as exc:
            return DeterministicCheckResult(
                name="semgrep",
                status="error",
                summary=f"Semgrep execution error: {exc}",
                duration_ms=_elapsed_ms(t0),
            )

        try:
            payload = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError as exc:
            return DeterministicCheckResult(
                name="semgrep",
                status="error",
                summary=f"Invalid Semgrep JSON output: {exc}",
                duration_ms=_elapsed_ms(t0),
            )

        findings: list[Finding] = []
        for item in payload.get("results", []):
            raw_path = str(item.get("path", ""))
            rel_path = _relative_to_worktree(raw_path, snapshot.worktree_path)
            line_raw = item.get("start", {}).get("line")
            line_num = int(line_raw) if isinstance(line_raw, int) else None
            extra = item.get("extra") or {}
            sev_raw = str(extra.get("severity", "WARNING")).upper()
            severity = _SEMGREP_SEVERITY_MAP.get(sev_raw, "MEDIUM")

            raw_evidence = str(extra.get("lines", "")).strip()
            if not raw_evidence or raw_evidence == "requires login":
                raw_evidence = _read_source_line(snapshot.worktree_path, rel_path, line_num)
            evidence = redact_pii_and_secrets(raw_evidence).redacted_text[:300]
            message = redact_pii_and_secrets(str(extra.get("message", ""))).redacted_text

            findings.append(
                Finding(
                    severity=severity,
                    domain="security",
                    file_path=rel_path,
                    line=line_num,
                    title=str(item.get("check_id", "semgrep-finding")),
                    evidence=evidence or "Matched Semgrep rule.",
                    recommendation=message or "Remediate static analysis finding.",
                )
            )

        has_blocking = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
        return DeterministicCheckResult(
            name="semgrep",
            status="failed" if has_blocking else "passed",
            summary=f"Semgrep scanned {len(scan_dirs)} dir(s): {len(findings)} finding(s).",
            duration_ms=_elapsed_ms(t0),
            findings=findings,
        )

    def _run_trufflehog(self, snapshot: PRSnapshot) -> DeterministicCheckResult:
        t0 = time.perf_counter()
        if not self.run_trufflehog:
            return DeterministicCheckResult(
                name="secrets",
                status="skipped",
                summary="TruffleHog disabled.",
                duration_ms=_elapsed_ms(t0),
            )

        th_bin = _resolve_binary("trufflehog")
        if th_bin is None:
            return DeterministicCheckResult(
                name="secrets",
                status="skipped",
                summary="trufflehog binary not found.",
                duration_ms=_elapsed_ms(t0),
            )

        if self.scan_changed_files_only:
            wt_root = snapshot.worktree_path.resolve()
            targets = []
            for rel in snapshot.changed_files:
                candidate = (wt_root / rel).resolve()
                if candidate.is_relative_to(wt_root) and candidate.is_file():
                    targets.append(candidate)
        else:
            targets = [
                snapshot.worktree_path / name
                for name in _TRUFFLEHOG_TARGETS
                if (snapshot.worktree_path / name).exists()
            ]
        if not targets:
            return DeterministicCheckResult(
                name="secrets",
                status="skipped",
                summary="No scan targets present for TruffleHog.",
                duration_ms=_elapsed_ms(t0),
            )

        try:
            proc = subprocess.run(
                [
                    th_bin,
                    "filesystem",
                    "--only-verified",
                    "--json",
                    *[str(t) for t in targets],
                ],
                cwd=snapshot.worktree_path,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return DeterministicCheckResult(
                name="secrets",
                status="error",
                summary=f"TruffleHog timed out after {self.timeout_seconds}s.",
                duration_ms=_elapsed_ms(t0),
            )
        except OSError as exc:
            return DeterministicCheckResult(
                name="secrets",
                status="error",
                summary=f"TruffleHog execution error: {exc}",
                duration_ms=_elapsed_ms(t0),
            )

        findings: list[Finding] = []
        for raw_line in (proc.stdout or "").splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                entry = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict) or (
                "DetectorName" not in entry and "SourceMetadata" not in entry
            ):
                continue

            detector = str(entry.get("DetectorName", "UnknownDetector"))
            fs_meta = (
                entry.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
            )
            raw_file = str(fs_meta.get("file", ""))
            rel_path = (
                _relative_to_worktree(raw_file, snapshot.worktree_path)
                if raw_file
                else "<repository>"
            )
            line_val = fs_meta.get("line")
            line_num = int(line_val) if isinstance(line_val, int) and line_val > 0 else None

            safe_evidence = redact_pii_and_secrets(
                f"Verified secret detected by {detector} (raw secret redacted)."
            ).redacted_text
            findings.append(
                Finding(
                    severity="CRITICAL",
                    domain="security",
                    file_path=rel_path,
                    line=line_num,
                    title=f"Verified secret: {detector}",
                    evidence=safe_evidence,
                    recommendation="Revoke and rotate the credential immediately; inject via env.",
                )
            )

        return DeterministicCheckResult(
            name="secrets",
            status="failed" if findings else "passed",
            summary=f"TruffleHog scanned {len(targets)} target(s): {len(findings)} secret(s).",
            duration_ms=_elapsed_ms(t0),
            findings=findings,
        )

    def _run_skillspector(self, snapshot: PRSnapshot) -> DeterministicCheckResult:
        t0 = time.perf_counter()
        skills_dir = snapshot.worktree_path / ".agents" / "skills"
        if not self.run_skillspector:
            return DeterministicCheckResult(
                name="skills",
                status="skipped",
                summary="SkillSpector disabled.",
                duration_ms=_elapsed_ms(t0),
            )

        if not skills_dir.is_dir():
            return DeterministicCheckResult(
                name="skills",
                status="skipped",
                summary="No .agents/skills directory in snapshot.",
                duration_ms=_elapsed_ms(t0),
            )

        ss_bin = _resolve_binary("skillspector")
        if ss_bin is None:
            return DeterministicCheckResult(
                name="skills",
                status="skipped",
                summary="skillspector binary not found.",
                duration_ms=_elapsed_ms(t0),
            )

        findings: list[Finding] = []
        for entry in sorted(skills_dir.rglob("*")):
            if (entry.is_dir() and entry.name == "__pycache__") or (
                entry.is_file()
                and entry.suffix == ".pyc"
                and "__pycache__" not in entry.parts[:-1]
            ):
                rel = _relative_to_worktree(str(entry), snapshot.worktree_path)
                findings.append(
                    Finding(
                        severity="HIGH",
                        domain="security",
                        file_path=rel,
                        line=None,
                        title="skill-pycache-pollution",
                        evidence=f"Compiled Python artifact detected inside skill folder: {rel}",
                        recommendation="Remove __pycache__/ and *.pyc files from .agents/skills/.",
                    )
                )

        try:
            proc = subprocess.run(
                [
                    ss_bin,
                    "scan",
                    str(skills_dir),
                    "--recursive",
                    "--no-llm",
                    "--format",
                    "json",
                ],
                cwd=snapshot.worktree_path,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return DeterministicCheckResult(
                name="skills",
                status="error",
                summary=f"SkillSpector timed out after {self.timeout_seconds}s.",
                duration_ms=_elapsed_ms(t0),
                findings=findings,
            )
        except OSError as exc:
            return DeterministicCheckResult(
                name="skills",
                status="error",
                summary=f"SkillSpector execution error: {exc}",
                duration_ms=_elapsed_ms(t0),
                findings=findings,
            )

        try:
            payload = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError as exc:
            return DeterministicCheckResult(
                name="skills",
                status="error",
                summary=f"Invalid SkillSpector JSON output: {exc}",
                duration_ms=_elapsed_ms(t0),
                findings=findings,
            )

        skill_blocks: list[tuple[str, list[dict[str, object]]]] = []
        if isinstance(payload.get("skills"), list):
            for skill_entry in payload["skills"]:
                if not isinstance(skill_entry, dict):
                    continue
                skill_rel = str(skill_entry.get("path", "")).strip()
                issues = skill_entry.get("issues") or skill_entry.get("findings") or []
                if isinstance(issues, list):
                    skill_blocks.append((skill_rel, issues))
        else:
            top_issues = payload.get("issues") or payload.get("findings") or []
            if isinstance(top_issues, list):
                skill_blocks.append(("", top_issues))

        for skill_rel, issues in skill_blocks:
            for issue in issues:
                if not isinstance(issue, dict):
                    continue
                sev_raw = str(issue.get("severity", "MEDIUM")).upper()
                severity: _Severity = (
                    sev_raw if sev_raw in _VALID_SEVERITIES else "MEDIUM"  # type: ignore[assignment]
                )
                loc = issue.get("location")
                loc_dict = loc if isinstance(loc, dict) else {}
                loc_file = str(loc_dict.get("file") or issue.get("file_path") or "").strip()
                if loc_file and skill_rel:
                    file_path = _relative_to_worktree(
                        str(skills_dir / skill_rel / loc_file),
                        snapshot.worktree_path,
                    )
                elif loc_file:
                    file_path = _relative_to_worktree(
                        str(skills_dir / loc_file),
                        snapshot.worktree_path,
                    )
                else:
                    file_path = ".agents/skills"

                raw_line = loc_dict.get("start_line") or issue.get("line")
                line_num = int(raw_line) if isinstance(raw_line, int) else None
                title = str(
                    issue.get("pattern")
                    or issue.get("category")
                    or issue.get("id")
                    or "skillspector-finding"
                )
                raw_ev = str(
                    issue.get("finding")
                    or issue.get("code_snippet")
                    or issue.get("explanation")
                    or ""
                )
                safe_ev = redact_pii_and_secrets(raw_ev).redacted_text[:300]
                raw_rec = str(
                    issue.get("remediation")
                    or issue.get("recommendation")
                    or "Review and remediate skill hygiene finding."
                )
                safe_rec = redact_pii_and_secrets(raw_rec).redacted_text

                findings.append(
                    Finding(
                        severity=severity,
                        domain="security",
                        file_path=file_path,
                        line=line_num,
                        title=title,
                        evidence=safe_ev or "Matched SkillSpector rule.",
                        recommendation=safe_rec,
                    )
                )

        has_blocking = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
        return DeterministicCheckResult(
            name="skills",
            status="failed" if has_blocking else "passed",
            summary=f"SkillSpector scanned .agents/skills: {len(findings)} finding(s).",
            duration_ms=_elapsed_ms(t0),
            findings=findings,
        )

    def _run_architecture_ast(self, snapshot: PRSnapshot) -> DeterministicCheckResult:
        t0 = time.perf_counter()
        domain_dir = snapshot.worktree_path / "src" / "domain"
        if not domain_dir.is_dir():
            return DeterministicCheckResult(
                name="architecture_ast",
                status="skipped",
                summary="No src/domain directory in snapshot.",
                duration_ms=_elapsed_ms(t0),
            )

        findings: list[Finding] = []
        py_files = sorted(domain_dir.rglob("*.py"))
        for py_file in py_files:
            rel_path = _relative_to_worktree(str(py_file), snapshot.worktree_path)
            source = py_file.read_text(encoding="utf-8", errors="replace")
            try:
                tree = ast.parse(source, filename=rel_path)
            except SyntaxError:
                continue

            for node in ast.walk(tree):
                imported_targets: list[str] = []
                if isinstance(node, ast.Import):
                    imported_targets.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    mod = node.module or ""
                    if mod:
                        imported_targets.append(mod)
                    if mod == "src":
                        imported_targets.extend(f"src.{alias.name}" for alias in node.names)
                    elif node.level > 0 and (
                        "ports" in mod.split(".")
                        or (not mod and any(alias.name == "ports" for alias in node.names))
                    ):
                        imported_targets.append("ports")

                for target in imported_targets:
                    if _is_forbidden_domain_import(target):
                        findings.append(
                            Finding(
                                severity="HIGH",
                                domain="architecture",
                                file_path=rel_path,
                                line=node.lineno,
                                title=f"Hexagonal boundary violation: {target}",
                                evidence=(
                                    f"Domain module '{rel_path}' imports infrastructure "
                                    f"module '{target}'."
                                ),
                                recommendation=(
                                    "Define a Protocol/ABC in src/domain/ and inject the "
                                    "concrete adapter from src/ports/."
                                ),
                            )
                        )

        return DeterministicCheckResult(
            name="architecture_ast",
            status="failed" if findings else "passed",
            summary=(
                f"AST Hexagonal check scanned {len(py_files)} file(s): "
                f"{len(findings)} violation(s)."
            ),
            duration_ms=_elapsed_ms(t0),
            findings=findings,
        )

    def _collect_governance_warnings(self, snapshot: PRSnapshot) -> list[str]:
        warnings: list[str] = []
        src_changed = any(
            p.startswith("src/") or "/src/" in p for p in snapshot.changed_files
        )
        tests_changed = any(
            p.startswith("tests/") or "/tests/" in p for p in snapshot.changed_files
        )
        if src_changed and not tests_changed:
            warnings.append(
                "Production files under src/ changed with zero corresponding changes in tests/."
            )

        wt_root = snapshot.worktree_path.resolve()
        for rel in snapshot.changed_files:
            if not rel.endswith(".md"):
                continue
            try:
                candidate = (wt_root / rel).resolve()
                if not candidate.is_relative_to(wt_root) or not candidate.is_file():
                    continue
                if "file://" in candidate.read_text(encoding="utf-8", errors="replace"):
                    warnings.append(
                        f"Markdown file '{rel}' contains non-portable 'file://' URI."
                    )
            except OSError:
                continue

        return warnings
