"""Isolated ephemeral Docker sandbox for running untrusted PR pytest suites."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from pr_analyser.schemas import DeterministicCheckResult
from pr_analyser.security.pii_redactor import redact_pii_and_secrets

DEFAULT_SANDBOX_IMAGE = "pr-analyser-sandbox:py312"


def _minimal_docker_env() -> dict[str, str]:
    env: dict[str, str] = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    if os.environ.get("DOCKER_HOST"):
        env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
    return env


def build_docker_pytest_command(
    worktree_path: Path,
    *,
    image: str = DEFAULT_SANDBOX_IMAGE,
    docker_bin: str = "docker",
) -> list[str]:
    """Build a hardened, network-isolated, read-only ``docker run`` command for pytest."""
    resolved_wt = Path(worktree_path).resolve()
    return [
        docker_bin,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=256m",
        "--memory=1g",
        "--cpus=1",
        "--pids-limit=128",
        "--security-opt=no-new-privileges",
        "--user",
        "65534:65534",
        "-v",
        f"{resolved_wt}:/workspace:ro",
        "-w",
        "/workspace",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "HOME=/tmp",
        "-e",
        "PYTHONPATH=/workspace",
        image,
        "python",
        "-m",
        "pytest",
        "-q",
        "--tb=short",
        "-o",
        "cache_dir=/tmp/pytest_cache",
    ]


def run_pytest_in_docker_sandbox(
    worktree_path: Path,
    *,
    image: str | None = None,
    timeout_seconds: int = 60,
    runner: Callable[..., Any] | None = None,
) -> DeterministicCheckResult:
    """Execute ``pytest`` inside an isolated ephemeral Docker container (no host secrets)."""
    t0 = time.perf_counter()
    resolved_image = (
        (image or os.environ.get("PR_ANALYSER_SANDBOX_IMAGE") or DEFAULT_SANDBOX_IMAGE).strip()
    )

    if runner is None:
        docker_bin = shutil.which("docker")
        if docker_bin is None:
            return DeterministicCheckResult(
                name="pytest",
                status="skipped",
                summary="Docker binary not found; skipped isolated sandbox pytest.",
                duration_ms=int((time.perf_counter() - t0) * 1000),
            )

        inspect_proc = subprocess.run(
            [docker_bin, "image", "inspect", resolved_image],
            env=_minimal_docker_env(),
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if inspect_proc.returncode != 0:
            return DeterministicCheckResult(
                name="pytest",
                status="skipped",
                summary=(
                    f"Docker sandbox image '{resolved_image}' not built locally "
                    "(run 'make build-sandbox')."
                ),
                duration_ms=int((time.perf_counter() - t0) * 1000),
            )
    else:
        docker_bin = "docker"

    cmd = build_docker_pytest_command(
        worktree_path,
        image=resolved_image,
        docker_bin=docker_bin,
    )
    exec_fn = runner if runner is not None else subprocess.run

    try:
        proc = exec_fn(
            cmd,
            env=_minimal_docker_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return DeterministicCheckResult(
            name="pytest",
            status="error",
            summary=f"Docker sandbox pytest timed out after {timeout_seconds}s.",
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )
    except OSError as exc:
        return DeterministicCheckResult(
            name="pytest",
            status="error",
            summary=f"Docker sandbox execution error: {exc}",
            duration_ms=int((time.perf_counter() - t0) * 1000),
        )

    raw_output = (getattr(proc, "stdout", "") or getattr(proc, "stderr", "") or "").strip()
    tail = (
        "\n".join(raw_output.splitlines()[-6:])
        if raw_output
        else f"exit={getattr(proc, 'returncode', 1)}"
    )
    safe_summary = redact_pii_and_secrets(tail).redacted_text[:500]
    returncode = int(getattr(proc, "returncode", 1))

    if returncode == 0:
        status: Literal["passed", "failed", "no_tests_found"] = "passed"
    elif returncode == 5:
        status = "no_tests_found"
    else:
        status = "failed"

    return DeterministicCheckResult(
        name="pytest",
        status=status,
        summary=f"[docker-sandbox] {safe_summary}",
        duration_ms=int((time.perf_counter() - t0) * 1000),
    )
