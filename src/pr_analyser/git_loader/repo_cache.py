"""Multi-repository bare Git cache with ephemeral GIT_ASKPASS auth and PR worktree mounting."""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import threading
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from pr_analyser.git_loader.time_travel import open_ref_snapshot
from pr_analyser.schemas import PRSnapshot
from pr_analyser.security.pii_redactor import redact_pii_and_secrets

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SHA_OR_REF_RE = re.compile(r"^[A-Za-z0-9_./~^@{}-]+$")
_DEFAULT_CACHE_DIR = Path.home() / ".cache" / "pr_analyser" / "repos"


def _safe_git_error(raw: str) -> str:
    scrubbed = redact_pii_and_secrets(raw).redacted_text
    # Also strip any Base64 basic auth header if git echoes config flags
    scrubbed = re.sub(
        r"(?i)AUTHORIZATION:\s*basic\s+[A-Za-z0-9+/=]+",
        "AUTHORIZATION: basic [REDACTED_SECRET]",
        scrubbed,
    )
    return scrubbed.replace("\n", " ").strip()[:300]


def _validate_repo_slug(repo_full_name: str) -> tuple[str, str]:
    clean = (repo_full_name or "").strip()
    if not _REPO_SLUG_RE.match(clean):
        raise ValueError(
            f"Invalid GitHub repository slug '{clean}'; expected 'owner/repo'."
        )
    owner, name = clean.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."} or ".." in owner or ".." in name:
        raise ValueError(f"Unsafe repository slug '{clean}'.")
    return owner, name


def _validate_git_ref(ref: str, label: str) -> str:
    clean = (ref or "").strip()
    if not clean or clean.startswith("-") or not _SHA_OR_REF_RE.match(clean):
        raise ValueError(f"Invalid Git {label}: '{clean}'.")
    return clean


@contextmanager
def _git_askpass_env(token: str | None, remote_url: str) -> Iterator[dict[str, str]]:
    clean_token = (token or "").strip()
    if not clean_token or not remote_url.startswith("https://"):
        yield {}
        return

    fd, script_path = tempfile.mkstemp(
        prefix="pr_analyser_askpass_",
        suffix=".sh",
        dir="/tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(
                "#!/bin/sh\n"
                'case "$1" in\n'
                '  *Username*) printf \'%s\\n\' "x-access-token" ;;\n'
                '  *) printf \'%s\\n\' "$PR_ANALYSER_GIT_TOKEN" ;;\n'
                "esac\n"
            )
        os.chmod(script_path, 0o700)
        yield {
            "GIT_ASKPASS": script_path,
            "PR_ANALYSER_GIT_TOKEN": clean_token,
        }
    finally:
        try:
            os.unlink(script_path)
        except OSError:
            pass


def _validate_remote_url(
    url: str,
    allowed_hosts: frozenset[str] = frozenset({"github.com"}),
) -> str:
    clean = (url or "").strip()
    if not clean or clean.startswith("-"):
        raise ValueError(f"Invalid Git remote URL: '{clean}'.")

    if (
        "://" not in clean
        and not clean.startswith("git@")
        and not clean.lower().startswith(("file:", "http:", "https:", "ssh:", "git:", "ftp:"))
    ):
        if Path(clean).expanduser().resolve().is_dir():
            return clean
        raise ValueError(f"Local Git remote path does not exist: '{clean}'.")

    parsed = urllib.parse.urlsplit(clean)
    allowed = {h.lower() for h in allowed_hosts}
    if parsed.scheme != "https":
        raise ValueError(f"Disallowed Git remote scheme '{parsed.scheme}'; expected 'https'.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Git remote URL must not contain embedded credentials.")
    if (parsed.hostname or "").lower() not in allowed:
        raise ValueError(f"Disallowed Git remote host '{parsed.hostname}'.")
    path_invalid = not re.match(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", parsed.path)
    if path_invalid or ".." in parsed.path.split("/"):
        raise ValueError(f"Invalid Git remote path '{parsed.path}'.")
    return clean


def _run_git_safe(
    args: list[str],
    *,
    repo_path: Path | None = None,
    extra_env: dict[str, str] | None = None,
    timeout: int = 120,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    cmd = ["git"]
    if repo_path is not None:
        cmd.extend(["-C", str(repo_path)])
    cmd.extend(args)

    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "GIT_TERMINAL_PROMPT": "0",
    }
    if extra_env:
        env.update(extra_env)
        env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            cmd,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Git command timed out after {timeout}s.") from None

    if check and proc.returncode != 0:
        detail = _safe_git_error(proc.stderr or proc.stdout or f"exit={proc.returncode}")
        raise RuntimeError(f"Git command failed (exit={proc.returncode}): {detail}")
    return proc


class RepoCache:
    """Thread-safe bare Git mirror cache for multi-repository PR analysis."""

    def __init__(self, cache_dir: Path | str | None = None) -> None:
        resolved = (
            Path(cache_dir).expanduser()
            if cache_dir is not None
            else Path(
                os.environ.get("PR_ANALYSER_REPO_CACHE_DIR", str(_DEFAULT_CACHE_DIR))
            ).expanduser()
        )
        self.cache_dir: Path = resolved
        self._locks_guard = threading.Lock()
        self._repo_locks: dict[str, threading.Lock] = {}

    def _lock_for(self, repo_full_name: str) -> threading.Lock:
        with self._locks_guard:
            lock = self._repo_locks.get(repo_full_name)
            if lock is None:
                lock = threading.Lock()
                self._repo_locks[repo_full_name] = lock
            return lock

    def bare_repo_path(self, repo_full_name: str) -> Path:
        """Return the confined bare repository path for ``owner/repo``."""
        owner, name = _validate_repo_slug(repo_full_name)
        target = (self.cache_dir / owner / f"{name}.git").resolve()
        root = self.cache_dir.resolve()
        if not target.is_relative_to(root):
            raise ValueError(f"Resolved repository cache path escapes root: '{repo_full_name}'.")
        return target

    def sync_pr_refs(
        self,
        repo_full_name: str,
        pr_number: int,
        base_sha: str,
        head_sha: str,
        *,
        token: str | None = None,
        base_ref: str | None = None,
        remote_url: str | None = None,
    ) -> tuple[Path, str]:
        """Ensure bare clone exists, fetch PR/base refs, and return ``(bare_path, merge_base)``."""
        owner, name = _validate_repo_slug(repo_full_name)
        clean_base = _validate_git_ref(base_sha, "base_sha")
        clean_head = _validate_git_ref(head_sha, "head_sha")
        if pr_number <= 0:
            raise ValueError(f"pr_number must be positive, got {pr_number}.")

        raw_url = (remote_url or f"https://github.com/{owner}/{name}.git").strip()
        url = _validate_remote_url(raw_url)
        bare_path = self.bare_repo_path(repo_full_name)

        with self._lock_for(f"{owner}/{name}"), _git_askpass_env(token, url) as askpass_env:
            if not (bare_path / "HEAD").is_file():
                bare_path.parent.mkdir(parents=True, exist_ok=True)
                _run_git_safe(["clone", "--bare", url, str(bare_path)], extra_env=askpass_env)

            # Fetch PR head ref (works on GitHub remotes); fall back to fetching SHAs/branches.
            pr_refspec = f"+refs/pull/{pr_number}/head:refs/pull/{pr_number}/head"
            pr_fetch = _run_git_safe(
                ["fetch", "--no-tags", "origin", pr_refspec],
                repo_path=bare_path,
                extra_env=askpass_env,
                check=False,
            )
            if pr_fetch.returncode != 0:
                _run_git_safe(
                    ["fetch", "--no-tags", "origin", clean_head],
                    repo_path=bare_path,
                    extra_env=askpass_env,
                    check=False,
                )

            if base_ref:
                clean_base_ref = _validate_git_ref(base_ref, "base_ref")
                _run_git_safe(
                    [
                        "fetch",
                        "--no-tags",
                        "origin",
                        f"+refs/heads/{clean_base_ref}:refs/heads/{clean_base_ref}",
                    ],
                    repo_path=bare_path,
                    extra_env=askpass_env,
                    check=False,
                )

            # Ensure both base_sha and head_sha objects exist locally; fetch by SHA if missing.
            for sha in (clean_base, clean_head):
                has_obj = _run_git_safe(
                    ["cat-file", "-e", f"{sha}^{{commit}}"],
                    repo_path=bare_path,
                    check=False,
                )
                if has_obj.returncode != 0:
                    _run_git_safe(
                        ["fetch", "--no-tags", "origin", sha],
                        repo_path=bare_path,
                        extra_env=askpass_env,
                        check=False,
                    )

            # Compute merge-base so diffs match GitHub's three-dot (base...head) view.
            mb_proc = _run_git_safe(
                ["merge-base", clean_base, clean_head],
                repo_path=bare_path,
                check=False,
            )
            effective_base = mb_proc.stdout.strip() if mb_proc.returncode == 0 else clean_base
            if not effective_base:
                effective_base = clean_base

        return bare_path, effective_base

    @contextmanager
    def open_pr_worktree(
        self,
        repo_full_name: str,
        pr_number: int,
        base_sha: str,
        head_sha: str,
        *,
        token: str | None = None,
        base_ref: str | None = None,
        title: str = "",
        remote_url: str | None = None,
        max_diff_chars: int = 24000,
    ) -> Iterator[PRSnapshot]:
        """Sync refs into the bare mirror and yield an isolated ``/tmp/`` PR snapshot."""
        bare_path, effective_base = self.sync_pr_refs(
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            token=token,
            base_ref=base_ref,
            remote_url=remote_url,
        )
        with open_ref_snapshot(
            bare_path,
            effective_base,
            head_sha,
            pr_number=pr_number,
            title=title or f"{repo_full_name} PR #{pr_number}",
            max_diff_chars=max_diff_chars,
        ) as snapshot:
            yield snapshot
