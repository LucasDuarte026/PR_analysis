"""Non-destructive Time-Travel Git worktree loader with Smart Diff Budgeting."""

import re
import shutil
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

from pr_analyser.schemas import DiffFileStat, MergedPRRef, PRSnapshot

_PR_NUMBER_RE = re.compile(r"#(\d+)")
_TRUNCATION_MARKER = "\n... [diff truncated due to max_diff_chars budget]"
_DIFF_CHUNK_SIZE = 40


def _run_git(
    repo_path: Path,
    args: list[str],
    *,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Execute a read/worktree Git command scoped to ``repo_path``."""
    return subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=check,
    )


def _is_bulk_path(path: str) -> bool:
    """Return True when a path belongs to bulk export, vendor, or compiled artifacts."""
    posix = PurePosixPath(path)
    parts = posix.parts
    if any(
        part == ".agents_export"
        or part == "html_compiled"
        or part.startswith("agents_corporativo")
        for part in parts
    ):
        return True
    name = posix.name
    if name in {".coverage", "package-lock.json"}:
        return True
    return name.endswith((".min.js", ".min.css"))


def _priority_tier(path: str) -> int:
    """Return Smart Diff Budgeting priority tier (lower is higher priority)."""
    posix = PurePosixPath(path)
    name = posix.name
    if path.startswith("src/") or "/src/" in path:
        return 0
    if path.startswith("scripts/") or "/scripts/" in path:
        return 1
    if (
        name.startswith("Dockerfile")
        or name.startswith("docker-compose")
        or name in {"requirements.txt", "pyproject.toml"}
    ):
        return 2
    if path.startswith(".agents/skills/") or "/.agents/skills/" in path:
        return 3
    if path.startswith("tests/") or "/tests/" in path:
        return 4
    if path.startswith("docs/") or "/docs/" in path:
        return 5
    return 6


def _parse_numstat(raw: str) -> dict[str, tuple[int, int]]:
    stats: dict[str, tuple[int, int]] = {}
    for entry in raw.split("\0"):
        if not entry:
            continue
        parts = entry.split("\t", 2)
        if len(parts) != 3:
            continue
        add_raw, del_raw, path = parts
        additions = int(add_raw) if add_raw.isdigit() else 0
        deletions = int(del_raw) if del_raw.isdigit() else 0
        stats[path] = (additions, deletions)
    return stats


def _parse_name_status(raw: str) -> list[tuple[str, str]]:
    tokens = [tok for tok in raw.split("\0") if tok != ""]
    pairs: list[tuple[str, str]] = []
    idx = 0
    while idx + 1 < len(tokens):
        status = tokens[idx]
        path = tokens[idx + 1]
        pairs.append((status, path))
        idx += 2
    return pairs


def _extract_path_from_diff_header(header_line: str) -> str:
    rest = header_line[len("diff --git ") :]
    mid = (len(rest) - 1) // 2
    if (
        len(rest) >= 6
        and rest[mid : mid + 1] == " "
        and rest.startswith("a/")
        and rest[mid + 1 :].startswith("b/")
        and rest[2:mid] == rest[mid + 3 :]
    ):
        return rest[2:mid]
    if " b/" in rest:
        return rest.split(" b/", 1)[1]
    return rest


def _split_diff_by_file(diff_text: str) -> dict[str, str]:
    patches: dict[str, str] = {}
    current_path: str | None = None
    current_lines: list[str] = []

    for line in diff_text.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current_path is not None:
                patches[current_path] = "".join(current_lines).rstrip("\n")
            current_path = _extract_path_from_diff_header(line.rstrip("\r\n"))
            current_lines = [line]
        elif current_path is not None:
            current_lines.append(line)

    if current_path is not None:
        patches[current_path] = "".join(current_lines).rstrip("\n")

    return patches


def list_merged_prs(repo_path: Path) -> list[MergedPRRef]:
    """Extract merged PR references chronologically sorted by PR number."""
    repo = Path(repo_path)
    res = _run_git(repo, ["log", "--merges", "--reverse", "--format=%H|%P|%cI|%s"])
    prs: list[MergedPRRef] = []

    for line in res.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("|", 3)
        if len(parts) != 4:
            continue
        merge_sha, parents_str, merged_at, subject = parts
        parents = parents_str.strip().split()
        if len(parents) != 2:
            continue
        match = _PR_NUMBER_RE.search(subject)
        if match is None:
            continue
        prs.append(
            MergedPRRef(
                pr_number=int(match.group(1)),
                merge_sha=merge_sha.strip(),
                base_sha=parents[0],
                head_sha=parents[1],
                merged_at=merged_at.strip(),
                title=subject.strip(),
            )
        )

    prs.sort(key=lambda pr: pr.pr_number)
    return prs


def build_diff_for_range(
    repo_path: Path,
    base_sha: str,
    head_sha: str,
    max_diff_chars: int = 24000,
) -> tuple[list[str], list[DiffFileStat], int, str, bool]:
    """Compute file stats and a priority-budgeted diff patch for ``base_sha..head_sha``."""
    repo = Path(repo_path)
    numstat_res = _run_git(
        repo,
        [
            "-c",
            "core.quotePath=false",
            "diff",
            "--numstat",
            "--no-renames",
            "-z",
            base_sha,
            head_sha,
        ],
    )
    status_res = _run_git(
        repo,
        [
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-status",
            "--no-renames",
            "-z",
            base_sha,
            head_sha,
        ],
    )

    numstats = _parse_numstat(numstat_res.stdout)
    status_pairs = _parse_name_status(status_res.stdout)

    changed_files: list[str] = []
    file_stats: list[DiffFileStat] = []
    seen: set[str] = set()

    for status, path in status_pairs:
        seen.add(path)
        changed_files.append(path)
        additions, deletions = numstats.get(path, (0, 0))
        file_stats.append(
            DiffFileStat(
                path=path,
                additions=additions,
                deletions=deletions,
                status=status,
                excluded_bulk=_is_bulk_path(path),
            )
        )

    for path, (additions, deletions) in numstats.items():
        if path in seen:
            continue
        changed_files.append(path)
        file_stats.append(
            DiffFileStat(
                path=path,
                additions=additions,
                deletions=deletions,
                status="M",
                excluded_bulk=_is_bulk_path(path),
            )
        )

    excluded_bulk_files = sum(1 for stat in file_stats if stat.excluded_bulk)
    non_bulk_sorted = sorted(
        (stat.path for stat in file_stats if not stat.excluded_bulk),
        key=lambda p: (_priority_tier(p), p),
    )

    if max_diff_chars <= 0:
        return changed_files, file_stats, excluded_bulk_files, "", bool(non_bulk_sorted)

    if not non_bulk_sorted:
        return changed_files, file_stats, excluded_bulk_files, "", False

    chunks: list[str] = []
    used = 0
    diff_truncated = False

    for start in range(0, len(non_bulk_sorted), _DIFF_CHUNK_SIZE):
        batch = non_bulk_sorted[start : start + _DIFF_CHUNK_SIZE]
        diff_res = _run_git(
            repo,
            [
                "-c",
                "core.quotePath=false",
                "diff",
                "--no-renames",
                base_sha,
                head_sha,
                "--",
                *batch,
            ],
        )
        patches_by_path = _split_diff_by_file(diff_res.stdout)

        for path in batch:
            patch = patches_by_path.get(path, "")
            if not patch:
                continue
            sep = "\n" if chunks else ""
            needed = len(sep) + len(patch)
            if used + needed <= max_diff_chars:
                chunks.append(sep + patch)
                used += needed
            else:
                diff_truncated = True
                remaining = max_diff_chars - used - len(sep)
                if remaining > len(_TRUNCATION_MARKER):
                    allowed = remaining - len(_TRUNCATION_MARKER)
                    chunks.append(sep + patch[:allowed] + _TRUNCATION_MARKER)
                elif not chunks and max_diff_chars > 0:
                    chunks.append(patch[:max_diff_chars])
                break

        if diff_truncated:
            break

    diff_patch = "".join(chunks)
    return changed_files, file_stats, excluded_bulk_files, diff_patch, diff_truncated


@contextmanager
def open_pr_snapshot(
    repo_path: Path,
    pr_ref: MergedPRRef,
    max_diff_chars: int = 24000,
) -> Iterator[PRSnapshot]:
    """Mount a detached ``/tmp/`` git worktree at ``pr_ref.head_sha`` and clean up on exit."""
    repo = Path(repo_path)
    wt_path = Path(f"/tmp/pr_analyser_wt_{pr_ref.pr_number}_{uuid.uuid4().hex[:8]}")

    try:
        _run_git(repo, ["worktree", "add", "--detach", str(wt_path), pr_ref.head_sha])
        changed_files, file_stats, excluded_bulk, diff_patch, diff_truncated = (
            build_diff_for_range(
                repo,
                pr_ref.base_sha,
                pr_ref.head_sha,
                max_diff_chars=max_diff_chars,
            )
        )
        yield PRSnapshot(
            pr_ref=pr_ref,
            worktree_path=wt_path,
            changed_files=changed_files,
            file_stats=file_stats,
            excluded_bulk_files=excluded_bulk,
            diff_patch=diff_patch,
            diff_truncated=diff_truncated,
        )
    finally:
        _run_git(repo, ["worktree", "remove", "--force", str(wt_path)], check=False)
        shutil.rmtree(wt_path, ignore_errors=True)
        _run_git(repo, ["worktree", "prune"], check=False)


@contextmanager
def open_ref_snapshot(
    repo_path: Path,
    base_sha: str,
    head_sha: str,
    pr_number: int = 0,
    title: str = "",
    max_diff_chars: int = 24000,
) -> Iterator[PRSnapshot]:
    """Mount a detached ``/tmp/`` git worktree for arbitrary ``base_sha..head_sha`` refs."""
    pr_ref = MergedPRRef(
        pr_number=pr_number,
        merge_sha=head_sha,
        base_sha=base_sha,
        head_sha=head_sha,
        merged_at="",
        title=title or f"Ref {base_sha[:7]}..{head_sha[:7]}",
    )
    with open_pr_snapshot(repo_path, pr_ref, max_diff_chars=max_diff_chars) as snapshot:
        yield snapshot
