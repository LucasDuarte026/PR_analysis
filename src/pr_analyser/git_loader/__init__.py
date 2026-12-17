"""Time-Travel Git worktree loader and Smart Diff Budgeting."""

from pr_analyser.git_loader.repo_cache import RepoCache
from pr_analyser.git_loader.time_travel import (
    build_diff_for_range,
    list_merged_prs,
    open_pr_snapshot,
    open_ref_snapshot,
)

__all__ = [
    "RepoCache",
    "build_diff_for_range",
    "list_merged_prs",
    "open_pr_snapshot",
    "open_ref_snapshot",
]
