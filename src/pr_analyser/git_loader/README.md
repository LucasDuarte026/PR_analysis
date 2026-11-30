# `git_loader` Module (Time-Travel & CI Snapshot Loader)

## Objective
Load Pull Request diffs and repository snapshots safely without mutating the target repository or leaking future commits during chronological Time-Travel replay.

## Files & Responsibilities
- **`__init__.py`**: Exports `list_merged_prs`, `build_diff_for_range`, `open_pr_snapshot`, and `open_ref_snapshot`.
- **`time_travel.py`**: Extracts merged PR references (`list_merged_prs`), mounts detached temporary `git worktree` directories in `/tmp/pr_analyser_wt_*` with guaranteed `finally` cleanup, computes `--numstat`/`--name-status` metadata, excludes bulk vendor/compiled artifacts from raw patch text, and enforces prioritized `max_diff_chars` Smart Diff Budgeting.

## Strict Auto-Documentation Directive
Whenever bulk-exclusion patterns, diff priority tiers, or worktree lifecycle flags change, update this `README.md` and [../../../docs/architecture.md](../../../docs/architecture.md).

## Dependencies
- Depends on `pr_analyser.schemas` (`MergedPRRef`, `DiffFileStat`, `PRSnapshot`) and the system `git` binary via explicit argument lists (`shell=False`).

## Future Enhancements
- Add optional shallow-ref fetch helper for CI runners checking out fork PR head SHAs.
