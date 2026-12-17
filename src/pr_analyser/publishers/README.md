# `publishers` Module (Sticky PR Comment Renderer & GitHub Poster)

## Objective
Render auditable, LGPD-safe Markdown PR review reports with explicit CI test-battery status and upsert them idempotently to GitHub Pull Requests.

## Files & Responsibilities
- **`__init__.py`**: Exports `STICKY_COMMENT_MARKER`, `STICKY_MARKER`, `render_sticky_pr_comment`, and `GitHubCommentPoster`.
- **`markdown_comment.py`**: Formats sticky comments starting with `<!-- pr-analyser-sticky-comment -->`, including verdict header, `## GitHub Actions & Test Battery Status` (with conditional `Ruff Static Lint` row when `harness_report["lint_result"]` is a dict), severity-sorted `## Prioritized Findings`, `## Specialist Summaries`, `## Telemetry & LGPD Audit`, and final `redact_pii_and_secrets()` pass.
- **`github_poster.py`**: Implements `GitHubCommentPoster.upsert_pr_comment()` supporting `dry_run_path` output and `GET` -> `PATCH` / `POST` sticky upsert against GitHub REST API v2022-11-28 without ever leaking `GITHUB_TOKEN`.

## Strict Auto-Documentation Directive
Whenever sticky comment sections, markers, or GitHub API endpoints change, update this `README.md` and `tests/test_f04_cli_and_github.py`.

## Dependencies
- Depends on `pr_analyser.security.redact_pii_and_secrets` and `httpx`.

## Future Enhancements
- Support inline PR diff review comments on exact changed lines in addition to the top-level sticky summary.
