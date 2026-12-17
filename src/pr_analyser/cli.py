"""Multi-mode CLI for PR_analyser (replay, ci-comment, hitl-demo, serve, recomment)."""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import uuid
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.types import Command

from pr_analyser.config_profile import load_repo_profile
from pr_analyser.git_loader.time_travel import (
    list_merged_prs,
    open_pr_snapshot,
    open_ref_snapshot,
)
from pr_analyser.graph.state import PRAnalyserState
from pr_analyser.graph.workflow import build_pr_analyser_graph
from pr_analyser.llm.client import (
    CascadingLLMClient,
    DeterministicHeuristicLLMClient,
    LLMProtocol,
)
from pr_analyser.publishers.github_poster import GitHubCommentPoster
from pr_analyser.rag.rules_index import RulesVectorIndex
from pr_analyser.security.pii_redactor import redact_pii_and_secrets

_PROJECT_ROOT = Path(__file__).resolve().parents[2]
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _default_kb_dir() -> Path:
    return _PROJECT_ROOT / "knowledge_base"


def _infer_rag_scope(worktree_path: Path, repo_hint: str) -> str:
    """Infer RAG scope from ``.pr-analyser.yml`` or repository name hint."""
    profile, _ = load_repo_profile(worktree_path)
    has_explicit_profile = any(
        (worktree_path / name).exists() or (worktree_path / name).is_symlink()
        for name in (".pr-analyser.yml", ".pr_analyser.yml")
    )
    if not has_explicit_profile and "message_integration" in repo_hint.lower():
        return "message_integration"
    return profile.rag_scope


def _build_llm_client(offline: bool) -> LLMProtocol:
    """Return offline heuristic LLM client or live cascading NIM client."""
    return DeterministicHeuristicLLMClient() if offline else CascadingLLMClient()


def _rules_db_has_chunks(db_path: Path) -> bool:
    if not db_path.is_file() or db_path.stat().st_size == 0:
        return False
    try:
        with sqlite3.connect(db_path) as conn:
            row = conn.execute(
                "SELECT COUNT(*) FROM chunks"
            ).fetchone()
            meta_row = conn.execute(
                "SELECT COUNT(*) FROM vectorizer_meta"
            ).fetchone()
        return bool(row and int(row[0]) > 0 and meta_row and int(meta_row[0]) > 0)
    except sqlite3.Error:
        return False


def _ensure_rules_index(db_path: Path, kb_dir: Path) -> RulesVectorIndex:
    """Ensure the SQLite TF-IDF rules vector index is populated from ``kb_dir``."""
    index = RulesVectorIndex(db_path)
    if not _rules_db_has_chunks(db_path) and kb_dir.is_dir():
        index.build_from_directory(kb_dir)
    return index


def _detect_target_python(repo: Path, target_python: Path | None) -> Path | None:
    if target_python is not None:
        return target_python
    candidate = repo / ".venv" / "bin" / "python"
    return candidate if candidate.is_file() else None


def _has_blocking_failures(harness_report: dict[str, Any]) -> bool:
    pytest_res = harness_report.get("pytest_result")
    return bool(harness_report.get("has_blocking_failures")) or (
        isinstance(pytest_res, dict) and pytest_res.get("status") == "failed"
    )


def _summarize_run(
    pr_number: int,
    merged_at: str,
    title: str,
    thread_id: str,
    final_state: dict[str, Any],
) -> dict[str, Any]:
    verdict_data = final_state.get("judge_verdict") or {}
    harness_report = final_state.get("harness_report") or {}
    telemetry_events = final_state.get("telemetry_events") or []
    redaction_summary = final_state.get("redaction_summary") or {}

    pytest_res = harness_report.get("pytest_result")
    test_battery = (
        str(pytest_res.get("status") or "unknown")
        if isinstance(pytest_res, dict)
        else str(verdict_data.get("test_battery_status") or "unknown")
    )

    models_used = sorted(
        {
            str(ev.get("model_used"))
            for ev in telemetry_events
            if isinstance(ev, dict) and ev.get("model_used")
        }
    )
    latency_ms = round(
        sum(float(ev.get("latency_ms", 0.0)) for ev in telemetry_events if isinstance(ev, dict)),
        2,
    )
    prompt_tokens = sum(
        int(ev.get("prompt_tokens", 0)) for ev in telemetry_events if isinstance(ev, dict)
    )
    completion_tokens = sum(
        int(ev.get("completion_tokens", 0)) for ev in telemetry_events if isinstance(ev, dict)
    )

    agg_redactions = {str(k): int(v) for k, v in redaction_summary.items()}
    for ev in telemetry_events:
        if not isinstance(ev, dict):
            continue
        ev_red = ev.get("redaction_counts")
        if isinstance(ev_red, dict):
            for key, val in ev_red.items():
                agg_redactions[str(key)] = max(agg_redactions.get(str(key), 0), int(val))

    findings = verdict_data.get("findings") or []
    return {
        "pr_number": pr_number,
        "date": merged_at[:10] if merged_at else "N/A",
        "title": title,
        "thread_id": thread_id,
        "test_battery": test_battery,
        "verdict": str(verdict_data.get("verdict") or "COMMENT"),
        "findings_count": len(findings),
        "models_used": models_used,
        "latency_ms": latency_ms,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "redactions": sum(agg_redactions.values()),
        "redaction_counts": agg_redactions,
    }


def _render_timeline_markdown(
    repo: Path,
    offline: bool,
    records: list[dict[str, Any]],
) -> str:
    lines: list[str] = [
        "# PR_analyser Time-Travel Replay Timeline",
        "",
        f"- **Repository:** `{repo}`",
        f"- **PRs Replayed:** {len(records)}",
        f"- **LLM Mode:** `{'offline-heuristic' if offline else 'live-cascade'}`",
        "",
        (
            "| PR# | Date | Title | Test Battery | Verdict | Findings | Models | "
            "Latency ms | Redactions |"
        ),
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for rec in records:
        safe_title = str(rec["title"]).replace("|", "\\|").replace("\n", " ")
        models_str = ", ".join(rec["models_used"]) or "none"
        lines.append(
            f"| #{rec['pr_number']} | {rec['date']} | {safe_title} | "
            f"`{rec['test_battery']}` | `{rec['verdict']}` | {rec['findings_count']} | "
            f"`{models_str}` | {rec['latency_ms']:.1f} | {rec['redactions']} |"
        )
    return redact_pii_and_secrets("\n".join(lines) + "\n").redacted_text


def _cmd_replay(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    checkpoint_db = Path(args.db) if args.db else out_dir / "checkpoints.sqlite3"
    checkpoint_db.parent.mkdir(parents=True, exist_ok=True)
    rules_db = checkpoint_db.parent / "rules_index.sqlite3"
    kb_dir = Path(args.kb_dir) if args.kb_dir else _default_kb_dir()

    rules_index = _ensure_rules_index(rules_db, kb_dir)
    llm_client = _build_llm_client(bool(args.offline))
    target_python = _detect_target_python(repo, args.target_python)

    all_prs = list_merged_prs(repo)
    if args.pr is not None:
        selected = [pr for pr in all_prs if pr.pr_number == args.pr]
    else:
        selected = [
            pr for pr in all_prs if args.start_pr <= pr.pr_number <= args.end_pr
        ]

    if not selected:
        raise ValueError(f"No merged PRs matched selection in '{repo}'.")

    records: list[dict[str, Any]] = []
    with SqliteSaver.from_conn_string(str(checkpoint_db)) as checkpointer:
        graph = build_pr_analyser_graph(
            llm_client=llm_client,
            rules_index=rules_index,
            checkpointer=checkpointer,
            target_python=target_python,
        )
        for pr_ref in selected:
            thread_id = f"replay-pr-{pr_ref.pr_number}"
            with open_pr_snapshot(repo, pr_ref) as snapshot:
                initial_state: PRAnalyserState = {
                    "pr_meta": pr_ref.model_dump(),
                    "worktree_path": str(snapshot.worktree_path),
                    "changed_files": list(snapshot.changed_files),
                    "file_stats": [s.model_dump() for s in snapshot.file_stats],
                    "rag_scope": _infer_rag_scope(snapshot.worktree_path, str(repo)),
                    "raw_diff": snapshot.diff_patch,
                    "require_human_approval": False,
                }
                final_state = graph.invoke(
                    initial_state,
                    config={"configurable": {"thread_id": thread_id}},
                )

            comment_md = str(final_state.get("final_comment_md") or "")
            review_path = out_dir / f"pr_{pr_ref.pr_number:02d}_review.md"
            review_path.write_text(comment_md, encoding="utf-8")
            records.append(
                _summarize_run(
                    pr_number=pr_ref.pr_number,
                    merged_at=pr_ref.merged_at,
                    title=pr_ref.title,
                    thread_id=thread_id,
                    final_state=final_state,
                )
            )

    timeline_path = out_dir / "message_integration_timeline.md"
    timeline_path.write_text(
        _render_timeline_markdown(repo, bool(args.offline), records),
        encoding="utf-8",
    )

    verdict_counts: dict[str, int] = {}
    for rec in records:
        v = str(rec["verdict"])
        verdict_counts[v] = verdict_counts.get(v, 0) + 1

    metrics_payload = {
        "repo": str(repo),
        "offline": bool(args.offline),
        "total_prs": len(records),
        "verdict_counts": verdict_counts,
        "total_latency_ms": round(sum(float(r["latency_ms"]) for r in records), 2),
        "total_prompt_tokens": sum(int(r["prompt_tokens"]) for r in records),
        "total_completion_tokens": sum(int(r["completion_tokens"]) for r in records),
        "total_redactions": sum(int(r["redactions"]) for r in records),
        "prs": records,
    }
    metrics_path = out_dir / "metrics_summary.json"
    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    print(json.dumps(metrics_payload, indent=2))
    return 0


def _cmd_ci_comment(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    out_file = Path(args.out_file)
    out_file.parent.mkdir(parents=True, exist_ok=True)

    github_repo = args.github_repo or os.environ.get("GITHUB_REPOSITORY", "")
    github_token = os.environ.get("GITHUB_TOKEN", "")
    if args.post:
        if args.pr_number <= 0:
            raise ValueError("--pr-number must be > 0 when --post is enabled.")
        if not github_repo.strip():
            raise ValueError("--github-repo or GITHUB_REPOSITORY is required with --post.")
        if not github_token.strip():
            raise ValueError("GITHUB_TOKEN environment variable is required with --post.")

    checkpoint_db = Path(args.db) if args.db else out_file.parent / "checkpoints.sqlite3"
    checkpoint_db.parent.mkdir(parents=True, exist_ok=True)
    rules_db = checkpoint_db.parent / "rules_index.sqlite3"
    kb_dir = Path(args.kb_dir) if args.kb_dir else _default_kb_dir()

    rules_index = _ensure_rules_index(rules_db, kb_dir)
    llm_client = _build_llm_client(bool(args.offline))
    target_python = _detect_target_python(repo, args.target_python)

    thread_id = (
        f"ci-pr-{args.pr_number}"
        if args.pr_number > 0
        else f"ci-ref-{args.head_ref[:12]}"
    )

    with open_ref_snapshot(
        repo,
        args.base_ref,
        args.head_ref,
        pr_number=args.pr_number,
    ) as snapshot:
        with SqliteSaver.from_conn_string(str(checkpoint_db)) as checkpointer:
            graph = build_pr_analyser_graph(
                llm_client=llm_client,
                rules_index=rules_index,
                checkpointer=checkpointer,
                junit_xml_path=args.junit_xml,
                target_python=target_python,
            )
            initial_state: PRAnalyserState = {
                "pr_meta": snapshot.pr_ref.model_dump(),
                "worktree_path": str(snapshot.worktree_path),
                "changed_files": list(snapshot.changed_files),
                "file_stats": [s.model_dump() for s in snapshot.file_stats],
                "rag_scope": _infer_rag_scope(
                    snapshot.worktree_path,
                    github_repo or str(repo),
                ),
                "raw_diff": snapshot.diff_patch,
                "require_human_approval": False,
            }
            final_state = graph.invoke(
                initial_state,
                config={"configurable": {"thread_id": thread_id}},
            )

    comment_md = str(final_state.get("final_comment_md") or "")
    out_file.write_text(comment_md, encoding="utf-8")

    post_result: dict[str, Any] | None = None
    if args.post:
        poster = GitHubCommentPoster()
        post_result = poster.upsert_pr_comment(
            repo=github_repo,
            pr_number=args.pr_number,
            body=comment_md,
            token=github_token,
        )

    verdict = str((final_state.get("judge_verdict") or {}).get("verdict") or "COMMENT")
    summary = {
        "thread_id": thread_id,
        "pr_number": args.pr_number,
        "verdict": verdict,
        "out_file": str(out_file),
        "posted": post_result,
    }
    print(json.dumps(summary, indent=2))

    if args.fail_on_changes_requested and verdict == "REQUEST_CHANGES":
        return 1
    return 0


def _cmd_hitl_demo(args: argparse.Namespace) -> int:
    repo = Path(args.repo)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    checkpoint_db = Path(args.db) if args.db else out_dir / "checkpoints.sqlite3"
    checkpoint_db.parent.mkdir(parents=True, exist_ok=True)
    rules_db = checkpoint_db.parent / "rules_index.sqlite3"
    kb_dir = Path(args.kb_dir) if args.kb_dir else _default_kb_dir()

    rules_index = _ensure_rules_index(rules_db, kb_dir)
    llm_client = _build_llm_client(bool(args.offline))
    target_python = _detect_target_python(repo, None)

    matches = [pr for pr in list_merged_prs(repo) if pr.pr_number == args.pr]
    if not matches:
        raise ValueError(f"PR #{args.pr} not found in '{repo}'.")
    pr_ref = matches[0]

    thread_id = f"hitl-demo-pr-{args.pr}-{uuid.uuid4().hex[:6]}"
    thread_cfg = {"configurable": {"thread_id": thread_id}}

    with open_pr_snapshot(repo, pr_ref) as snapshot:
        with SqliteSaver.from_conn_string(str(checkpoint_db)) as checkpointer:
            graph = build_pr_analyser_graph(
                llm_client=llm_client,
                rules_index=rules_index,
                checkpointer=checkpointer,
                target_python=target_python,
            )
            paused_state = graph.invoke(
                {
                    "pr_meta": pr_ref.model_dump(),
                    "worktree_path": str(snapshot.worktree_path),
                    "changed_files": list(snapshot.changed_files),
                    "file_stats": [s.model_dump() for s in snapshot.file_stats],
                    "rag_scope": _infer_rag_scope(snapshot.worktree_path, str(repo)),
                    "raw_diff": snapshot.diff_patch,
                    "require_human_approval": True,
                },
                config=thread_cfg,
            )

            interrupts = paused_state.get("__interrupt__") or []
            interrupt_values = [getattr(item, "value", item) for item in interrupts]
            print(
                json.dumps(
                    {
                        "event": "paused",
                        "thread_id": thread_id,
                        "interrupt": interrupt_values,
                    },
                    default=str,
                )
            )

            blocking = _has_blocking_failures(paused_state.get("harness_report") or {})
            requested_override = (
                "APPROVE" if args.decision == "approve" else "REQUEST_CHANGES"
            )
            effective_override = (
                "REQUEST_CHANGES" if blocking else requested_override
            )
            resume_payload = {
                "action": args.decision,
                "reviewer": "CLI-HITL-Demo",
                "override_verdict": effective_override,
            }
            resumed_state = graph.invoke(Command(resume=resume_payload), config=thread_cfg)

    comment_md = str(resumed_state.get("final_comment_md") or "")
    out_path = out_dir / f"hitl_demo_pr_{args.pr:02d}.md"
    out_path.write_text(comment_md, encoding="utf-8")

    verdict_data = resumed_state.get("judge_verdict") or {}
    summary = {
        "event": "resumed",
        "thread_id": thread_id,
        "pr_number": args.pr,
        "verdict": verdict_data.get("verdict"),
        "test_battery_status": verdict_data.get("test_battery_status"),
        "human_decision": resumed_state.get("human_decision", {}),
        "hard_harness_override": blocking and args.decision == "approve",
        "output_file": str(out_path),
    }
    print(json.dumps(summary, indent=2, default=str))
    return 0


def _cmd_inspect_thread(args: argparse.Namespace) -> int:
    db_path = Path(args.db)
    if not db_path.is_file():
        raise FileNotFoundError(f"Checkpoint database not found: {db_path}")

    rules_index = RulesVectorIndex(db_path.parent / "rules_index.sqlite3")
    with SqliteSaver.from_conn_string(str(db_path)) as checkpointer:
        graph = build_pr_analyser_graph(
            llm_client=DeterministicHeuristicLLMClient(),
            rules_index=rules_index,
            checkpointer=checkpointer,
        )
        snapshot = graph.get_state({"configurable": {"thread_id": args.thread_id}})

    values = snapshot.values if isinstance(snapshot.values, dict) else {}
    summary = {
        "thread_id": args.thread_id,
        "next": list(snapshot.next) if snapshot.next else [],
        "pr_meta": values.get("pr_meta", {}),
        "judge_verdict": values.get("judge_verdict", {}),
        "validation_attempts": values.get("validation_attempts", 0),
        "human_decision": values.get("human_decision", {}),
        "telemetry_count": len(values.get("telemetry_events", [])),
    }
    print(json.dumps(summary, indent=2, default=str))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from pr_analyser.server.webhook_app import WebhookServerConfig, create_webhook_app

    config = WebhookServerConfig.from_env(
        jobs_db_path=Path(args.db) if args.db else None,
        kb_dir=Path(args.kb_dir) if args.kb_dir else None,
        repo_cache_dir=Path(args.cache_dir) if args.cache_dir else None,
        use_docker_sandbox=not bool(args.no_docker_sandbox),
        sandbox_image=args.sandbox_image,
        offline=bool(args.offline),
        post_comments=not bool(args.no_post),
    )
    app = create_webhook_app(config)
    uvicorn.run(app, host=str(args.host), port=int(args.port), log_level="info")
    return 0


def _cmd_queue_status(args: argparse.Namespace) -> int:
    from pr_analyser.server.queue import WebhookJobQueue

    db_path = Path(args.db)
    if not db_path.is_file():
        raise FileNotFoundError(f"Webhook jobs database not found: {db_path}")

    queue = WebhookJobQueue(db_path)
    payload = {
        "db": str(db_path),
        "counts": queue.counts_by_status(),
        "recent": [job.to_dict() for job in queue.list_recent(limit=int(args.limit))],
    }
    print(redact_pii_and_secrets(json.dumps(payload, indent=2)).redacted_text)
    return 0


def _fetch_github_pr_metadata(
    repo: str,
    pr_number: int,
    token: str | None = None,
    *,
    api_base: str = "https://api.github.com",
    http_request: Callable[..., Any] | None = None,
) -> dict[str, str]:
    """Fetch base/head SHAs, base ref, and title for a GitHub Pull Request."""
    clean_repo = (repo or "").strip()
    if not _REPO_SLUG_RE.match(clean_repo) or any(
        seg in (".", "..") or ".." in seg or seg.startswith((".", "-")) or seg.endswith((".", "-"))
        for seg in clean_repo.split("/")
    ):
        raise ValueError(f"Invalid GitHub repository '{clean_repo}'; expected 'owner/name'.")
    if pr_number <= 0:
        raise ValueError(f"PR number must be positive, got {pr_number}.")

    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token and token.strip():
        headers["Authorization"] = f"Bearer {token.strip()}"

    url = f"{api_base.rstrip('/')}/repos/{clean_repo}/pulls/{pr_number}"
    req_fn = http_request if http_request is not None else httpx.request
    try:
        response = req_fn("GET", url, headers=headers, timeout=20)
    except (httpx.HTTPError, TimeoutError, OSError) as exc:
        safe_err = redact_pii_and_secrets(str(exc)).redacted_text[:240]
        raise RuntimeError(f"GitHub PR metadata request failed: {safe_err}") from None

    status_code = int(getattr(response, "status_code", 200))
    if status_code >= 400:
        safe_detail = redact_pii_and_secrets(str(getattr(response, "text", ""))).redacted_text[:240]
        raise RuntimeError(f"GitHub PR metadata returned HTTP {status_code}: {safe_detail}")

    data = response.json()
    if not isinstance(data, dict):
        raise RuntimeError("Unexpected GitHub PR metadata payload; expected JSON object.")

    base_obj = data.get("base") if isinstance(data.get("base"), dict) else {}
    head_obj = data.get("head") if isinstance(data.get("head"), dict) else {}
    base_sha = str(base_obj.get("sha") or "").strip()
    head_sha = str(head_obj.get("sha") or "").strip()
    if not base_sha or not head_sha:
        raise RuntimeError("GitHub PR metadata missing base.sha or head.sha.")

    return {
        "base_sha": base_sha,
        "head_sha": head_sha,
        "base_ref": str(base_obj.get("ref") or "").strip(),
        "title": str(data.get("title") or "").strip(),
    }


def _resolve_recomment_token(repo: str, *, dry_run: bool) -> str | None:
    """Resolve GitHub App installation token (preferred) or GITHUB_TOKEN for recomment."""
    from pr_analyser.github_app.auth import GitHubAppAuth
    from pr_analyser.server.webhook_app import _read_setting

    app_id = _read_setting("GITHUB_APP_ID")
    raw_key_path = _read_setting("GITHUB_APP_PRIVATE_KEY_PATH")
    if app_id and raw_key_path:
        key_path = Path(raw_key_path).expanduser()
        if key_path.is_file():
            auth = GitHubAppAuth(app_id=app_id, private_key_path=key_path)
            installation_id = auth.get_repo_installation_id(repo)
            return auth.get_installation_token(installation_id)

    fallback_token = _read_setting("GITHUB_TOKEN")
    if fallback_token:
        return fallback_token

    if not dry_run:
        raise RuntimeError(
            "No GitHub App credentials or GITHUB_TOKEN available to post PR comment."
        )
    return None


def _cmd_recomment(args: argparse.Namespace) -> int:
    from pr_analyser.git_loader.repo_cache import RepoCache
    from pr_analyser.harness.runner import DeterministicHarnessRunner

    repo = str(args.repo).strip()
    pr_number = int(args.pr)
    dry_run = bool(args.dry_run)

    token = _resolve_recomment_token(repo, dry_run=dry_run)
    pr_meta = _fetch_github_pr_metadata(repo, pr_number, token=token)

    db_path = Path(args.db) if args.db else Path("reports/checkpoints.sqlite3")
    kb_dir = Path(args.kb_dir) if args.kb_dir else _default_kb_dir()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    rules_index = _ensure_rules_index(db_path.parent / "rules_index.sqlite3", kb_dir)

    repo_cache = RepoCache(args.cache_dir)
    harness = DeterministicHarnessRunner(
        use_docker_sandbox=not bool(args.no_docker_sandbox),
        sandbox_image=args.sandbox_image,
        scan_changed_files_only=True,
    )
    llm_client = _build_llm_client(bool(args.offline))
    thread_id = (
        f"{repo}#pr-{pr_number}@{pr_meta['head_sha'][:12]}"
        f"#manual-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}"
    )

    with repo_cache.open_pr_worktree(
        repo_full_name=repo,
        pr_number=pr_number,
        base_sha=pr_meta["base_sha"],
        head_sha=pr_meta["head_sha"],
        token=token,
        base_ref=pr_meta["base_ref"] or None,
        title=pr_meta["title"],
    ) as snapshot:
        with SqliteSaver.from_conn_string(str(db_path)) as checkpointer:
            graph = build_pr_analyser_graph(
                llm_client=llm_client,
                rules_index=rules_index,
                harness_runner=harness,
                checkpointer=checkpointer,
            )
            initial_state: PRAnalyserState = {
                "pr_meta": snapshot.pr_ref.model_dump(),
                "worktree_path": str(snapshot.worktree_path),
                "changed_files": list(snapshot.changed_files),
                "file_stats": [s.model_dump() for s in snapshot.file_stats],
                "rag_scope": _infer_rag_scope(snapshot.worktree_path, repo),
                "raw_diff": snapshot.diff_patch,
                "require_human_approval": False,
            }
            final_state = graph.invoke(
                initial_state,
                config={"configurable": {"thread_id": thread_id}},
            )

    comment_md = str(final_state.get("final_comment_md") or "")
    verdict = str((final_state.get("judge_verdict") or {}).get("verdict") or "COMMENT")

    if args.out_file is not None:
        out_path = Path(args.out_file)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(comment_md, encoding="utf-8")

    if dry_run:
        post_res: dict[str, Any] = {"action": "dry_run", "comment_id": None, "html_url": ""}
    else:
        post_res = GitHubCommentPoster().upsert_pr_comment(
            repo=repo,
            pr_number=pr_number,
            body=comment_md,
            token=token,
        )

    summary = {
        "action": post_res.get("action"),
        "comment_id": post_res.get("comment_id"),
        "html_url": post_res.get("html_url", ""),
        "verdict": verdict,
        "thread_id": thread_id,
        "repo": repo,
        "pr_number": pr_number,
        "out_file": str(args.out_file) if args.out_file is not None else None,
    }
    print(redact_pii_and_secrets(json.dumps(summary, indent=2, default=str)).redacted_text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level ArgumentParser for ``pr_analyser.cli``."""
    parser = argparse.ArgumentParser(
        prog="pr_analyser",
        description="Stateful LangGraph Pull Request Reviewer & CI Test-Battery Commenter.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    replay_p = subparsers.add_parser(
        "replay",
        help="Replay historical merged PRs chronologically via detached git worktrees.",
    )
    replay_p.add_argument("--repo", type=Path, required=True)
    replay_p.add_argument("--pr", type=int, default=None)
    replay_p.add_argument("--start-pr", type=int, default=1)
    replay_p.add_argument("--end-pr", type=int, default=16)
    replay_p.add_argument("--out-dir", type=Path, default=Path("reports"))
    replay_p.add_argument("--db", type=Path, default=None)
    replay_p.add_argument("--kb-dir", type=Path, default=None)
    replay_p.add_argument("--target-python", type=Path, default=None)
    replay_p.add_argument("--offline", action="store_true")

    ci_p = subparsers.add_parser(
        "ci-comment",
        help="Analyze a PR diff range, render sticky Markdown comment, and optionally post.",
    )
    ci_p.add_argument("--repo", type=Path, default=Path("."))
    ci_p.add_argument("--base-ref", type=str, required=True)
    ci_p.add_argument("--head-ref", type=str, required=True)
    ci_p.add_argument("--pr-number", type=int, default=0)
    ci_p.add_argument("--junit-xml", type=Path, default=None)
    ci_p.add_argument("--target-python", type=Path, default=None)
    ci_p.add_argument("--out-file", type=Path, default=Path("reports/ci_comment.md"))
    ci_p.add_argument("--db", type=Path, default=None)
    ci_p.add_argument("--kb-dir", type=Path, default=None)
    ci_p.add_argument("--post", action="store_true")
    ci_p.add_argument("--github-repo", type=str, default=None)
    ci_p.add_argument("--offline", action="store_true")
    ci_p.add_argument("--fail-on-changes-requested", action="store_true")

    hitl_p = subparsers.add_parser(
        "hitl-demo",
        help="Demonstrate LangGraph SqliteSaver interrupt() pause and Command(resume=...).",
    )
    hitl_p.add_argument("--repo", type=Path, required=True)
    hitl_p.add_argument("--pr", type=int, default=12)
    hitl_p.add_argument("--db", type=Path, default=None)
    hitl_p.add_argument("--kb-dir", type=Path, default=None)
    hitl_p.add_argument(
        "--decision",
        choices=("approve", "request_changes"),
        default="approve",
    )
    hitl_p.add_argument("--out-dir", type=Path, default=Path("reports"))
    hitl_p.add_argument("--offline", action="store_true")

    inspect_p = subparsers.add_parser(
        "inspect-thread",
        help="Inspect persisted LangGraph checkpoint state for a thread_id.",
    )
    inspect_p.add_argument("--db", type=Path, required=True)
    inspect_p.add_argument("--thread-id", type=str, required=True)

    serve_p = subparsers.add_parser(
        "serve",
        help="Run the local GitHub App webhook centralizer on 127.0.0.1:8787.",
    )
    serve_p.add_argument("--host", type=str, default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8787)
    serve_p.add_argument("--db", type=Path, default=Path("reports/webhook_jobs.sqlite3"))
    serve_p.add_argument("--kb-dir", type=Path, default=None)
    serve_p.add_argument("--cache-dir", type=Path, default=None)
    serve_p.add_argument("--sandbox-image", type=str, default=None)
    serve_p.add_argument("--no-docker-sandbox", action="store_true")
    serve_p.add_argument("--no-post", action="store_true")
    serve_p.add_argument("--offline", action="store_true")

    queue_p = subparsers.add_parser(
        "queue-status",
        help="Show counts and recent jobs from the local webhook SQLite queue.",
    )
    queue_p.add_argument("--db", type=Path, default=Path("reports/webhook_jobs.sqlite3"))
    queue_p.add_argument("--limit", type=int, default=20)

    recomment_p = subparsers.add_parser(
        "recomment",
        help="Manually re-run PR_analyser on a GitHub PR and overwrite its sticky comment.",
    )
    recomment_p.add_argument("--repo", type=str, required=True)
    recomment_p.add_argument("--pr", type=int, required=True)
    recomment_p.add_argument("--out-file", type=Path, default=None)
    recomment_p.add_argument("--db", type=Path, default=None)
    recomment_p.add_argument("--kb-dir", type=Path, default=None)
    recomment_p.add_argument("--cache-dir", type=Path, default=None)
    recomment_p.add_argument("--sandbox-image", type=str, default=None)
    recomment_p.add_argument("--no-docker-sandbox", action="store_true")
    recomment_p.add_argument("--offline", action="store_true")
    recomment_p.add_argument("--dry-run", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command == "replay":
        return _cmd_replay(args)
    if args.command == "ci-comment":
        return _cmd_ci_comment(args)
    if args.command == "hitl-demo":
        return _cmd_hitl_demo(args)
    if args.command == "inspect-thread":
        return _cmd_inspect_thread(args)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "queue-status":
        return _cmd_queue_status(args)
    if args.command == "recomment":
        return _cmd_recomment(args)
    parser.error(f"Unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
