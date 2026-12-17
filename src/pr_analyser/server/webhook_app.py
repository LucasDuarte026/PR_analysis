"""FastAPI GitHub App webhook server with HMAC-SHA256 verification and background worker."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from dotenv import dotenv_values
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from langgraph.checkpoint.sqlite import SqliteSaver

from pr_analyser.config_profile import load_repo_profile
from pr_analyser.git_loader.repo_cache import RepoCache
from pr_analyser.github_app.auth import GitHubAppAuth
from pr_analyser.graph.state import PRAnalyserState
from pr_analyser.graph.workflow import build_pr_analyser_graph
from pr_analyser.harness.runner import DeterministicHarnessRunner
from pr_analyser.llm.client import (
    CascadingLLMClient,
    DeterministicHeuristicLLMClient,
    LLMProtocol,
)
from pr_analyser.publishers.github_poster import GitHubCommentPoster
from pr_analyser.rag.rules_index import RulesVectorIndex
from pr_analyser.security.pii_redactor import redact_pii_and_secrets
from pr_analyser.server.queue import ReviewJob, WebhookJobQueue

logger = logging.getLogger("pr_analyser.webhook")

_PROJECT_ROOT = Path(__file__).resolve().parents[3]
_PROJECT_ENV_PATH = _PROJECT_ROOT / ".env"
_SUPPORTED_PR_ACTIONS = frozenset({"opened", "synchronize", "reopened"})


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


def _read_setting(name: str, env_path: Path = _PROJECT_ENV_PATH) -> str:
    env_val = os.environ.get(name)
    if env_val and env_val.strip():
        return env_val.strip()
    if env_path.is_file():
        values = dotenv_values(env_path)
        raw = values.get(name)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return ""


def verify_github_signature(
    secret: str,
    body: bytes,
    signature_header: str | None,
) -> bool:
    """Validate GitHub ``X-Hub-Signature-256`` header using constant-time HMAC-SHA256."""
    if not secret or not signature_header:
        return False
    provided = signature_header.strip()
    if not provided.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(
        secret.encode("utf-8"),
        body,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, provided)


def _rules_db_ready(db_path: Path) -> bool:
    if not db_path.is_file() or db_path.stat().st_size == 0:
        return False
    try:
        with sqlite3.connect(db_path) as conn:
            c_row = conn.execute("SELECT COUNT(*) FROM chunks").fetchone()
            m_row = conn.execute("SELECT COUNT(*) FROM vectorizer_meta").fetchone()
        return bool(c_row and int(c_row[0]) > 0 and m_row and int(m_row[0]) > 0)
    except sqlite3.Error:
        return False


def _ensure_rules_index(db_path: Path, kb_dir: Path) -> RulesVectorIndex:
    index = RulesVectorIndex(db_path)
    if not _rules_db_ready(db_path) and kb_dir.is_dir():
        index.build_from_directory(kb_dir)
    return index


@dataclass
class WebhookServerConfig:
    """Runtime settings for the local PR_analyser GitHub App webhook server."""

    webhook_secret: str
    github_app_id: str = ""
    github_app_private_key_path: Path | None = None
    jobs_db_path: Path = _PROJECT_ROOT / "reports" / "webhook_jobs.sqlite3"
    checkpoints_db_path: Path = _PROJECT_ROOT / "reports" / "checkpoints.sqlite3"
    rules_db_path: Path = _PROJECT_ROOT / "reports" / "rules_index.sqlite3"
    kb_dir: Path = _PROJECT_ROOT / "knowledge_base"
    repo_cache_dir: Path | None = None
    use_docker_sandbox: bool = True
    sandbox_image: str | None = None
    offline: bool = False
    post_comments: bool = True
    skip_draft_prs: bool = True
    poll_interval_seconds: float = 1.0

    @classmethod
    def from_env(
        cls,
        *,
        jobs_db_path: Path | None = None,
        kb_dir: Path | None = None,
        repo_cache_dir: Path | None = None,
        use_docker_sandbox: bool = True,
        sandbox_image: str | None = None,
        offline: bool = False,
        post_comments: bool = True,
    ) -> WebhookServerConfig:
        """Load configuration from ``os.environ`` and ``PR_analyser/.env``."""
        secret = _read_setting("GITHUB_WEBHOOK_SECRET")
        if not secret:
            raise ValueError(
                "GITHUB_WEBHOOK_SECRET is required to run the webhook server."
            )
        app_id = _read_setting("GITHUB_APP_ID")
        raw_key_path = _read_setting("GITHUB_APP_PRIVATE_KEY_PATH")
        key_path = Path(raw_key_path).expanduser() if raw_key_path else None

        resolved_jobs_db = jobs_db_path or (_PROJECT_ROOT / "reports" / "webhook_jobs.sqlite3")
        resolved_kb = kb_dir or (_PROJECT_ROOT / "knowledge_base")
        raw_cache = _read_setting("PR_ANALYSER_REPO_CACHE_DIR")
        resolved_cache = (
            repo_cache_dir
            if repo_cache_dir is not None
            else (Path(raw_cache).expanduser() if raw_cache else None)
        )
        resolved_image = sandbox_image or _read_setting("PR_ANALYSER_SANDBOX_IMAGE") or None

        return cls(
            webhook_secret=secret,
            github_app_id=app_id,
            github_app_private_key_path=key_path,
            jobs_db_path=resolved_jobs_db,
            checkpoints_db_path=resolved_jobs_db.parent / "checkpoints.sqlite3",
            rules_db_path=resolved_jobs_db.parent / "rules_index.sqlite3",
            kb_dir=resolved_kb,
            repo_cache_dir=resolved_cache,
            use_docker_sandbox=use_docker_sandbox,
            sandbox_image=resolved_image,
            offline=offline,
            post_comments=post_comments,
        )


def process_review_job(
    job: ReviewJob,
    *,
    config: WebhookServerConfig,
    auth: GitHubAppAuth | None,
    repo_cache: RepoCache,
    llm_client: LLMProtocol,
    rules_index: RulesVectorIndex,
    poster: GitHubCommentPoster,
) -> str:
    """Execute one queued PR review job end-to-end and optionally post the sticky comment."""
    token: str | None = None
    if auth is not None:
        token = auth.get_installation_token(job.installation_id)
    elif _read_setting("GITHUB_TOKEN"):
        token = _read_setting("GITHUB_TOKEN")

    if config.post_comments and not token:
        raise RuntimeError(
            "No GitHub App credentials or GITHUB_TOKEN available to post PR comment."
        )

    thread_id = f"{job.repo_full_name}#pr-{job.pr_number}@{job.head_sha[:12]}"
    harness = DeterministicHarnessRunner(
        use_docker_sandbox=config.use_docker_sandbox,
        sandbox_image=config.sandbox_image,
        scan_changed_files_only=True,
    )

    with repo_cache.open_pr_worktree(
        repo_full_name=job.repo_full_name,
        pr_number=job.pr_number,
        base_sha=job.base_sha,
        head_sha=job.head_sha,
        token=token,
        base_ref=job.base_ref or None,
        title=job.pr_title,
    ) as snapshot:
        config.checkpoints_db_path.parent.mkdir(parents=True, exist_ok=True)
        with SqliteSaver.from_conn_string(str(config.checkpoints_db_path)) as checkpointer:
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
                "rag_scope": _infer_rag_scope(snapshot.worktree_path, job.repo_full_name),
                "raw_diff": snapshot.diff_patch,
                "require_human_approval": False,
            }
            final_state = graph.invoke(
                initial_state,
                config={"configurable": {"thread_id": thread_id}},
            )

    comment_md = str(final_state.get("final_comment_md") or "")
    verdict = str((final_state.get("judge_verdict") or {}).get("verdict") or "COMMENT")

    if config.post_comments and token:
        poster.upsert_pr_comment(
            repo=job.repo_full_name,
            pr_number=job.pr_number,
            body=comment_md,
            token=token,
        )

    return verdict


def create_webhook_app(
    config: WebhookServerConfig,
    *,
    queue: WebhookJobQueue | None = None,
    processor: Callable[[ReviewJob], str] | None = None,
    start_worker: bool = True,
) -> FastAPI:
    """Create the FastAPI webhook application with HMAC verification and async SQLite worker."""
    job_queue = queue if queue is not None else WebhookJobQueue(config.jobs_db_path)

    def _default_processor(job: ReviewJob) -> str:
        auth: GitHubAppAuth | None = None
        if config.github_app_id and config.github_app_private_key_path is not None:
            auth = GitHubAppAuth(
                app_id=config.github_app_id,
                private_key_path=config.github_app_private_key_path,
            )
        llm_client: LLMProtocol = (
            DeterministicHeuristicLLMClient() if config.offline else CascadingLLMClient()
        )
        rules_index = _ensure_rules_index(config.rules_db_path, config.kb_dir)
        repo_cache = RepoCache(config.repo_cache_dir)
        poster = GitHubCommentPoster()
        return process_review_job(
            job,
            config=config,
            auth=auth,
            repo_cache=repo_cache,
            llm_client=llm_client,
            rules_index=rules_index,
            poster=poster,
        )

    run_job = processor if processor is not None else _default_processor
    stop_event = threading.Event()
    wake_event = threading.Event()
    worker_thread: threading.Thread | None = None

    def _worker_loop() -> None:
        while not stop_event.is_set():
            job = job_queue.claim_next()
            if job is None:
                wake_event.wait(timeout=config.poll_interval_seconds)
                wake_event.clear()
                continue
            try:
                logger.info(
                    "Starting review job %s for %s#%s (%s)",
                    job.job_id,
                    job.repo_full_name,
                    job.pr_number,
                    job.head_sha[:12],
                )
                verdict = run_job(job)
                job_queue.mark_done(job.job_id, verdict)
                logger.info("Completed job %s with verdict=%s", job.job_id, verdict)
            except Exception as exc:  # noqa: BLE001
                safe_err = redact_pii_and_secrets(str(exc)).redacted_text
                logger.error("Job %s failed: %s", job.job_id, safe_err)
                job_queue.mark_failed(job.job_id, safe_err)

    @asynccontextmanager
    async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
        nonlocal worker_thread
        if start_worker:
            stop_event.clear()
            worker_thread = threading.Thread(
                target=_worker_loop,
                name="pr-analyser-webhook-worker",
                daemon=True,
            )
            worker_thread.start()
        try:
            yield
        finally:
            stop_event.set()
            wake_event.set()
            if worker_thread is not None and worker_thread.is_alive():
                worker_thread.join(timeout=5.0)

    app = FastAPI(
        title="PR_analyser Local Webhook Centralizer",
        version="1.1.0",
        lifespan=_lifespan,
    )
    app.state.job_queue = job_queue

    @app.get("/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": "1.1.0",
            "queue": job_queue.counts_by_status(),
        }

    @app.post("/webhooks/github")
    async def github_webhook(request: Request) -> JSONResponse:
        raw_body = await request.body()
        sig_header = request.headers.get("X-Hub-Signature-256")
        if not verify_github_signature(config.webhook_secret, raw_body, sig_header):
            raise HTTPException(status_code=401, detail="Invalid or missing webhook signature.")

        try:
            payload = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}") from None

        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Webhook payload must be a JSON object.")

        event = (request.headers.get("X-GitHub-Event") or "").strip().lower()
        delivery_id = (request.headers.get("X-GitHub-Delivery") or "").strip()

        if event == "ping":
            return JSONResponse(status_code=200, content={"status": "pong"})

        if event != "pull_request":
            return JSONResponse(
                status_code=200,
                content={"status": "ignored", "reason": f"unsupported_event:{event}"},
            )

        action = str(payload.get("action") or "").strip().lower()
        if action not in _SUPPORTED_PR_ACTIONS:
            return JSONResponse(
                status_code=200,
                content={"status": "ignored", "reason": f"unsupported_action:{action}"},
            )

        pr_obj = payload.get("pull_request")
        repo_obj = payload.get("repository")
        installation_obj = payload.get("installation")
        if not isinstance(pr_obj, dict) or not isinstance(repo_obj, dict):
            raise HTTPException(
                status_code=400,
                detail="Missing pull_request or repository object in webhook payload.",
            )

        if config.skip_draft_prs and bool(pr_obj.get("draft")):
            return JSONResponse(
                status_code=200,
                content={"status": "ignored", "reason": "draft_pr"},
            )

        repo_full_name = str(repo_obj.get("full_name") or "").strip()
        pr_number = int(pr_obj.get("number") or payload.get("number") or 0)
        base_obj = pr_obj.get("base") if isinstance(pr_obj.get("base"), dict) else {}
        head_obj = pr_obj.get("head") if isinstance(pr_obj.get("head"), dict) else {}
        base_sha = str(base_obj.get("sha") or "").strip()
        head_sha = str(head_obj.get("sha") or "").strip()
        base_ref = str(base_obj.get("ref") or "").strip()
        pr_title = str(pr_obj.get("title") or "").strip()
        installation_id = (
            int(installation_obj.get("id") or 0) if isinstance(installation_obj, dict) else 0
        )

        if not repo_full_name or pr_number <= 0 or not base_sha or not head_sha:
            raise HTTPException(
                status_code=400,
                detail="Incomplete pull_request metadata (repo, number, base.sha, head.sha).",
            )

        job, enqueue_status = job_queue.enqueue(
            delivery_id=delivery_id,
            repo_full_name=repo_full_name,
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            base_ref=base_ref,
            installation_id=installation_id,
            pr_title=pr_title,
        )
        if job is not None:
            wake_event.set()
            return JSONResponse(
                status_code=202,
                content={
                    "status": enqueue_status,
                    "job_id": job.job_id,
                    "repo": job.repo_full_name,
                    "pr_number": job.pr_number,
                    "head_sha": job.head_sha,
                },
            )

        return JSONResponse(
            status_code=200,
            content={
                "status": enqueue_status,
                "repo": repo_full_name,
                "pr_number": pr_number,
                "head_sha": head_sha,
            },
        )

    return app
