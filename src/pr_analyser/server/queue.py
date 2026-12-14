"""SQLite WAL-backed webhook job queue with delivery deduplication and PR debounce."""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pr_analyser.security.pii_redactor import redact_pii_and_secrets


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class ReviewJob:
    """Single queued or processed Pull Request review job."""

    job_id: str
    delivery_id: str
    repo_full_name: str
    pr_number: int
    base_sha: str
    head_sha: str
    base_ref: str
    installation_id: int
    pr_title: str
    status: str
    verdict: str | None = None
    error_message: str | None = None
    created_at: str = ""
    updated_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class WebhookJobQueue:
    """Persistent SQLite queue supporting delivery deduplication and PR-level debounce."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            self._ensure_schema(conn)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    @staticmethod
    def _ensure_schema(conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS review_jobs (
                job_id TEXT PRIMARY KEY,
                delivery_id TEXT NOT NULL UNIQUE,
                repo_full_name TEXT NOT NULL,
                pr_number INTEGER NOT NULL,
                base_sha TEXT NOT NULL,
                head_sha TEXT NOT NULL,
                base_ref TEXT NOT NULL DEFAULT '',
                installation_id INTEGER NOT NULL,
                pr_title TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                verdict TEXT,
                error_message TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_review_jobs_repo_pr_status
            ON review_jobs (repo_full_name, pr_number, status)
            """
        )
        conn.commit()

    @staticmethod
    def _row_to_job(row: sqlite3.Row) -> ReviewJob:
        return ReviewJob(
            job_id=str(row["job_id"]),
            delivery_id=str(row["delivery_id"]),
            repo_full_name=str(row["repo_full_name"]),
            pr_number=int(row["pr_number"]),
            base_sha=str(row["base_sha"]),
            head_sha=str(row["head_sha"]),
            base_ref=str(row["base_ref"]),
            installation_id=int(row["installation_id"]),
            pr_title=str(row["pr_title"]),
            status=str(row["status"]),
            verdict=str(row["verdict"]) if row["verdict"] is not None else None,
            error_message=(
                str(row["error_message"]) if row["error_message"] is not None else None
            ),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def enqueue(
        self,
        *,
        delivery_id: str,
        repo_full_name: str,
        pr_number: int,
        base_sha: str,
        head_sha: str,
        installation_id: int,
        pr_title: str = "",
        base_ref: str = "",
    ) -> tuple[ReviewJob | None, str]:
        """Enqueue a review job, deduplicating delivery/SHA and superseding stale queued jobs."""
        now = _utc_now_iso()
        clean_delivery = (delivery_id or "").strip() or f"local-{uuid.uuid4().hex}"
        safe_title = redact_pii_and_secrets(pr_title).redacted_text[:240]

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")

            existing_delivery = conn.execute(
                "SELECT job_id FROM review_jobs WHERE delivery_id = ?",
                (clean_delivery,),
            ).fetchone()
            if existing_delivery is not None:
                conn.rollback()
                return None, "duplicate_delivery"

            existing_sha = conn.execute(
                """
                SELECT job_id FROM review_jobs
                WHERE repo_full_name = ? AND pr_number = ? AND head_sha = ?
                  AND status IN ('queued', 'running', 'done')
                LIMIT 1
                """,
                (repo_full_name, pr_number, head_sha),
            ).fetchone()
            if existing_sha is not None:
                conn.rollback()
                return None, "duplicate_sha"

            conn.execute(
                """
                UPDATE review_jobs
                SET status = 'superseded', updated_at = ?
                WHERE repo_full_name = ? AND pr_number = ? AND status = 'queued'
                """,
                (now, repo_full_name, pr_number),
            )

            job = ReviewJob(
                job_id=f"job-{uuid.uuid4().hex[:12]}",
                delivery_id=clean_delivery,
                repo_full_name=repo_full_name,
                pr_number=pr_number,
                base_sha=base_sha,
                head_sha=head_sha,
                base_ref=base_ref,
                installation_id=installation_id,
                pr_title=safe_title,
                status="queued",
                created_at=now,
                updated_at=now,
            )
            conn.execute(
                """
                INSERT INTO review_jobs (
                    job_id, delivery_id, repo_full_name, pr_number,
                    base_sha, head_sha, base_ref, installation_id,
                    pr_title, status, verdict, error_message,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, ?)
                """,
                (
                    job.job_id,
                    job.delivery_id,
                    job.repo_full_name,
                    job.pr_number,
                    job.base_sha,
                    job.head_sha,
                    job.base_ref,
                    job.installation_id,
                    job.pr_title,
                    job.status,
                    job.created_at,
                    job.updated_at,
                ),
            )
            conn.commit()
            return job, "queued"

    def claim_next(self) -> ReviewJob | None:
        """Atomically claim the oldest queued job and mark it ``running``."""
        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """
                SELECT * FROM review_jobs
                WHERE status = 'queued'
                ORDER BY created_at ASC
                LIMIT 1
                """
            ).fetchone()
            if row is None:
                conn.rollback()
                return None

            conn.execute(
                """
                UPDATE review_jobs
                SET status = 'running', updated_at = ?
                WHERE job_id = ?
                """,
                (now, row["job_id"]),
            )
            conn.commit()
            job = self._row_to_job(row)
            job.status = "running"
            job.updated_at = now
            return job

    def mark_done(self, job_id: str, verdict: str) -> None:
        now = _utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE review_jobs
                SET status = 'done', verdict = ?, error_message = NULL, updated_at = ?
                WHERE job_id = ?
                """,
                (verdict, now, job_id),
            )
            conn.commit()

    def mark_failed(self, job_id: str, error_message: str) -> None:
        now = _utc_now_iso()
        safe_err = redact_pii_and_secrets(error_message).redacted_text[:400]
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE review_jobs
                SET status = 'failed', error_message = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (safe_err, now, job_id),
            )
            conn.commit()

    def counts_by_status(self) -> dict[str, int]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS cnt FROM review_jobs GROUP BY status"
            ).fetchall()
        return {str(row["status"]): int(row["cnt"]) for row in rows}

    def list_recent(self, limit: int = 20) -> list[ReviewJob]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM review_jobs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [self._row_to_job(row) for row in rows]
