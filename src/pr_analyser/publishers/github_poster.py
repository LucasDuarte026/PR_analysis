"""Idempotent GitHub REST API sticky PR comment publisher."""

from __future__ import annotations

import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import requests

from pr_analyser.publishers.markdown_comment import STICKY_COMMENT_MARKER
from pr_analyser.security.pii_redactor import redact_pii_and_secrets

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _safe_error_text(raw: Any) -> str:
    return redact_pii_and_secrets(str(raw)).redacted_text.replace("\n", " ").strip()[:240]


class GitHubCommentPoster:
    """Idempotent GitHub PR issue-comment poster using a sticky HTML marker."""

    STICKY_MARKER = STICKY_COMMENT_MARKER

    def __init__(
        self,
        http_request: Callable[..., Any] | None = None,
        api_base: str = "https://api.github.com",
    ) -> None:
        self._http_request: Callable[..., Any] = (
            http_request if http_request is not None else httpx.request
        )
        self.api_base = api_base.rstrip("/")

    def _call_api(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str],
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        kwargs: dict[str, Any] = {"headers": headers, "timeout": 20}
        if json_body is not None:
            kwargs["json"] = json_body
        try:
            response = self._http_request(method, url, **kwargs)
        except (httpx.HTTPError, requests.RequestException, TimeoutError, OSError) as exc:
            raise RuntimeError(
                f"GitHub API {method} request failed: {_safe_error_text(exc)}"
            ) from None

        status_code = int(getattr(response, "status_code", 200))
        if status_code >= 400:
            raw_detail = getattr(response, "text", "")
            raise RuntimeError(
                f"GitHub API {method} returned HTTP {status_code}: "
                f"{_safe_error_text(raw_detail)}"
            )
        return response.json()

    def upsert_pr_comment(
        self,
        repo: str,
        pr_number: int,
        body: str,
        token: str | None = None,
        dry_run_path: Path | None = None,
    ) -> dict[str, Any]:
        """Create or update the sticky PR comment, or write a dry-run Markdown file."""
        if dry_run_path is not None:
            target = Path(dry_run_path)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
            return {
                "action": "dry_run",
                "path": str(target),
                "pr_number": pr_number,
            }

        clean_token = (token or "").strip()
        if not clean_token:
            raise ValueError("GitHub token is required for live PR comment posting.")

        clean_repo = (repo or "").strip()
        if not _REPO_SLUG_RE.match(clean_repo):
            raise ValueError(
                f"Invalid GitHub repository '{clean_repo}'; expected 'owner/name'."
            )
        if pr_number <= 0:
            raise ValueError(f"PR number must be positive, got {pr_number}.")

        headers = {
            "Authorization": f"Bearer {clean_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        existing_comment_id: int | None = None
        for page in range(1, 21):
            suffix = "" if page == 1 else f"&page={page}"
            list_url = (
                f"{self.api_base}/repos/{clean_repo}/issues/{pr_number}/comments"
                f"?per_page=100{suffix}"
            )
            comments = self._call_api("GET", list_url, headers=headers)
            if not isinstance(comments, list):
                raise ValueError("Unexpected GitHub comments payload; expected a JSON list.")

            for item in comments:
                if not isinstance(item, dict):
                    continue
                item_body = str(item.get("body") or "")
                if self.STICKY_MARKER in item_body and item.get("id") is not None:
                    existing_comment_id = int(item["id"])
                    break

            if existing_comment_id is not None or len(comments) < 100:
                break

        if existing_comment_id is not None:
            patch_url = f"{self.api_base}/repos/{clean_repo}/issues/comments/{existing_comment_id}"
            updated = self._call_api(
                "PATCH",
                patch_url,
                headers=headers,
                json_body={"body": body},
            )
            payload = updated if isinstance(updated, dict) else {}
            return {
                "action": "updated",
                "comment_id": payload.get("id", existing_comment_id),
                "html_url": str(payload.get("html_url") or ""),
            }

        create_url = f"{self.api_base}/repos/{clean_repo}/issues/{pr_number}/comments"
        created = self._call_api(
            "POST",
            create_url,
            headers=headers,
            json_body={"body": body},
        )
        payload = created if isinstance(created, dict) else {}
        return {
            "action": "created",
            "comment_id": payload.get("id"),
            "html_url": str(payload.get("html_url") or ""),
        }
