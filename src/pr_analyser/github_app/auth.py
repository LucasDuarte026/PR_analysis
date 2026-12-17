"""GitHub App RS256 JWT signer and cached installation access token provider."""

from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import jwt

from pr_analyser.security.pii_redactor import redact_pii_and_secrets

_DEFAULT_TOKEN_TTL_SECONDS = 3600
_REFRESH_MARGIN_SECONDS = 300
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _safe_error_text(raw: Any) -> str:
    return redact_pii_and_secrets(str(raw)).redacted_text.replace("\n", " ").strip()[:240]


def _parse_iso_expiry(raw_expires_at: Any, fallback_ts: float) -> float:
    if not isinstance(raw_expires_at, str) or not raw_expires_at.strip():
        return fallback_ts
    try:
        normalized = raw_expires_at.strip().replace("Z", "+00:00")
        return datetime.fromisoformat(normalized).timestamp()
    except ValueError:
        return fallback_ts


class GitHubAppAuth:
    """Mint RS256 GitHub App JWTs and cache per-installation access tokens."""

    def __init__(
        self,
        app_id: str | int,
        private_key_path: Path | str | None = None,
        *,
        private_key_pem: str | None = None,
        api_base: str = "https://api.github.com",
        http_request: Callable[..., Any] | None = None,
    ) -> None:
        clean_app_id = str(app_id).strip()
        if not clean_app_id:
            raise ValueError("GitHub App ID must be non-empty.")

        if private_key_pem is not None:
            pem_text = private_key_pem.strip()
        elif private_key_path is not None:
            key_file = Path(private_key_path).expanduser()
            if not key_file.is_file():
                raise FileNotFoundError(f"GitHub App private key file not found: {key_file}")
            pem_text = key_file.read_text(encoding="utf-8").strip()
        else:
            raise ValueError("Either private_key_path or private_key_pem is required.")

        if "PRIVATE KEY" not in pem_text:
            raise ValueError("Provided GitHub App key does not appear to be a valid PEM key.")

        self.app_id: str = clean_app_id
        self._private_key_pem: str = pem_text
        self.api_base: str = api_base.rstrip("/")
        self._http_request: Callable[..., Any] = (
            http_request if http_request is not None else httpx.request
        )
        self._lock = threading.Lock()
        self._token_cache: dict[int, tuple[str, float]] = {}

    def generate_jwt(self, now: float | None = None) -> str:
        """Sign a short-lived RS256 JWT (9 min expiry, 60s clock-skew backdate)."""
        ts = int(now if now is not None else time.time())
        payload = {
            "iat": ts - 60,
            "exp": ts + 540,
            "iss": self.app_id,
        }
        encoded = jwt.encode(payload, self._private_key_pem, algorithm="RS256")
        return encoded if isinstance(encoded, str) else encoded.decode("utf-8")

    def _call_app_api(self, method: str, url: str, *, action: str) -> dict[str, Any]:
        jwt_token = self.generate_jwt()
        headers = {
            "Authorization": f"Bearer {jwt_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        try:
            response = self._http_request(method, url, headers=headers, timeout=20)
        except (httpx.HTTPError, TimeoutError, OSError) as exc:
            raise RuntimeError(
                f"GitHub App {action} failed: {_safe_error_text(exc)}"
            ) from None

        status_code = int(getattr(response, "status_code", 200))
        if status_code >= 400:
            raw_detail = getattr(response, "text", "")
            raise RuntimeError(
                f"GitHub App {action} returned HTTP {status_code}: "
                f"{_safe_error_text(raw_detail)}"
            )

        payload = response.json()
        if not isinstance(payload, dict):
            raise RuntimeError(f"GitHub App {action} returned unexpected payload.")
        return payload

    def get_repo_installation_id(self, repo_full_name: str) -> int:
        """Discover the GitHub App installation ID for ``owner/repo``."""
        clean_repo = (repo_full_name or "").strip()
        if not _REPO_SLUG_RE.match(clean_repo):
            raise ValueError(
                f"Invalid GitHub repository '{clean_repo}'; expected 'owner/name'."
            )
        url = f"{self.api_base}/repos/{clean_repo}/installation"
        payload = self._call_app_api("GET", url, action="installation lookup")
        raw_id = payload.get("id")
        try:
            installation_id = int(raw_id) if raw_id is not None else 0
        except (TypeError, ValueError):
            installation_id = 0
        if installation_id <= 0:
            raise RuntimeError(
                f"GitHub App installation lookup for '{clean_repo}' did not return a valid id."
            )
        return installation_id

    def get_installation_token(
        self,
        installation_id: int,
        *,
        force_refresh: bool = False,
    ) -> str:
        """Return a valid installation access token, refreshing when close to expiry."""
        if installation_id <= 0:
            raise ValueError(f"installation_id must be positive, got {installation_id}.")

        now = time.time()
        with self._lock:
            if not force_refresh:
                cached = self._token_cache.get(installation_id)
                if cached is not None:
                    token, expires_at = cached
                    if now + _REFRESH_MARGIN_SECONDS < expires_at:
                        return token

            url = f"{self.api_base}/app/installations/{installation_id}/access_tokens"
            payload = self._call_app_api("POST", url, action="token request")
            token_val = str(payload.get("token") or "").strip()
            if not token_val:
                raise RuntimeError("GitHub App token response did not include a token.")

            expires_at = _parse_iso_expiry(
                payload.get("expires_at"),
                fallback_ts=now + _DEFAULT_TOKEN_TTL_SECONDS,
            )
            self._token_cache[installation_id] = (token_val, expires_at)
            return token_val
