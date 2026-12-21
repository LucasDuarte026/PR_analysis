"""Unit and integration tests for Phase 1 Local Webhook Centralizer (v1.1.0)."""

from __future__ import annotations

import hashlib
import hmac
import json
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from pr_analyser.git_loader.repo_cache import RepoCache
from pr_analyser.github_app.auth import GitHubAppAuth
from pr_analyser.harness.docker_sandbox import (
    build_docker_pytest_command,
    run_pytest_in_docker_sandbox,
)
from pr_analyser.harness.runner import _sanitized_subprocess_env
from pr_analyser.publishers.github_poster import GitHubCommentPoster
from pr_analyser.publishers.markdown_comment import STICKY_COMMENT_MARKER
from pr_analyser.server.queue import ReviewJob, WebhookJobQueue
from pr_analyser.server.webhook_app import (
    WebhookServerConfig,
    create_webhook_app,
    verify_github_signature,
)


class _FakeHTTPResponse:
    def __init__(self, status_code: int, payload: Any = None, text: str = "") -> None:
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self) -> Any:
        return self._payload


class _FakeSubprocessResult:
    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _generate_test_rsa_pem() -> tuple[str, Any]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return pem, private_key.public_key()


def _sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


# ---------------------------------------------------------------------------
# 1. GitHubAppAuth (RS256 JWT + Installation Token Cache)
# ---------------------------------------------------------------------------


def test_github_app_auth_mints_rs256_jwt_and_caches_installation_token() -> None:
    pem, public_key = _generate_test_rsa_pem()
    calls: list[tuple[str, str, dict[str, str]]] = []

    def fake_request(method: str, url: str, **kwargs: Any) -> _FakeHTTPResponse:
        calls.append((method, url, kwargs["headers"]))
        return _FakeHTTPResponse(
            201,
            {
                "token": "ghs_installTokenSecret1234567890",
                "expires_at": "2099-01-01T00:00:00Z",
            },
        )

    auth = GitHubAppAuth(app_id="123456", private_key_pem=pem, http_request=fake_request)
    token_1 = auth.get_installation_token(98765)
    token_2 = auth.get_installation_token(98765)

    assert token_1 == "ghs_installTokenSecret1234567890"
    assert token_2 == token_1
    assert len(calls) == 1
    assert calls[0][0] == "POST"
    assert calls[0][1] == "https://api.github.com/app/installations/98765/access_tokens"

    bearer = calls[0][2]["Authorization"].removeprefix("Bearer ")
    decoded = jwt.decode(bearer, public_key, algorithms=["RS256"])
    assert decoded["iss"] == "123456"
    assert decoded["exp"] > decoded["iat"]


def test_github_app_auth_error_scrubs_secrets() -> None:
    pem, _ = _generate_test_rsa_pem()
    leaked = "ghs_superSecretLeakToken999999"

    def fail_request(method: str, url: str, **kwargs: Any) -> _FakeHTTPResponse:
        del method, url, kwargs
        raise httpx.ConnectError(f"Failed while using {leaked}")

    auth = GitHubAppAuth(app_id="123", private_key_pem=pem, http_request=fail_request)
    with pytest.raises(RuntimeError) as exc_info:
        auth.get_installation_token(1)
    assert leaked not in str(exc_info.value)
    assert "[REDACTED_SECRET]" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 2. GitHubCommentPoster Pagination
# ---------------------------------------------------------------------------


def test_github_poster_paginates_to_find_sticky_comment_on_page_2() -> None:
    urls_called: list[str] = []

    def fake_http(method: str, url: str, **kwargs: Any) -> _FakeHTTPResponse:
        del kwargs
        urls_called.append(f"{method} {url}")
        if method == "GET" and "&page=2" not in url:
            return _FakeHTTPResponse(
                200,
                [{"id": i, "body": f"Comment {i}"} for i in range(1, 101)],
            )
        if method == "GET" and "&page=2" in url:
            return _FakeHTTPResponse(
                200,
                [{"id": 555, "body": f"{STICKY_COMMENT_MARKER}\nOld sticky"}],
            )
        if method == "PATCH":
            return _FakeHTTPResponse(200, {"id": 555, "html_url": "https://example.test/555"})
        raise AssertionError(f"Unexpected call: {method} {url}")

    poster = GitHubCommentPoster(http_request=fake_http)
    res = poster.upsert_pr_comment(
        repo="owner/repo",
        pr_number=10,
        body=f"{STICKY_COMMENT_MARKER}\nUpdated",
        token="ghs_validInstallToken123456",
    )
    assert res["action"] == "updated"
    assert res["comment_id"] == 555
    assert any("&page=2" in u for u in urls_called)


# ---------------------------------------------------------------------------
# 3. RepoCache (Bare Mirror + merge-base + No Token Persisted)
# ---------------------------------------------------------------------------


def test_repo_cache_clones_bare_computes_merge_base_and_persists_no_token(tmp_path: Path) -> None:
    origin = tmp_path / "origin_repo"
    origin.mkdir()
    _git(origin, "init", "-b", "main")
    _git(origin, "config", "user.name", "Test")
    _git(origin, "config", "user.email", "test@example.com")

    (origin / "base.py").write_text("x = 1\n", encoding="utf-8")
    _git(origin, "add", "base.py")
    _git(origin, "commit", "-m", "init")

    # Feature branch for PR #5
    _git(origin, "checkout", "-b", "feat/pr5")
    (origin / "feature.py").write_text("def hello() -> str:\n    return 'hi'\n", encoding="utf-8")
    _git(origin, "add", "feature.py")
    _git(origin, "commit", "-m", "feat: add feature")
    head_sha = _git(origin, "rev-parse", "HEAD")

    # Advance main independently (tests merge-base isolation!)
    _git(origin, "checkout", "main")
    (origin / "unrelated_main.py").write_text("y = 2\n", encoding="utf-8")
    _git(origin, "add", "unrelated_main.py")
    _git(origin, "commit", "-m", "chore: advance main")
    base_sha = _git(origin, "rev-parse", "HEAD")

    cache = RepoCache(tmp_path / "cache")
    secret_token = "ghs_neverPersistThisToken123456"
    with cache.open_pr_worktree(
        repo_full_name="owner/demo",
        pr_number=5,
        base_sha=base_sha,
        head_sha=head_sha,
        base_ref="main",
        token=secret_token,
        remote_url=str(origin),
    ) as snap:
        assert snap.worktree_path.is_dir()
        assert snap.changed_files == ["feature.py"]
        assert "unrelated_main.py" not in snap.changed_files
        assert "def hello()" in snap.diff_patch

    bare_config = (cache.bare_repo_path("owner/demo") / "config").read_text(encoding="utf-8")
    assert secret_token not in bare_config


@pytest.mark.parametrize("bad_slug", ["../evil/repo", "owner/..", "no_slash", "a/b/c"])
def test_repo_cache_rejects_unsafe_repo_slugs(tmp_path: Path, bad_slug: str) -> None:
    cache = RepoCache(tmp_path / "cache")
    with pytest.raises(ValueError):
        cache.bare_repo_path(bad_slug)


# ---------------------------------------------------------------------------
# 4. DockerTestSandbox & Harness Env Sanitization
# ---------------------------------------------------------------------------


def test_docker_sandbox_command_enforces_hardened_flags(tmp_path: Path) -> None:
    cmd = build_docker_pytest_command(tmp_path, image="pr-analyser-sandbox:py312")
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert "--network=none" in cmd
    assert "--read-only" in cmd
    assert "--memory=1g" in cmd
    assert "--cpus=1" in cmd
    assert "--pids-limit=128" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    assert f"{tmp_path.resolve()}:/workspace:ro" in cmd
    ep_idx = cmd.index("--entrypoint")
    assert cmd[ep_idx + 1] == ""
    assert cmd[ep_idx + 2] == "pr-analyser-sandbox:py312"


def test_docker_sandbox_maps_exit_codes_and_scrubs_secrets(tmp_path: Path) -> None:
    secret = "sk-sandboxLeakCheck987654321"

    def fake_runner(cmd: list[str], **kwargs: Any) -> _FakeSubprocessResult:
        del cmd
        assert "PR_ANALYSER_LITELLM_API_KEY" not in kwargs["env"]
        return _FakeSubprocessResult(1, stdout=f"FAILED test_x.py: leaked {secret}")

    res = run_pytest_in_docker_sandbox(tmp_path, runner=fake_runner)
    assert res.status == "failed"
    assert secret not in res.summary
    assert "[REDACTED_SECRET]" in res.summary


def test_sanitized_subprocess_env_strips_host_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PR_ANALYSER_LITELLM_API_KEY", "sk-secret12345678")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "super-secret-webhook")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secretToken12345678")

    safe_env = _sanitized_subprocess_env({"PYTHONPATH": "/tmp/wt"})
    assert safe_env["PYTHONPATH"] == "/tmp/wt"
    assert "PR_ANALYSER_LITELLM_API_KEY" not in safe_env
    assert "GITHUB_WEBHOOK_SECRET" not in safe_env
    assert "GITHUB_TOKEN" not in safe_env


# ---------------------------------------------------------------------------
# 5. WebhookJobQueue (Deduplication & Debounce)
# ---------------------------------------------------------------------------


def test_webhook_job_queue_deduplicates_and_supersedes_stale_pushes(tmp_path: Path) -> None:
    q = WebhookJobQueue(tmp_path / "jobs.sqlite3")

    job1, st1 = q.enqueue(
        delivery_id="del-1",
        repo_full_name="owner/repo",
        pr_number=3,
        base_sha="aaaa111",
        head_sha="bbbb111",
        installation_id=42,
        pr_title="First push",
    )
    assert job1 is not None and st1 == "queued"

    # Same delivery_id -> duplicate
    dup_del, st_dup = q.enqueue(
        delivery_id="del-1",
        repo_full_name="owner/repo",
        pr_number=3,
        base_sha="aaaa111",
        head_sha="bbbb111",
        installation_id=42,
    )
    assert dup_del is None and st_dup == "duplicate_delivery"

    # Different delivery_id, same head_sha -> duplicate_sha
    dup_sha, st_sha = q.enqueue(
        delivery_id="del-2",
        repo_full_name="owner/repo",
        pr_number=3,
        base_sha="aaaa111",
        head_sha="bbbb111",
        installation_id=42,
    )
    assert dup_sha is None and st_sha == "duplicate_sha"

    # New push (synchronize) -> supersedes job1
    job2, st2 = q.enqueue(
        delivery_id="del-3",
        repo_full_name="owner/repo",
        pr_number=3,
        base_sha="aaaa111",
        head_sha="cccc222",
        installation_id=42,
        pr_title="Second push",
    )
    assert job2 is not None and st2 == "queued"

    claimed = q.claim_next()
    assert claimed is not None and claimed.job_id == job2.job_id
    q.mark_done(claimed.job_id, "APPROVE")

    counts = q.counts_by_status()
    assert counts.get("superseded") == 1
    assert counts.get("done") == 1


# ---------------------------------------------------------------------------
# 6. FastAPI Webhook Server (HMAC + 202 Accepted + Async Worker)
# ---------------------------------------------------------------------------


def test_webhook_server_hmac_validation_and_async_processing(tmp_path: Path) -> None:
    secret = "test-webhook-secret-xyz"
    assert verify_github_signature(secret, b"{}", _sign(secret, b"{}")) is True
    assert verify_github_signature(secret, b"{}", "sha256=deadbeef") is False
    assert verify_github_signature(secret, b"{}", None) is False

    processed: list[str] = []

    def fake_processor(job: ReviewJob) -> str:
        processed.append(f"{job.repo_full_name}#{job.pr_number}@{job.head_sha}")
        return "APPROVE"

    cfg = WebhookServerConfig(
        webhook_secret=secret,
        jobs_db_path=tmp_path / "jobs.sqlite3",
        poll_interval_seconds=0.05,
    )
    app = create_webhook_app(cfg, processor=fake_processor, start_worker=True)

    with TestClient(app) as client:
        # 1. Health check
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        # 2. Invalid signature -> 401
        bad_res = client.post(
            "/webhooks/github",
            content=b"{}",
            headers={"X-GitHub-Event": "ping", "X-Hub-Signature-256": "sha256=invalid"},
        )
        assert bad_res.status_code == 401

        # 3. Valid ping -> 200 pong
        ping_body = b'{"zen":"Keep it logically awesome."}'
        ping_res = client.post(
            "/webhooks/github",
            content=ping_body,
            headers={
                "X-GitHub-Event": "ping",
                "X-GitHub-Delivery": "ping-1",
                "X-Hub-Signature-256": _sign(secret, ping_body),
            },
        )
        assert ping_res.status_code == 200
        assert ping_res.json()["status"] == "pong"

        # 4. Draft PR -> ignored
        draft_payload = {
            "action": "opened",
            "repository": {"full_name": "owner/repo"},
            "installation": {"id": 77},
            "pull_request": {
                "number": 9,
                "title": "WIP",
                "draft": True,
                "base": {"sha": "1111aaa", "ref": "main"},
                "head": {"sha": "2222bbb"},
            },
        }
        draft_bytes = json.dumps(draft_payload).encode("utf-8")
        draft_res = client.post(
            "/webhooks/github",
            content=draft_bytes,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "del-draft",
                "X-Hub-Signature-256": _sign(secret, draft_bytes),
            },
        )
        assert draft_res.status_code == 200
        assert draft_res.json()["reason"] == "draft_pr"

        # 5. Valid pull_request opened -> 202 Accepted + worker processes it
        pr_payload = {
            "action": "opened",
            "repository": {"full_name": "owner/repo"},
            "installation": {"id": 77},
            "pull_request": {
                "number": 12,
                "title": "Add webhook support",
                "draft": False,
                "base": {"sha": "1111aaa", "ref": "main"},
                "head": {"sha": "3333ccc"},
            },
        }
        pr_bytes = json.dumps(pr_payload).encode("utf-8")
        pr_res = client.post(
            "/webhooks/github",
            content=pr_bytes,
            headers={
                "X-GitHub-Event": "pull_request",
                "X-GitHub-Delivery": "del-pr-12",
                "X-Hub-Signature-256": _sign(secret, pr_bytes),
            },
        )
        assert pr_res.status_code == 202
        assert pr_res.json()["status"] == "queued"

        deadline = time.time() + 3.0
        while not processed and time.time() < deadline:
            time.sleep(0.05)

        assert processed == ["owner/repo#12@3333ccc"]
        recent = app.state.job_queue.list_recent(limit=5)
        assert recent[0].status == "done"
        assert recent[0].verdict == "APPROVE"


def test_github_app_auth_get_repo_installation_id() -> None:
    from types import SimpleNamespace

    from pr_analyser.github_app.auth import GitHubAppAuth

    calls: list[tuple[str, str]] = []

    def fake_http(method: str, url: str, **_kwargs: object) -> SimpleNamespace:
        calls.append((method, url))
        return SimpleNamespace(status_code=200, json=lambda: {"id": 4242})

    auth = GitHubAppAuth(
        app_id="12345",
        private_key_pem="-----BEGIN RSA PRIVATE KEY-----\nTEST\n-----END RSA PRIVATE KEY-----",
        http_request=fake_http,
    )
    auth.generate_jwt = lambda now=None: "jwt.test.token"  # type: ignore[method-assign]

    inst_id = auth.get_repo_installation_id("LucasDuarte026/PR_analysis")
    assert inst_id == 4242
    assert calls == [("GET", "https://api.github.com/repos/LucasDuarte026/PR_analysis/installation")]


def test_repo_cache_sync_uses_ephemeral_0700_git_askpass_and_no_argv_token(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    import stat

    cache = RepoCache(tmp_path / "cache")
    secret_token = "ghs_ephemeralAskpassToken123456"
    observed_cmds: list[list[str]] = []
    observed_askpass_paths: list[str] = []
    observed_modes: list[int] = []
    observed_env_tokens: list[str] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> _FakeSubprocessResult:
        observed_cmds.append(list(cmd))
        env = kwargs.get("env") or {}
        askpass = env.get("GIT_ASKPASS")
        if askpass:
            observed_askpass_paths.append(askpass)
            observed_modes.append(stat.S_IMODE(os.stat(askpass).st_mode))
            observed_env_tokens.append(env.get("PR_ANALYSER_GIT_TOKEN", ""))
        return _FakeSubprocessResult(returncode=0, stdout="deadbeef1234\n")

    monkeypatch.setattr("pr_analyser.git_loader.repo_cache.subprocess.run", fake_run)

    bare_path, merge_base = cache.sync_pr_refs(
        repo_full_name="owner/repo",
        pr_number=10,
        base_sha="1111aaaa",
        head_sha="2222bbbb",
        token=secret_token,
        remote_url="https://github.com/owner/repo.git",
    )
    assert bare_path == cache.bare_repo_path("owner/repo")
    assert merge_base == "deadbeef1234"
    assert observed_cmds
    for cmd in observed_cmds:
        joined = " ".join(cmd)
        assert secret_token not in joined
        assert "extraheader" not in joined.lower()
    assert observed_askpass_paths
    assert all(mode == 0o700 for mode in observed_modes)
    assert all(tok == secret_token for tok in observed_env_tokens)
    for path_str in observed_askpass_paths:
        assert not Path(path_str).exists()


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "http://127.0.0.1/a/b",
        "ssh://github.com/a/b",
        "https://user:pass@github.com/a/b",
        "https://evil.com/a/b",
        "git@github.com:a/b.git",
        "https://github.com/a/../b",
        "-upload-pack=evil",
    ],
)
def test_repo_cache_sync_rejects_ssrf_remote_urls(
    tmp_path: Path,
    bad_url: str,
) -> None:
    cache = RepoCache(tmp_path / "cache")
    with pytest.raises(ValueError):
        cache.sync_pr_refs(
            repo_full_name="owner/repo",
            pr_number=1,
            base_sha="1111aaaa",
            head_sha="2222bbbb",
            remote_url=bad_url,
        )

