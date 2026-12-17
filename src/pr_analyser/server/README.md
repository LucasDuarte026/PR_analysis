# `server` Module (Local GitHub App Webhook Centralizer)

## Objective
Receive GitHub App `pull_request` webhooks on `127.0.0.1:8787`, verify HMAC-SHA256 signatures, deduplicate/debounce deliveries in SQLite (`WAL`), and run `PR_analyser` asynchronously in an isolated multi-repo worker.

## Files & Responsibilities
- **`queue.py`**: Persistent SQLite `WebhookJobQueue` with `delivery_id` deduplication, `(repo, pr_number, head_sha)` idempotency, and automatic `superseded` debounce on rapid pushes.
- **`webhook_app.py`**: FastAPI application (`GET /health`, `POST /webhooks/github`), constant-time `verify_github_signature` (`X-Hub-Signature-256`), background worker thread, and `process_review_job` orchestrating `GitHubAppAuth` + `RepoCache` + `DeterministicHarnessRunner(use_docker_sandbox=True)` + `GitHubCommentPoster`.

## Dependencies
- Depends on `fastapi`, `uvicorn`, `python-dotenv`, `langgraph-checkpoint-sqlite`, `pr_analyser.github_app`, `pr_analyser.git_loader`, `pr_analyser.harness`, `pr_analyser.graph`, `pr_analyser.publishers`, and `pr_analyser.security`.
