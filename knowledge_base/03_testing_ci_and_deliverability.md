# Automated Testing, CI/CD & Deliverability Governance

## 1. Pytest & TDD Standards
<!-- scope: global -->
- Every production feature or bugfix MUST ship with corresponding automated tests in `tests/` using `pytest` fixtures and `pytest-mock` (`mocker` rather than global `@patch`).
- Maintain `>= 85%` coverage across `src/` core modules.
- Never silently delete or weaken failing tests; fix root causes and verify deterministic behavior (mocking external SMTP/HTTP/DB I/O cleanly).
- Test edge cases explicitly: rollback on DB failure, HTTP `429`/`5xx` exponential backoff vs. `401`/`404` fail-fast, naive datetime rejection, and LGPD PII scrubbing in exception frames.

## 2. GitHub Flow, Conventional Commits & SDD Zero Doc-Drift
<!-- scope: global -->
- Never commit directly to `main`; use `feature/*`, `fix/*`, `hotfix/*`, `refactor/*`, `docs/*`, `chore/*` branches and Pull Requests.
- Require passing CI checks (`tests`, `lint`, `security-audit`) before merge.
- Update module `README.md` and `docs/sdd_specs.md` whenever code or interfaces change (Zero Doc-Drift).
- Keep all Markdown links as portable relative paths (no local absolute host paths or file-scheme URIs).

## 3. Email Deliverability & Production Flags
<!-- scope: message_integration -->
- Keep `MACRO_ENABLE_DUPLICATE_EMAIL_DISPATCH = False` in production defaults to prevent graymail reputation degradation.
- Enforce dual SMTP routing (`transactional@` vs. `promotions@`) in `smtp_email_provider`, `postgres_repo` idempotency, RFC 2046 `text/plain` alternative, RFC 8058 `List-Unsubscribe`, and `close()` lifecycle cleanup.
