# `github_app` Module (GitHub App Authentication)

## Objective
Provide RS256 JWT signing and thread-safe, short-lived Installation Access Token caching for multi-repository GitHub App integrations.

## Files & Responsibilities
- **`__init__.py`**: Exports `GitHubAppAuth`.
- **`auth.py`**: Loads the GitHub App PEM private key, mints 9-minute `RS256` JWTs (`iat = now - 60s`), exchanges them for 1-hour installation access tokens via `POST /app/installations/{id}/access_tokens`, caches tokens with a 5-minute refresh margin, and scrubs all error messages through `redact_pii_and_secrets()`.

## Dependencies
- Depends on `pyjwt[crypto]`, `httpx`, `requests`, and `pr_analyser.security.redact_pii_and_secrets`.
