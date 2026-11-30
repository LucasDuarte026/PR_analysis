# Security, DevSecOps & LGPD Zero-PII Reference Standards

## 1. LGPD Zero-PII & Telemetry Scrubbing
- Initialize Sentry with `send_default_pii=False` and idempotent guards (`_SENTRY_INITIALIZED`).
- Scrub sensitive keys (`email`, `raw_email`, `cpf`, `customer_data`, `order_data`, `cart_data`, `pix_code`, `html_body`, `token`, `secret`, `password`) recursively from `frame["vars"]`, logs, and breadcrumbs.
- Mask recipient emails in operational logs (`_mask_email()`) and emit only recipient domains (`email.recipient_domain`) in application metrics.
- Never log raw API keys (`nvapi-`, `sk-`, `ghp_`, `github_pat_`, `AIza`) or database DSN credentials (`postgresql://user:pass@host`).

## 2. Database & Input Trust Boundaries
- All PostgreSQL operations MUST use parameterized `%s` placeholders (`cursor.execute(sql, params)`). Never build SQL queries with f-strings, `+`, `%`, or `.format()`.
- Validate external webhook/API payloads strictly at boundaries; reject invalid types or malformed timestamps fail-fast.
- Avoid `subprocess.run(..., shell=True)`, `eval()`, `exec()`, and unsafe `yaml.load()`; always pass explicit argument lists and `yaml.safe_load()`.
- Reject user-controlled file paths containing `..` traversal by verifying `Path.resolve().is_relative_to(root)`.

## 3. 4-Layer DevSecOps Gate (`security_audit.sh`)
- **Secrets:** TruffleHog scanning recent commits and `src/`, `scripts/`, `tests/`, `Dockerfile`, `docker-compose*.yml`.
- **SAST:** Semgrep static analysis over `src/` and `scripts/`.
- **Supply Chain & Containers:** Trivy scanning `requirements.txt` (`HIGH`/`CRITICAL` CVEs) and `Dockerfile` / `docker-compose*.yml` misconfigurations (non-root user, `.dockerignore` recursive `**/.env` and `**/*.db`).
- **Agent Skill Hygiene:** SkillSpector scanning `.agents/skills/` against prompt injection, data exfiltration, and `__pycache__` pollution.
