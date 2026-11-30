<!-- pr-analyser-sticky-comment -->
# PR_analyser Review — PR #4: Merge pull request #4 from LucasDuarte026/tests/sentry-update

**Verdict:** ❌ CHANGES REQUESTED (`REQUEST_CHANGES`)

PR #4 adds Sentry telemetry across src/ with zero tests and pytest reports no_tests_found. Multiple CRITICAL testing findings for changed production files plus HIGH security/architecture findings block approval.

## GitHub Actions & Test Battery Status

| Check | Status | Summary |
| :--- | :--- | :--- |
| **Test Battery (`pytest` / JUnit)** | `no_tests_found` | No tests/ suite present in snapshot. |
| **Semgrep SAST** | `passed` | Semgrep scanned 2 dir(s): 0 finding(s). |
| **TruffleHog Secrets** | `passed` | TruffleHog scanned 4 target(s): 0 secret(s). |
| **SkillSpector** | `skipped` | No .agents/skills directory in snapshot. |
| **AST Hexagonal Architecture** | `passed` | AST Hexagonal check scanned 2 file(s): 0 violation(s). |

**Governance Warnings:**
- Production files under src/ changed with zero corresponding changes in tests/.
- Markdown file 'CHANGELOG.md' contains non-portable 'file://' URI.
- Markdown file 'docs/sentry_dashboard_guide.md' contains non-portable 'file://' URI.
- Markdown file 'project_decisions/antigos/08_sentry_aulas_praticas.md' contains non-portable 'file://' URI.

## Prioritized Findings

| Severity | Domain | File:Line | Issue & Recommendation |
| :--- | :--- | :--- | :--- |
| `CRITICAL` | testing | `src/core/client.py` | **No tests for changed src/core/client.py** — Add pytest tests for YampiClient request/span behavior with mocker; ensure >=85% coverage. |
| `CRITICAL` | testing | `src/core/logging_config.py` | **No tests for changed src/core/logging_config.py** — Add pytest tests for setup_logging Sentry init with mocker; verify environment tag and PII scrubbing. |
| `CRITICAL` | testing | `src/daemon.py` | **No tests for changed src/daemon.py** — Add pytest tests for daemon cron monitor config and interval calculation with mocker. |
| `CRITICAL` | testing | `src/main.py` | **No tests for changed src/main.py** — Add pytest tests for get_dependencies and run functions with mocked dependencies. |
| `CRITICAL` | testing | `src/ports/postgres_repo.py` | **No tests for changed src/ports/postgres_repo.py** — Add pytest tests for upsert/update methods with mocked psycopg2 connections. |
| `CRITICAL` | testing | `src/workers/abandoned_cart.py` | **No tests for changed src/workers/abandoned_cart.py** — Add pytest tests for AbandonedCartProcessor.process with mocked API client and ThreadPoolExecutor. |
| `CRITICAL` | testing | `src/workers/orders.py` | **No tests for changed src/workers/orders.py** — Add pytest tests for OrderProcessor.process with mocked API client and concurrent execution. |
| `HIGH` | architecture | `src/workers/abandoned_cart.py:40` | **Sentry transaction context wraps entire worker process method** — Limit Sentry transaction scope to I/O operations only; avoid wrapping concurrent worker execution in a single transaction context. |
| `HIGH` | architecture | `src/workers/orders.py:38` | **Sentry transaction context wraps entire order worker process method** — Limit Sentry transaction scope to I/O operations only; avoid wrapping concurrent worker execution in a single transaction context. |
| `HIGH` | security | `src/workers/abandoned_cart.py:40` | **Sentry transaction may capture PII-rich cart data** — Add Sentry before_send/before_span callback to recursively strip sensitive keys from span/vars data. |
| `HIGH` | security | `src/workers/orders.py:38` | **Sentry transaction may capture PII-rich order data** — Register a global before_send hook in logging_config.py to redact sensitive keys from events, breadcrumbs, and frame vars. |
| `MEDIUM` | architecture | `src/core/client.py:111` | **Sentry span created inside core HTTP client** — Keep core infrastructure free of observability SDK calls; delegate tracing to callers or middleware. |
| `MEDIUM` | architecture | `src/ports/postgres_repo.py:97` | **Sentry span created inside port adapter method** — Move telemetry span creation to service/orchestration layer; ports should remain infrastructure adapters without direct Sentry SDK calls. |
| `MEDIUM` | security | `src/core/logging_config.py:24` | **Sentry initialized without idempotent guard** — Add module-level _SENTRY_INITIALIZED flag and check before calling sentry_sdk.init. |
| `MEDIUM` | security | `src/webhook_server.py:8` | **Webhook Sentry init lacks idempotent guard** — Centralize Sentry initialization in logging_config.py and import the initialized client, or add an idempotent guard. |
| `LOW` | security | `docs/sentry_dashboard_guide.md:1` | **Non-portable file:// URI in documentation** — Replace file:// URIs with relative repository paths to avoid local path disclosure. |
| `LOW` | security | `src/core/client.py:114` | **HTTP span description may leak endpoint paths** — Sanitize or mask dynamic path segments before including them in Sentry span names/descriptions. |

## Specialist Summaries

- **Security & LGPD (`security`):** Sentry telemetry hardening with send_default_pii=False and environment tagging; however, worker transactions may capture PII-rich cart/order objects as span data, and Sentry breadcrumbs/logs may include sensitive customer data without recursive scrubbing.
- **Hexagonal Architecture (`architecture`):** Sentry observability instrumentation added across core, ports, workers, daemon, and webhook; logging centralized; no tests added for changed production code.
- **Tests & CI (`testing`):** PR #4 introduces Sentry telemetry across src/ with zero corresponding tests; pytest found no test suite, violating >=85% coverage and TDD standards for changed core modules.

## Telemetry & LGPD Audit

- **Models Used:** `nvidia/nemotron-3.5-super-vl-120b-a12b`
- **Total Latency:** `41994.9 ms`
- **Tokens (Prompt / Completion):** `32906` / `4956`
- **Thread ID:** `replay-pr-4`
- **Human Decision:** `human_decision=auto_approved`
- **Zero-PII Redactions (`total=3`):** email=`2`, cpf=`0`, secret=`0`, url_credentials=`1`