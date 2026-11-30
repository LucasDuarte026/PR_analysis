# Hexagonal Architecture, Concurrency & PostgreSQL ACID Standards

## 1. Hexagonal Layer Boundaries (`src/`)
- **`src/domain/`**: Pure contracts (`Protocols`, `ABC`), state transition events, and business specifications. MUST NOT import infrastructure adapters (`psycopg2`, `requests`, `flask`, `smtplib`, `src.ports`, `src.core.client`).
- **`src/core/`**: Internal infrastructure primitives (`config.py`, `time_utils.py` UTC-First, `logging_config.py`, `telemetry.py`, `client.py` HTTP retries/fail-fast, `macros.py`).
- **`src/ports/`**: Outbound/inbound I/O adapters (`postgres_repo.py`, `smtp_email_provider.py`, `message_provider.py`).
- **`src/services/`**: Orchestration of notification dispatch and MJML/HTML email builders.
- **`src/workers/`**: Concurrent use-case runners (`orders.py` STG, `abandoned_cart.py` STC) using `ThreadPoolExecutor`.

## 2. PostgreSQL ACID, Locking & Resource Lifecycle
- Use `ThreadedConnectionPool` with explicit connection borrow/return and `rollback()` on exception paths.
- Prevent race conditions and duplicate email dispatches across concurrent cycles using row-level locks (`SELECT ... FOR UPDATE`) and idempotent `COALESCE(LEAST(...))` timestamp anchors.
- Enforce deterministic cleanup in `finally` blocks (`_close_resources()`, `smtp_provider.close()`, `flush_telemetry()`).
- Enforce **UTC-First** timestamps in `time_utils.py`: reject naive `datetime` objects fail-fast instead of silently mixing local/UTC clocks.

## 3. Code Quality & Pythonic Idioms
- Never swallow exceptions with bare `except: pass`; catch specific exceptions, log safely, and preserve rollback semantics.
- Avoid mutable default arguments (`def f(items=[])`), missing `with` context managers, and unclosed network/DB sockets.
- Keep functions cohesive with explicit type hints on public interfaces.
