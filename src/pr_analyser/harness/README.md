# `harness` Module (Deterministic Verification Runner)

## Objective
Execute objective, reproducible code, security, test-battery, and architectural checks prior to LLM review so probabilistic reasoning is grounded in real evidence.

## Files & Responsibilities
- **`__init__.py`**: Exports `DeterministicHarnessRunner`.
- **`runner.py`**: Implements `DeterministicHarnessRunner.run()`, running `pytest` inside the snapshot worktree (or inside the isolated Docker sandbox when `use_docker_sandbox=True`, or parsing `--junit-xml` from CI), Semgrep SAST (`config/semgrep_rules.yml`), TruffleHog verified secret scanning, SkillSpector skill audits (`--no-llm` + bytecode checks), Python AST Hexagonal boundary checks on `src/domain/`, and governance warnings (`src/` without `tests/`, local file-scheme URIs in `.md` files). Uses an allowlisted `_sanitized_subprocess_env()` so host secrets never leak into target `pytest` runs, and supports `scan_changed_files_only` for multi-repo SAST/secret scans. Sets `has_blocking_failures` whenever tests fail or `CRITICAL`/`HIGH` security findings exist.
- **`docker_sandbox.py`**: Implements `run_pytest_in_docker_sandbox()` to execute untrusted PR `pytest` batteries inside an ephemeral container (`--network=none --read-only --memory=1g --cpus=1 --pids-limit=128 --user 65534:65534`).

## Strict Auto-Documentation Directive
Whenever new deterministic checks, SAST rules, or Hexagonal forbidden imports are added, update this `README.md` and [../../../docs/sdd_specs.md](../../../docs/sdd_specs.md).

## Dependencies
- Depends on `pr_analyser.schemas` and `pr_analyser.security.redact_pii_and_secrets`, invoking host binaries (`pytest`, `semgrep`, `trufflehog`, `skillspector`) via argument lists (`shell=False`).

## Future Enhancements
- Add optional Trivy dependency/Dockerfile check inside the per-PR harness runner when containers change.
