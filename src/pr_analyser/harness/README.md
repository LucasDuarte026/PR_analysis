# `harness` Module (Deterministic Verification Runner)

## Objective
Execute objective, reproducible code, security, test-battery, and architectural checks prior to LLM review so probabilistic reasoning is grounded in real evidence.

## Files & Responsibilities
- **`__init__.py`**: Exports `DeterministicHarnessRunner`.
- **`runner.py`**: Implements `DeterministicHarnessRunner.run()`, loading opt-in `.pr-analyser.yml` profiles via `load_repo_profile()`, running `pytest` inside the snapshot worktree (or inside the isolated Docker sandbox when `use_docker_sandbox=True` and `sandbox.enabled=True`, or parsing `--junit-xml` from CI), Ruff static linting on changed Python files (`_run_ruff_lint()`), hybrid test-tampering detection (`_audit_test_tampering()` for deleted test files or reduced test/assertion counts), opt-in Dual-Run base-branch regression tests (`_run_dual_run_base_tests()` when `sandbox.dual_run_base_tests=True` and `base_repo_path` is provided), Semgrep SAST (`config/semgrep_rules.yml`), TruffleHog verified secret scanning, SkillSpector skill audits (`--no-llm` + bytecode checks), Python AST Hexagonal boundary checks on `src/domain/`, and governance warnings (`src/` without `tests/`, local file-scheme URIs in `.md` files outside inline/fenced code spans, invalid `.pr-analyser.yml` warnings). Uses an allowlisted `_sanitized_subprocess_env()` so host secrets never leak into target `pytest` runs, and supports `scan_changed_files_only` for multi-repo SAST/secret scans. Sets `has_blocking_failures` whenever tests fail, `sandbox_env_error` occurs on a PR touching dependency/profile config files, or `CRITICAL`/`HIGH` findings exist across `pytest_result`, `semgrep_result`, `secrets_result`, or `skills_result` (otherwise `sandbox_env_error` caps `APPROVE` to `COMMENT`).
- **`docker_sandbox.py`**: Implements `run_pytest_in_docker_sandbox()` to execute untrusted PR `pytest` batteries (default or validated `sandbox.test_command`) inside an ephemeral container (`--network=none --read-only --memory=1g --cpus=1 --pids-limit=128 --user 65534:65534`), returning `status="sandbox_env_error"` with `[sandbox-missing-deps]` when collection fails due to `ModuleNotFoundError`/`ImportError` without `"FAILED "` lines.

## Strict Auto-Documentation Directive
Whenever new deterministic checks, SAST rules, or Hexagonal forbidden imports are added, update this `README.md` and [../../../docs/sdd_specs.md](../../../docs/sdd_specs.md).

## Dependencies
- Depends on `pr_analyser.schemas`, `pr_analyser.config_profile`, and `pr_analyser.security.redact_pii_and_secrets`, invoking host binaries (`pytest`, `semgrep`, `trufflehog`, `skillspector`) via argument lists (`shell=False`).

## Future Enhancements
- Add optional Trivy dependency/Dockerfile check inside the per-PR harness runner when containers change.
