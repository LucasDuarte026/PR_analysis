# `harness` Module (Deterministic Verification Runner)

## Objective
Execute objective, reproducible code, security, test-battery, and architectural checks prior to LLM review so probabilistic reasoning is grounded in real evidence.

## Files & Responsibilities
- **`__init__.py`**: Exports `DeterministicHarnessRunner`.
- **`runner.py`**: Implements `DeterministicHarnessRunner.run()`, running `pytest` inside the snapshot worktree (or parsing `--junit-xml` from CI), Semgrep SAST (`config/semgrep_rules.yml`), TruffleHog verified secret scanning, SkillSpector skill audits (`--no-llm` + bytecode checks), Python AST Hexagonal boundary checks on `src/domain/`, and governance warnings (`src/` without `tests/`, local file-scheme URIs in `.md` files). Sets `has_blocking_failures` whenever tests fail or `CRITICAL`/`HIGH` security findings exist.

## Strict Auto-Documentation Directive
Whenever new deterministic checks, SAST rules, or Hexagonal forbidden imports are added, update this `README.md` and [../../../docs/sdd_specs.md](../../../docs/sdd_specs.md).

## Dependencies
- Depends on `pr_analyser.schemas` and `pr_analyser.security.redact_pii_and_secrets`, invoking host binaries (`pytest`, `semgrep`, `trufflehog`, `skillspector`) via argument lists (`shell=False`).

## Future Enhancements
- Add optional Trivy dependency/Dockerfile check inside the per-PR harness runner when containers change.
