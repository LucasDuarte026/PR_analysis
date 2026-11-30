# `pr_analyser` Package (Core Entrypoint & Contracts)

## Objective
Root Python package for `PR_analyser`, housing shared Pydantic v2 data contracts (`schemas.py`), the CLI entrypoint (`cli.py`), and domain-isolated subpackages.

## Files & Responsibilities
- **`__init__.py`**: Package metadata (`__version__` aligned with root `VERSION`).
- **`schemas.py`**: Strict Pydantic v2 contracts (`MergedPRRef`, `DiffFileStat`, `PRSnapshot`, `RedactionResult`, `DeterministicCheckResult`, `DeterministicHarnessReport`, `Finding`, `SpecialistReport`, `PRVerdict`, `TelemetryMetrics`).
- **`cli.py`**: Dual-Mode CLI (`replay`, `ci-comment`, `hitl-demo`, `inspect-thread`) runnable via `.venv/bin/python -m pr_analyser.cli`.

## Strict Auto-Documentation Directive
Whenever a public schema field, CLI subcommand, or subpackage boundary changes, update `schemas.py` / `cli.py` docstrings, this `README.md`, and [../../docs/sdd_specs.md](../../docs/sdd_specs.md) in the same commit.

## Dependencies
- `schemas.py` depends only on `pydantic` and `pathlib`.
- `cli.py` composes `git_loader`, `harness`, `rag`, `llm`, `graph`, and `publishers`.

## Future Enhancements
- Add optional JSON/SARIF output export mode for CI code-scanning integration.
