"""Opt-in repository profile loader and strict trust-boundary validator (.pr-analyser.yml)."""

from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator

DEFAULT_SANDBOX_IMAGE = "pr-analyser-sandbox:py312"

_SHELL_METACHARS: tuple[str, ...] = (";", "&&", "||", "|", "$", "`")
_IMAGE_RE = re.compile(r"^[a-z0-9._/-]+(?::[a-zA-Z0-9._-]+)?$")


def _default_test_command() -> list[str]:
    return ["python", "-m", "pytest", "-q", "--tb=short"]


class SandboxProfile(BaseModel):
    """Docker sandbox execution settings for a repository."""

    enabled: bool = True
    image: str = DEFAULT_SANDBOX_IMAGE
    test_command: list[str] = Field(default_factory=_default_test_command)
    dual_run_base_tests: bool = False

    @field_validator("image")
    @classmethod
    def _validate_image(cls, value: str) -> str:
        if not isinstance(value, str) or not value or value.startswith("-"):
            raise ValueError("Sandbox image must be a non-empty Docker image reference.")
        if not _IMAGE_RE.fullmatch(value):
            raise ValueError(f"Invalid sandbox image reference: {value!r}")
        return value

    @field_validator("test_command", mode="before")
    @classmethod
    def _validate_test_command(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            tokens = shlex.split(value)
        elif isinstance(value, (list, tuple)):
            if not all(isinstance(item, str) for item in value):
                raise ValueError("sandbox.test_command entries must be strings.")
            tokens = list(value)
        else:
            raise ValueError("sandbox.test_command must be a string or list of strings.")

        if not tokens:
            raise ValueError("sandbox.test_command must not be empty.")

        is_pytest_prefix = tokens[:1] == ["pytest"] or tokens[:3] in (
            ["python", "-m", "pytest"],
            ["python3", "-m", "pytest"],
        )
        if not is_pytest_prefix:
            raise ValueError(
                "sandbox.test_command must start with 'pytest', "
                "'python -m pytest', or 'python3 -m pytest'."
            )

        for idx, tok in enumerate(tokens):
            if any(meta in tok for meta in _SHELL_METACHARS):
                raise ValueError(f"Unsafe shell metacharacter in sandbox.test_command: {tok!r}")
            if tok == "-c" or (tok.startswith("-c") and not tok.startswith("--")):
                raise ValueError("Config override flag '-c' is forbidden in sandbox.test_command.")
            if tok == "--rootdir":
                if idx + 1 >= len(tokens):
                    raise ValueError("Missing argument for '--rootdir'.")
                rootdir_val = tokens[idx + 1]
                if rootdir_val.startswith("/") or ".." in rootdir_val:
                    raise ValueError(
                        f"Unsafe '--rootdir' path in sandbox.test_command: {rootdir_val!r}"
                    )
            elif tok.startswith("--rootdir="):
                rootdir_val = tok.split("=", 1)[1]
                if rootdir_val.startswith("/") or ".." in rootdir_val:
                    raise ValueError(
                        f"Unsafe '--rootdir' path in sandbox.test_command: {rootdir_val!r}"
                    )
            elif tok == "-o":
                if idx + 1 >= len(tokens) or not tokens[idx + 1].startswith("cache_dir="):
                    raise ValueError(
                        "Flag '-o' in sandbox.test_command is only allowed for 'cache_dir='."
                    )
            elif tok.startswith("-o="):
                if not tok.split("=", 1)[1].startswith("cache_dir="):
                    raise ValueError(
                        "Flag '-o=' in sandbox.test_command is only allowed for 'cache_dir='."
                    )

        return tokens


class RepoProfile(BaseModel):
    """Opt-in repository profile parsed from ``.pr-analyser.yml``."""

    stack: Literal["python", "generic"] = "python"
    rag_scope: str = "global"
    run_tests: bool = True
    semgrep_profile: str | None = None
    sandbox: SandboxProfile = Field(default_factory=SandboxProfile)


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


def _read_yaml_mapping(path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ValueError(f"Profile YAML in '{path.name}' must be a mapping.")
    return raw


def load_repo_profile(
    worktree_path: Path,
    repo_full_name: str | None = None,
    central_repos_yml: Path | None = None,
    *,
    strict: bool = False,
) -> tuple[RepoProfile, list[str]]:
    """Load and validate an opt-in ``.pr-analyser.yml`` profile from ``worktree_path``."""
    warnings: list[str] = []
    worktree_root = Path(worktree_path).resolve()

    try:
        data: dict[str, Any] = {}
        for candidate_name in (".pr-analyser.yml", ".pr_analyser.yml"):
            candidate = Path(worktree_path) / candidate_name
            if not (candidate.is_symlink() or candidate.exists()):
                continue
            resolved = candidate.resolve()
            if not resolved.is_relative_to(worktree_root):
                raise ValueError(f"Unsafe '{candidate_name}' symlink escapes worktree.")
            if resolved.is_file():
                data = _read_yaml_mapping(resolved)
                break

        if central_repos_yml is not None and central_repos_yml.is_file() and repo_full_name:
            central_raw = _read_yaml_mapping(central_repos_yml)
            repos_section = central_raw.get("repos")
            override: Any = None
            if isinstance(repos_section, dict) and repo_full_name in repos_section:
                override = repos_section[repo_full_name]
            elif repo_full_name in central_raw:
                override = central_raw[repo_full_name]
            if override is not None:
                if not isinstance(override, dict):
                    raise ValueError(
                        f"Central profile override for '{repo_full_name}' must be a mapping."
                    )
                data = _deep_merge(data, override)

        return RepoProfile.model_validate(data), warnings
    except (ValueError, ValidationError, yaml.YAMLError, OSError) as exc:
        if strict:
            raise
        warnings.append(f"Ignored invalid or unsafe .pr-analyser.yml: {exc}")
        return RepoProfile(), warnings
