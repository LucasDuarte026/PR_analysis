"""Local LiteLLM Gateway cascading LLM client with Zero-PII trust boundary and offline heuristic."""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal, Protocol, TypeVar, runtime_checkable

import httpx
import requests
from dotenv import dotenv_values
from pydantic import BaseModel, ValidationError

from pr_analyser.schemas import Finding, PRVerdict, SpecialistReport, TelemetryMetrics
from pr_analyser.security.pii_redactor import redact_pii_and_secrets

T = TypeVar("T", bound=BaseModel)

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL | re.IGNORECASE)
_JSON_SECTION_RE_TEMPLATE = r"<!--\s*JSON:{section}\s*-->\s*```json\s*(.*?)\s*```"

_PROJECT_ENV_PATH = Path(__file__).resolve().parents[3] / ".env"
_MAESTRO_ENV_PATH = Path("/home/luska/Documents/projects/Maestro/.env")

DEFAULT_LITELLM_BASE_URL = "http://127.0.0.1:4000/v1"
DEFAULT_LITELLM_TIMEOUT_SECONDS = 120
DEFAULT_LITELLM_CATALOG_TTL_SECONDS = 60.0

_LEGACY_LITELLM_ALIASES = frozenset({
    "maestro-primary",
    "maestro-fallback-1",
    "maestro-fallback-2",
    "maestro-fallback-3",
})

_PR_ANALYSER_MODEL_PREFERENCES: tuple[str, ...] = (
    "nvidia/nemotron-3.5-lightning-30b-a3b",
    "qwen/qwen4-35b-a3b",
    "nvidia/nemotron-3.5-super-vl-120b-a12b",
    "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
    "poolside/laguna-xs-2.1",
)


def extract_json_payload(raw_text: str) -> dict[str, Any]:
    """Strip ``<think>`` blocks and Markdown fences, then parse the outermost JSON object."""
    if not raw_text or not raw_text.strip():
        raise ValueError("Cannot extract JSON from empty LLM response.")

    cleaned = _THINK_BLOCK_RE.sub("", raw_text).strip()
    if not cleaned:
        raise ValueError("LLM response contained only <think> blocks and no JSON payload.")

    candidates: list[str] = []
    for match in _CODE_FENCE_RE.finditer(cleaned):
        fenced = match.group(1).strip()
        if "{" in fenced and "}" in fenced:
            candidates.append(fenced)
    candidates.append(cleaned)

    last_error: Exception | None = None
    for candidate in candidates:
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start == -1 or end == -1 or end < start:
            continue
        snippet = candidate[start : end + 1]
        try:
            parsed = json.loads(snippet)
        except json.JSONDecodeError as exc:
            last_error = exc
            continue
        if isinstance(parsed, dict):
            return parsed
        last_error = ValueError(f"Expected JSON object, got {type(parsed).__name__}.")

    if last_error is not None:
        raise ValueError(
            f"Failed to parse JSON object from LLM response: {last_error}"
        ) from last_error
    raise ValueError("No JSON object found in LLM response.")


class ModelEndpointConfig(BaseModel):
    """Configuration for a single OpenAI-compatible chat completions endpoint."""

    model: str
    api_key_env: str
    fallback_env: str | None = "LITELLM_API_KEY"
    base_url: str = DEFAULT_LITELLM_BASE_URL
    timeout_seconds: int = 60
    disable_thinking: bool = False
    max_tokens: int = 8192


@runtime_checkable
class LLMProtocol(Protocol):
    """Protocol implemented by both cascading HTTP and deterministic heuristic LLM clients."""

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        node_name: str = "llm",
        max_parse_retries: int = 2,
    ) -> tuple[T, TelemetryMetrics]:
        """Generate and validate a structured Pydantic model alongside telemetry metrics."""
        ...


def _is_nemotron_model(model_name: str) -> bool:
    """Return True when the model identifier routes to a Nemotron thinking model."""
    return "nemotron" in model_name.strip().lower()


def _parse_positive_int(raw_value: str | None, default: int) -> int:
    if not raw_value:
        return default
    try:
        parsed = int(raw_value.strip())
    except ValueError:
        return default
    return parsed if parsed > 0 else default


def _parse_preferred_hints(*raw_values: str | None) -> list[str]:
    """Parse comma-separated preferred model hints, discarding legacy positional aliases."""
    hints: list[str] = []
    for raw in raw_values:
        if not raw:
            continue
        for item in raw.split(","):
            candidate = item.strip()
            if not candidate or candidate in _LEGACY_LITELLM_ALIASES:
                continue
            if candidate not in hints:
                hints.append(candidate)
    return hints


def _rank_litellm_models(
    available_models: Sequence[str],
    preferred_hints: Sequence[str] = (),
) -> list[str]:
    """Order permitted LiteLLM models by optional env hints, PR review preferences, then new models."""
    available_set = set(available_models)
    ordered: list[str] = []
    for model_name in preferred_hints:
        if model_name in available_set and model_name not in ordered:
            ordered.append(model_name)
    for model_name in _PR_ANALYSER_MODEL_PREFERENCES:
        if model_name in available_set and model_name not in ordered:
            ordered.append(model_name)
    for model_name in available_models:
        if model_name not in ordered:
            ordered.append(model_name)
    return ordered


def _build_litellm_endpoints_from_models(
    models: Sequence[str],
    base_url: str,
    timeout_seconds: int,
) -> list[ModelEndpointConfig]:
    """Construct ModelEndpointConfig entries for permitted LiteLLM models."""
    return [
        ModelEndpointConfig(
            model=model_name,
            api_key_env="PR_ANALYSER_LITELLM_API_KEY",
            fallback_env="LITELLM_API_KEY",
            base_url=base_url,
            timeout_seconds=timeout_seconds,
            disable_thinking=_is_nemotron_model(model_name),
            max_tokens=8192,
        )
        for model_name in models
    ]


def _default_env_files() -> tuple[Path, ...]:
    paths: list[Path] = [_PROJECT_ENV_PATH]
    if _MAESTRO_ENV_PATH != _PROJECT_ENV_PATH:
        paths.append(_MAESTRO_ENV_PATH)
    return tuple(paths)


def _merge_redaction_counts(
    first: dict[str, int],
    second: dict[str, int],
) -> dict[str, int]:
    keys = set(first) | set(second)
    return {key: int(first.get(key, 0)) + int(second.get(key, 0)) for key in sorted(keys)}


def _sanitize_error_message(exc: Exception | str, secret: str | None = None) -> str:
    raw = str(exc)
    if secret:
        raw = raw.replace(secret, "[REDACTED_SECRET]")
    scrubbed = redact_pii_and_secrets(raw).redacted_text
    return scrubbed.replace("\n", " ").strip()[:180]


class CascadingLLMClient:
    """Maestro-style cascading OpenAI-compatible client with Zero-PII trust boundary."""

    def __init__(
        self,
        endpoints: Sequence[ModelEndpointConfig] | None = None,
        http_post: Callable[..., Any] | None = None,
        http_get: Callable[..., Any] | None = None,
        env_files: Sequence[Path] | None = None,
    ) -> None:
        self._env_files: tuple[Path, ...] = (
            tuple(env_files) if env_files is not None else _default_env_files()
        )
        self._http_post: Callable[..., Any] = http_post if http_post is not None else httpx.post
        self._http_get: Callable[..., Any] = http_get if http_get is not None else httpx.get
        self._litellm_dynamic_mode: bool = False
        self._litellm_base_url: str = DEFAULT_LITELLM_BASE_URL
        self._litellm_timeout_seconds: int = DEFAULT_LITELLM_TIMEOUT_SECONDS
        self._litellm_preferred_hints: list[str] = []
        self._litellm_cached_at: float | None = None
        self._litellm_cached_endpoints: list[ModelEndpointConfig] = []

        if endpoints is not None:
            self.endpoints: list[ModelEndpointConfig] = list(endpoints)
        else:
            litellm_api_key = self._read_credential_var(
                "PR_ANALYSER_LITELLM_API_KEY"
            ) or self._read_credential_var("LITELLM_API_KEY")

            local_env_files = tuple(
                path for path in self._env_files if path != _MAESTRO_ENV_PATH
            )
            openai_key = self._read_credential_var(
                "OPENAI_API_KEY", env_files=local_env_files
            )
            override_model = self._read_credential_var(
                "PR_ANALYSER_LLM_MODEL", env_files=local_env_files
            )

            if not litellm_api_key and openai_key and override_model:
                override_base = (
                    self._read_credential_var(
                        "PR_ANALYSER_LLM_BASE_URL", env_files=local_env_files
                    )
                    or "https://api.openai.com/v1"
                )
                override_timeout = _parse_positive_int(
                    self._read_credential_var(
                        "PR_ANALYSER_LLM_TIMEOUT", env_files=local_env_files
                    ),
                    DEFAULT_LITELLM_TIMEOUT_SECONDS,
                )
                override_fallbacks = self._read_credential_var(
                    "PR_ANALYSER_LLM_FALLBACK_MODELS", env_files=local_env_files
                )
                override_models: list[str] = [override_model]
                if override_fallbacks:
                    for item in override_fallbacks.split(","):
                        candidate = item.strip()
                        if candidate and candidate not in override_models:
                            override_models.append(candidate)
                self.endpoints = [
                    ModelEndpointConfig(
                        model=model_name,
                        api_key_env=(
                            "OPENAI_API_KEY"
                            if idx == 0
                            else "PR_ANALYSER_LLM_FALLBACK_API_KEY"
                        ),
                        fallback_env=None if idx == 0 else "OPENAI_API_KEY",
                        base_url=override_base,
                        timeout_seconds=override_timeout,
                        disable_thinking=_is_nemotron_model(model_name),
                    )
                    for idx, model_name in enumerate(override_models)
                ]
            else:
                litellm_base_url = (
                    self._read_credential_var("PR_ANALYSER_LITELLM_BASE_URL")
                    or self._read_credential_var("LITELLM_BASE_URL")
                    or DEFAULT_LITELLM_BASE_URL
                ).strip().rstrip("/")
                if not litellm_base_url:
                    litellm_base_url = DEFAULT_LITELLM_BASE_URL
                litellm_timeout = _parse_positive_int(
                    self._read_credential_var("PR_ANALYSER_LITELLM_TIMEOUT"),
                    DEFAULT_LITELLM_TIMEOUT_SECONDS,
                )
                self._litellm_dynamic_mode = True
                self._litellm_base_url = litellm_base_url
                self._litellm_timeout_seconds = litellm_timeout
                self._litellm_preferred_hints = _parse_preferred_hints(
                    self._read_credential_var("PR_ANALYSER_LITELLM_PREFERRED_MODELS"),
                    self._read_credential_var("PR_ANALYSER_LITELLM_MODEL"),
                    self._read_credential_var("PR_ANALYSER_LITELLM_FALLBACK_MODELS"),
                )
                self.endpoints = []

    def _read_credential_var(
        self,
        var_name: str | None,
        env_files: Sequence[Path] | None = None,
    ) -> str | None:
        if not var_name:
            return None
        env_val = os.environ.get(var_name)
        if env_val and env_val.strip():
            return env_val.strip()

        search_files = self._env_files if env_files is None else env_files
        for env_path in search_files:
            if not env_path.is_file():
                continue
            values = dotenv_values(env_path)
            raw_val = values.get(var_name)
            if isinstance(raw_val, str) and raw_val.strip():
                return raw_val.strip()
        return None

    def _resolve_api_key(self, endpoint: ModelEndpointConfig) -> str | None:
        primary = self._read_credential_var(endpoint.api_key_env)
        if primary:
            return primary
        return self._read_credential_var(endpoint.fallback_env)

    @staticmethod
    def _build_system_prompt(system_prompt: str, response_model: type[BaseModel]) -> str:
        schema_json = json.dumps(response_model.model_json_schema(), indent=2)
        return (
            f"{system_prompt.rstrip()}\n\n"
            "Respond ONLY with a single populated JSON DATA INSTANCE matching this schema "
            "(DO NOT echo the JSON Schema itself, '$defs', or 'properties'; "
            "no prose outside JSON):\n"
            f"```json\n{schema_json}\n```"
        )

    def _resolve_active_endpoints(self, force_refresh: bool = False) -> list[ModelEndpointConfig]:
        if not self._litellm_dynamic_mode:
            return self.endpoints

        api_key = self._read_credential_var(
            "PR_ANALYSER_LITELLM_API_KEY"
        ) or self._read_credential_var("LITELLM_API_KEY")
        if not api_key:
            raise RuntimeError(
                "All 0 LLM endpoint(s) failed: missing API key (PR_ANALYSER_LITELLM_API_KEY)"
            )

        now = time.monotonic()
        if (
            not force_refresh
            and self._litellm_cached_at is not None
            and self._litellm_cached_endpoints
            and (now - self._litellm_cached_at) < DEFAULT_LITELLM_CATALOG_TTL_SECONDS
        ):
            return self._litellm_cached_endpoints

        catalog_url = f"{self._litellm_base_url}/models"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        }
        try:
            response = self._http_get(
                catalog_url,
                headers=headers,
                timeout=min(self._litellm_timeout_seconds, 10),
            )
            status_code = int(getattr(response, "status_code", 200))
            if status_code >= 400:
                raise RuntimeError(
                    f"LiteLLM catalog discovery failed ({catalog_url}): HTTP {status_code}"
                )
            body = response.json()
            data = body.get("data", []) if isinstance(body, dict) else []
            discovered: list[str] = []
            if isinstance(data, list):
                for entry in data:
                    if not isinstance(entry, dict):
                        continue
                    model_id = str(entry.get("id") or "").strip()
                    if model_id and model_id not in discovered:
                        discovered.append(model_id)
        except RuntimeError:
            raise
        except Exception as exc:
            raise RuntimeError(
                f"LiteLLM catalog discovery failed ({catalog_url}): "
                f"{_sanitize_error_message(exc, api_key)}"
            ) from exc

        ranked = _rank_litellm_models(discovered, self._litellm_preferred_hints)
        if not ranked:
            raise RuntimeError(
                "LiteLLM gateway returned no permitted models from /v1/models."
            )

        resolved = _build_litellm_endpoints_from_models(
            ranked,
            base_url=self._litellm_base_url,
            timeout_seconds=self._litellm_timeout_seconds,
        )
        self._litellm_cached_at = now
        self._litellm_cached_endpoints = resolved
        self.endpoints = resolved
        return resolved

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        node_name: str = "llm",
        max_parse_retries: int = 2,
    ) -> tuple[T, TelemetryMetrics]:
        """Scrub PII/secrets, cascade across endpoints, and return validated Pydantic output."""
        active_endpoints = self._resolve_active_endpoints()
        augmented_system = self._build_system_prompt(system_prompt, response_model)

        sys_redaction = redact_pii_and_secrets(augmented_system)
        user_redaction = redact_pii_and_secrets(user_prompt)
        scrubbed_system = sys_redaction.redacted_text
        scrubbed_user = user_redaction.redacted_text
        redaction_counts = _merge_redaction_counts(
            sys_redaction.redaction_counts,
            user_redaction.redaction_counts,
        )

        failure_summaries: list[str] = []
        unreachable_base_urls: set[str] = set()

        for idx, endpoint in enumerate(active_endpoints):
            normalized_base_url = endpoint.base_url.rstrip("/")
            if normalized_base_url in unreachable_base_urls:
                failure_summaries.append(
                    f"{endpoint.model}: skipped (gateway {endpoint.base_url} unreachable)"
                )
                continue

            api_key = self._resolve_api_key(endpoint)
            if not api_key:
                failure_summaries.append(
                    f"{endpoint.model}: missing API key ({endpoint.api_key_env})"
                )
                continue

            url = f"{endpoint.base_url.rstrip('/')}/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            }

            current_user_prompt = scrubbed_user
            last_parse_err: str | None = None

            for attempt in range(max(0, max_parse_retries) + 1):
                if attempt > 0 and last_parse_err is not None:
                    retry_hint = redact_pii_and_secrets(
                        f"\n\n[FORMAT RETRY] Previous output failed JSON/schema validation "
                        f"({last_parse_err}). Return ONLY a valid JSON object matching the schema."
                    ).redacted_text
                    current_user_prompt = f"{scrubbed_user}{retry_hint}"

                payload: dict[str, Any] = {
                    "model": endpoint.model,
                    "messages": [
                        {"role": "system", "content": scrubbed_system},
                        {"role": "user", "content": current_user_prompt},
                    ],
                    "temperature": 0.1,
                    "max_tokens": endpoint.max_tokens,
                }
                if endpoint.disable_thinking:
                    payload["chat_template_kwargs"] = {"enable_thinking": False}

                t0 = time.perf_counter()
                try:
                    response = self._http_post(
                        url,
                        headers=headers,
                        json=payload,
                        timeout=endpoint.timeout_seconds,
                    )
                    status_code = int(getattr(response, "status_code", 200))
                    if status_code >= 400:
                        failure_summaries.append(f"{endpoint.model}: HTTP {status_code}")
                        break

                    body = response.json()
                    choices = body.get("choices") if isinstance(body, dict) else None
                    if not isinstance(choices, list) or not choices:
                        failure_summaries.append(f"{endpoint.model}: missing choices in response")
                        break

                    message = choices[0].get("message") if isinstance(choices[0], dict) else None
                    content = message.get("content") if isinstance(message, dict) else None
                    if content is None or not isinstance(content, str) or not content.strip():
                        failure_summaries.append(f"{endpoint.model}: empty response content")
                        break

                    parsed_dict = extract_json_payload(content)
                    validated = response_model.model_validate(parsed_dict)

                    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
                    prompt_tokens = int(usage.get("prompt_tokens") or 0)
                    completion_tokens = int(usage.get("completion_tokens") or 0)

                    actual_model = str(body.get("model") or "").strip() or endpoint.model
                    metrics = TelemetryMetrics(
                        node_name=node_name,
                        model_used=actual_model,
                        latency_ms=latency_ms,
                        prompt_tokens=prompt_tokens,
                        completion_tokens=completion_tokens,
                        fallback_used=idx > 0,
                        redaction_counts=redaction_counts,
                    )
                    return validated, metrics

                except (ValueError, ValidationError) as exc:
                    last_parse_err = _sanitize_error_message(exc)
                    if attempt >= max(0, max_parse_retries):
                        failure_summaries.append(
                            f"{endpoint.model}: parse/validation error ({last_parse_err})"
                        )
                        break
                    continue

                except (httpx.HTTPError, requests.RequestException, TimeoutError, OSError) as exc:
                    if isinstance(exc, (httpx.ConnectError, ConnectionError)):
                        unreachable_base_urls.add(normalized_base_url)
                    failure_summaries.append(
                        f"{endpoint.model}: transport error ({_sanitize_error_message(exc, api_key)})"
                    )
                    break

                except (KeyError, IndexError, TypeError) as exc:
                    failure_summaries.append(
                        f"{endpoint.model}: malformed envelope ({_sanitize_error_message(exc, api_key)})"
                    )
                    break

        joined = "; ".join(failure_summaries) if failure_summaries else "no endpoints configured"
        raise RuntimeError(f"All {len(active_endpoints)} LLM endpoint(s) failed: {joined}")


def _extract_json_section(text: str, section_name: str, default: Any) -> Any:
    pattern = re.compile(
        _JSON_SECTION_RE_TEMPLATE.format(section=re.escape(section_name)),
        re.DOTALL | re.IGNORECASE,
    )
    match = pattern.search(text)
    if not match:
        return default
    try:
        return json.loads(match.group(1))
    except json.JSONDecodeError:
        return default


def _infer_specialist_domain(
    node_name: str,
    system_prompt: str,
    user_prompt: str,
) -> Literal["security", "architecture", "testing"]:
    combined = f"{node_name}\n{system_prompt[:400]}\n{user_prompt[:400]}".lower()
    for domain in ("security", "architecture", "testing"):
        if f":{domain}" in node_name.lower() or f"domain: {domain}" in combined:
            return domain  # type: ignore[return-value]
    for domain in ("security", "architecture", "testing"):
        if domain in combined:
            return domain  # type: ignore[return-value]
    return "security"


def _normalize_citation(file_path: str, changed_files: list[str]) -> str:
    if file_path == "<repository>" or file_path in changed_files:
        return file_path
    return changed_files[0] if changed_files else "<repository>"


def _extract_harness_findings(
    harness_report: dict[str, Any],
    key: str,
    changed_files: list[str],
) -> list[Finding]:
    check = harness_report.get(key)
    if not isinstance(check, dict):
        return []
    raw_findings = check.get("findings")
    if not isinstance(raw_findings, list):
        return []
    results: list[Finding] = []
    for item in raw_findings:
        if not isinstance(item, dict):
            continue
        candidate = dict(item)
        candidate["file_path"] = _normalize_citation(
            str(candidate.get("file_path") or "<repository>"),
            changed_files,
        )
        try:
            results.append(Finding.model_validate(candidate))
        except ValidationError:
            continue
    return results


class DeterministicHeuristicLLMClient:
    """Offline deterministic heuristic LLM client implementing ``LLMProtocol``."""

    def generate_structured(
        self,
        system_prompt: str,
        user_prompt: str,
        response_model: type[T],
        node_name: str = "llm",
        max_parse_retries: int = 2,
    ) -> tuple[T, TelemetryMetrics]:
        """Generate grounded ``SpecialistReport`` or ``PRVerdict`` without network calls."""
        del max_parse_retries
        t0 = time.perf_counter()

        sys_redaction = redact_pii_and_secrets(system_prompt)
        user_redaction = redact_pii_and_secrets(user_prompt)
        scrubbed_user = user_redaction.redacted_text
        redaction_counts = _merge_redaction_counts(
            sys_redaction.redaction_counts,
            user_redaction.redaction_counts,
        )

        changed_files_raw = _extract_json_section(scrubbed_user, "changed_files", [])
        changed_files: list[str] = (
            [str(p) for p in changed_files_raw] if isinstance(changed_files_raw, list) else []
        )
        harness_report_raw = _extract_json_section(scrubbed_user, "harness_report", {})
        harness_report: dict[str, Any] = (
            harness_report_raw if isinstance(harness_report_raw, dict) else {}
        )

        if response_model is SpecialistReport or response_model.__name__ == "SpecialistReport":
            model_obj: BaseModel = self._build_specialist_report(
                node_name=node_name,
                system_prompt=sys_redaction.redacted_text,
                user_prompt=scrubbed_user,
                changed_files=changed_files,
                harness_report=harness_report,
            )
        elif response_model is PRVerdict or response_model.__name__ == "PRVerdict":
            model_obj = self._build_pr_verdict(
                user_prompt=scrubbed_user,
                changed_files=changed_files,
                harness_report=harness_report,
            )
        else:
            raise ValueError(
                f"DeterministicHeuristicLLMClient does not support {response_model.__name__}."
            )

        validated = response_model.model_validate(model_obj.model_dump())
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        metrics = TelemetryMetrics(
            node_name=node_name,
            model_used="deterministic-heuristic",
            latency_ms=latency_ms,
            prompt_tokens=0,
            completion_tokens=0,
            fallback_used=False,
            redaction_counts=redaction_counts,
        )
        return validated, metrics

    @staticmethod
    def _build_specialist_report(
        node_name: str,
        system_prompt: str,
        user_prompt: str,
        changed_files: list[str],
        harness_report: dict[str, Any],
    ) -> SpecialistReport:
        domain = _infer_specialist_domain(node_name, system_prompt, user_prompt)
        findings: list[Finding] = []
        primary_file = changed_files[0] if changed_files else "<repository>"

        if domain == "security":
            findings.extend(
                _extract_harness_findings(harness_report, "semgrep_result", changed_files)
            )
            findings.extend(
                _extract_harness_findings(harness_report, "secrets_result", changed_files)
            )
            injection_warnings = _extract_json_section(user_prompt, "injection_warnings", [])
            if isinstance(injection_warnings, list) and injection_warnings:
                findings.append(
                    Finding(
                        severity="MEDIUM",
                        domain="security",
                        file_path=primary_file,
                        title="Prompt-injection pattern flagged in PR diff",
                        evidence=str(injection_warnings[0])[:180],
                        recommendation=(
                            "Remove instruction-like payloads or sanitize untrusted text."
                        ),
                    )
                )
            if "send_default_pii=True" in user_prompt and not findings:
                findings.append(
                    Finding(
                        severity="HIGH",
                        domain="security",
                        file_path=primary_file,
                        title="LGPD PII leakage risk (send_default_pii=True)",
                        evidence="Diff contains send_default_pii=True.",
                        recommendation=(
                            "Disable send_default_pii and attach a before_send scrubber."
                        ),
                    )
                )
            summary = (
                f"Security review inspected {len(changed_files)} changed file(s) and "
                f"recorded {len(findings)} finding(s)."
            )
            return SpecialistReport(
                domain="security",
                summary=summary,
                findings=findings,
                confidence=0.9,
            )

        if domain == "architecture":
            findings.extend(
                _extract_harness_findings(harness_report, "architecture_checks", changed_files)
            )
            findings.extend(
                _extract_harness_findings(harness_report, "skills_result", changed_files)
            )
            summary = (
                f"Architecture review checked {len(changed_files)} changed file(s) for "
                f"hexagonal and hygiene boundaries ({len(findings)} finding(s))."
            )
            return SpecialistReport(
                domain="architecture",
                summary=summary,
                findings=findings,
                confidence=0.88,
            )

        pytest_result = harness_report.get("pytest_result")
        pytest_status = (
            pytest_result.get("status", "unknown") if isinstance(pytest_result, dict) else "unknown"
        )
        pytest_summary = (
            str(pytest_result.get("summary", ""))
            if isinstance(pytest_result, dict)
            else "No pytest telemetry."
        )
        if pytest_status == "failed":
            findings.append(
                Finding(
                    severity="HIGH",
                    domain="testing",
                    file_path=primary_file,
                    title="Deterministic test battery failed",
                    evidence=pytest_summary or "pytest reported failures.",
                    recommendation="Fix failing tests before merging this pull request.",
                )
            )
        elif pytest_status == "no_tests_found" and any(
            p.startswith("src/") or "/src/" in p for p in changed_files
        ):
            findings.append(
                Finding(
                    severity="MEDIUM",
                    domain="testing",
                    file_path=primary_file,
                    title="Missing automated test suite for src/ changes",
                    evidence=pytest_summary or "No tests/ suite present in snapshot.",
                    recommendation="Add unit tests under tests/ covering the changed modules.",
                )
            )

        summary = (
            f"Testing review observed pytest status '{pytest_status}' across "
            f"{len(changed_files)} changed file(s)."
        )
        return SpecialistReport(
            domain="testing",
            summary=summary,
            findings=findings,
            confidence=0.92,
        )

    @staticmethod
    def _build_pr_verdict(
        user_prompt: str,
        changed_files: list[str],
        harness_report: dict[str, Any],
    ) -> PRVerdict:
        pytest_result = harness_report.get("pytest_result")
        raw_status = (
            str(pytest_result.get("status", "unknown"))
            if isinstance(pytest_result, dict)
            else "unknown"
        )
        test_battery_status: Literal["passed", "failed", "no_tests_found", "unknown"] = (
            raw_status  # type: ignore[assignment]
            if raw_status in ("passed", "failed", "no_tests_found")
            else "unknown"
        )
        test_battery_summary = (
            str(pytest_result.get("summary") or "No test battery summary available.")
            if isinstance(pytest_result, dict)
            else "No test battery summary available."
        )

        specialist_outputs_raw = _extract_json_section(user_prompt, "specialist_outputs", [])
        specialist_outputs: list[dict[str, Any]] = (
            [item for item in specialist_outputs_raw if isinstance(item, dict)]
            if isinstance(specialist_outputs_raw, list)
            else []
        )

        findings: list[Finding] = []
        specialist_summaries: dict[str, str] = {}
        seen_keys: set[tuple[str, str, str]] = set()

        for report in specialist_outputs:
            domain = str(report.get("domain", "unknown"))
            specialist_summaries[domain] = str(report.get("summary", ""))
            for raw_finding in report.get("findings") or []:
                if not isinstance(raw_finding, dict):
                    continue
                candidate = dict(raw_finding)
                candidate["file_path"] = _normalize_citation(
                    str(candidate.get("file_path") or "<repository>"),
                    changed_files,
                )
                try:
                    finding = Finding.model_validate(candidate)
                except ValidationError:
                    continue
                dedup_key = (finding.domain, finding.file_path, finding.title)
                if dedup_key not in seen_keys:
                    seen_keys.add(dedup_key)
                    findings.append(finding)

        has_blocking = bool(harness_report.get("has_blocking_failures")) or (
            test_battery_status == "failed"
        )
        has_high_or_critical = any(f.severity in ("CRITICAL", "HIGH") for f in findings)
        has_medium = any(f.severity == "MEDIUM" for f in findings)
        governance_warnings = harness_report.get("governance_warnings") or []

        if has_blocking or has_high_or_critical:
            verdict: Literal["APPROVE", "REQUEST_CHANGES", "COMMENT"] = "REQUEST_CHANGES"
            reason = "Blocking test failures or CRITICAL/HIGH findings detected."
        elif has_medium or test_battery_status == "no_tests_found" or governance_warnings:
            verdict = "COMMENT"
            reason = "Non-blocking observations or missing test coverage noted."
        else:
            verdict = "APPROVE"
            reason = "All deterministic checks and specialist reviews passed cleanly."

        summary = (
            f"{reason} Evaluated {len(changed_files)} changed file(s) with "
            f"{len(findings)} finding(s); test battery status: {test_battery_status}."
        )

        return PRVerdict(
            verdict=verdict,
            summary=summary,
            test_battery_status=test_battery_status,
            test_battery_summary=test_battery_summary,
            findings=findings,
            specialist_summaries=specialist_summaries,
        )
