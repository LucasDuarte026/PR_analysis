# `llm` Module (Cascading External LLM Client)

## Objective
Provide resilient, schema-validated structured LLM completions with mandatory outbound Zero-PII redaction and automatic failover across external endpoints.

## Files & Responsibilities
- **`__init__.py`**: Exports `ModelEndpointConfig`, `LLMProtocol`, `CascadingLLMClient`, `DeterministicHeuristicLLMClient`, and `extract_json_payload`.
- **`client.py`**: Strips `<think>...</think>` blocks and Markdown fences (`extract_json_payload`), resolves credentials strictly from `os.environ` or `.env` files via `dotenv_values` (never shell RC files), scrubs prompts via `redact_pii_and_secrets()` before outbound HTTP, routes primary requests through the local LiteLLM Gateway (`http://127.0.0.1:4000/v1`, model `maestro-primary`, key `PR_ANALYSER_LITELLM_API_KEY` or `LITELLM_API_KEY`) with strict non-bypass failure policy (never silently falls back to direct NVIDIA NIM keys), supports optional client-side `PR_ANALYSER_LITELLM_FALLBACK_MODELS` aliases (short-circuiting on `ConnectError` for the same unreachable gateway) and CI `OPENAI_API_KEY` + `PR_ANALYSER_LLM_MODEL` override when LiteLLM keys are unset, retries Pydantic validation, and tracks `TelemetryMetrics`.

## Strict Auto-Documentation Directive
Whenever default cascade models, timeouts, or structured-output retry semantics change, update this `README.md` and [../../../docs/sdd_specs.md](../../../docs/sdd_specs.md).

## Dependencies
- Depends on `pr_analyser.schemas`, `pr_analyser.security.redact_pii_and_secrets`, `httpx`, `python-dotenv`, and `pydantic`.

## Future Enhancements
- Add optional response-cache layer keyed by `(model, prompt_hash)` for deterministic replay debugging.
