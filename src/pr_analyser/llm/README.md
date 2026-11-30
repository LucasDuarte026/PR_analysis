# `llm` Module (Cascading External LLM Client)

## Objective
Provide resilient, schema-validated structured LLM completions with mandatory outbound Zero-PII redaction and automatic failover across external endpoints.

## Files & Responsibilities
- **`__init__.py`**: Exports `ModelEndpointConfig`, `LLMProtocol`, `CascadingLLMClient`, `DeterministicHeuristicLLMClient`, and `extract_json_payload`.
- **`client.py`**: Strips `<think>...</think>` blocks and Markdown fences (`extract_json_payload`), resolves credentials strictly from `os.environ` or `.env` files via `dotenv_values` (never shell RC files), scrubs prompts via `redact_pii_and_secrets()` before outbound HTTP, cascades across NVIDIA Integrate endpoints (`nemotron-3.5-super-vl-120b` -> `mistral-large-4-1t` -> `nemotron-3.5-lightning-30b` -> `glm-5.3-flash`) plus optional `OPENAI_API_KEY` override, retries Pydantic validation, and tracks `TelemetryMetrics`.

## Strict Auto-Documentation Directive
Whenever default cascade models, timeouts, or structured-output retry semantics change, update this `README.md` and [../../../docs/sdd_specs.md](../../../docs/sdd_specs.md).

## Dependencies
- Depends on `pr_analyser.schemas`, `pr_analyser.security.redact_pii_and_secrets`, `httpx`, `python-dotenv`, and `pydantic`.

## Future Enhancements
- Add optional response-cache layer keyed by `(model, prompt_hash)` for deterministic replay debugging.
