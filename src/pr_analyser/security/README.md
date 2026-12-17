# `security` Module (LGPD Zero-PII & Secret Redaction)

## Objective
Enforce outbound and output LGPD Zero-PII privacy and secret scrubbing at every system trust boundary before data reaches external LLM APIs, logs, or PR comments.

## Files & Responsibilities
- **`__init__.py`**: Exports `redact_pii_and_secrets`.
- **`pii_redactor.py`**: Implements `redact_pii_and_secrets(text: str) -> RedactionResult`, scrubbing URL-embedded credentials, PEM private keys, API/Bearer/AWS/Slack/SendGrid/JWT tokens (`nvapi-`, `sk-`, `ghp_`, `gho_`, `ghs_`, `github_pat_`, `AIza`, `AKIA`/`ASIA`, `xox[baprs]-`, `SG.`), Discord webhooks, email addresses, formatted CPFs, and bare 11-digit CPFs validated via Modulo-11 (`_is_valid_cpf_mod11`) or explicit CPF line context (`cpf`, `documento`, `tax_id`) while preserving non-CPF 11-digit IDs/timestamps, 40-char git SHAs, and port numbers, and flagging prompt-injection strings in `injection_warnings`.

## Strict Auto-Documentation Directive
Whenever new PII patterns, secret prefixes, or prompt-injection heuristics are added here, update this `README.md`, [../../../SECURITY.md](../../../SECURITY.md), and unit tests in `tests/test_f01_foundation.py`.

## Dependencies
- Depends exclusively on `pr_analyser.schemas.RedactionResult` and Python `re`.

## Future Enhancements
- Support custom organization-specific regex allowlists/denylists loaded from config.
