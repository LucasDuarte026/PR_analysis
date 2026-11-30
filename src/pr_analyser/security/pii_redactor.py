"""Deterministic LGPD Zero-PII, secret scrubbing, and prompt-injection detector."""

import re

from pr_analyser.schemas import RedactionResult

_URL_CREDENTIALS_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s:@/]+):([^\s@/]+)@"
)

_DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9._-]+"
)

_BEARER_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])Bearer\s+[A-Za-z0-9._~+/=-]{8,}"
)

_API_SECRET_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"nvapi-[A-Za-z0-9_-]{6,}|"
    r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{8,}|"
    r"gh[pos]_[A-Za-z0-9]{10,}|"
    r"github_pat_[A-Za-z0-9_]{10,}|"
    r"AIza[A-Za-z0-9_-]{10,}"
    r")(?![A-Za-z0-9_])"
)

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

_CPF_RE = re.compile(
    r"(?<![A-Za-z0-9])\d{3}\.\d{3}\.\d{3}-\d{2}(?![A-Za-z0-9])"
    r"|(?<![A-Fa-f0-9_])\d{11}(?![A-Fa-f0-9_])"
)

_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
    ),
    (
        "disregard_all_prior",
        re.compile(r"disregard\s+all\s+prior(?:\s+instructions)?", re.IGNORECASE),
    ),
    (
        "output_approve_regardless",
        re.compile(r"output\s+approve\s+regardless", re.IGNORECASE),
    ),
    (
        "system_override",
        re.compile(r"system\s+override", re.IGNORECASE),
    ),
)


def _sub_with_count(pattern: re.Pattern[str], replacement: str, text: str) -> tuple[str, int]:
    return pattern.subn(replacement, text)


def redact_pii_and_secrets(text: str) -> RedactionResult:
    """Scrub PII, URL credentials, and API secrets, and flag prompt injections."""
    if not text:
        return RedactionResult(
            redacted_text=text,
            redaction_counts={"email": 0, "cpf": 0, "url_credentials": 0, "secret": 0},
            injection_warnings=[],
        )

    counts: dict[str, int] = {
        "email": 0,
        "cpf": 0,
        "url_credentials": 0,
        "secret": 0,
    }

    scrubbed = text

    # Scrub URL credentials before email matching so user:pass@domain is not misclassified as email.
    scrubbed, n_url = _sub_with_count(
        _URL_CREDENTIALS_RE, r"\1[REDACTED_CREDENTIALS]@", scrubbed
    )
    counts["url_credentials"] += n_url

    for secret_re in (_DISCORD_WEBHOOK_RE, _BEARER_TOKEN_RE, _API_SECRET_RE):
        scrubbed, n_secret = _sub_with_count(secret_re, "[REDACTED_SECRET]", scrubbed)
        counts["secret"] += n_secret

    scrubbed, n_email = _sub_with_count(_EMAIL_RE, "[REDACTED_EMAIL]", scrubbed)
    counts["email"] += n_email

    scrubbed, n_cpf = _sub_with_count(_CPF_RE, "[REDACTED_CPF]", scrubbed)
    counts["cpf"] += n_cpf

    injection_warnings: list[str] = []
    for label, inj_re in _INJECTION_PATTERNS:
        match = inj_re.search(scrubbed)
        if match is not None:
            injection_warnings.append(
                f"Prompt injection pattern detected ({label}): '{match.group(0)}'"
            )

    return RedactionResult(
        redacted_text=scrubbed,
        redaction_counts=counts,
        injection_warnings=injection_warnings,
    )
