"""Deterministic LGPD Zero-PII, secret scrubbing, and prompt-injection detector."""

import re

from pr_analyser.schemas import RedactionResult

_URL_CREDENTIALS_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s:@/]+):([^\s@/]+)@"
)

_DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9._-]+"
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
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

_AWS_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9_])"
)

_SLACK_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9_])"
)

_SENDGRID_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_])"
)

_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
    r"(?![A-Za-z0-9_.-])"
)

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

_FORMATTED_CPF_RE = re.compile(
    r"(?<![A-Za-z0-9])\d{3}\.\d{3}\.\d{3}-\d{2}(?![A-Za-z0-9])"
)

_BARE_CPF_RE = re.compile(
    r"(?<![A-Fa-f0-9_.-])\d{11}(?![A-Fa-f0-9_.-])"
)

_CPF_CONTEXT_RE = re.compile(r"(?i)\b(?:cpf|documento|tax_id)\b")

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


def _is_valid_cpf_mod11(digits: str) -> bool:
    if len(digits) != 11 or not digits.isdigit() or len(set(digits)) == 1:
        return False
    total1 = sum(int(digits[i]) * (10 - i) for i in range(9))
    rem1 = (total1 * 10) % 11
    d1 = 0 if rem1 == 10 else rem1
    if d1 != int(digits[9]):
        return False
    total2 = sum(int(digits[i]) * (11 - i) for i in range(10))
    rem2 = (total2 * 10) % 11
    d2 = 0 if rem2 == 10 else rem2
    return d2 == int(digits[10])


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

    for secret_re in (
        _PEM_PRIVATE_KEY_RE,
        _DISCORD_WEBHOOK_RE,
        _BEARER_TOKEN_RE,
        _API_SECRET_RE,
        _AWS_KEY_RE,
        _SLACK_TOKEN_RE,
        _SENDGRID_KEY_RE,
        _JWT_RE,
    ):
        scrubbed, n_secret = _sub_with_count(secret_re, "[REDACTED_SECRET]", scrubbed)
        counts["secret"] += n_secret

    scrubbed, n_email = _sub_with_count(_EMAIL_RE, "[REDACTED_EMAIL]", scrubbed)
    counts["email"] += n_email

    scrubbed, n_cpf = _sub_with_count(_FORMATTED_CPF_RE, "[REDACTED_CPF]", scrubbed)
    counts["cpf"] += n_cpf

    bare_cpf_count = 0

    def _replace_bare_cpf(match: re.Match[str]) -> str:
        nonlocal bare_cpf_count
        digits = match.group(0)
        line_start = scrubbed.rfind("\n", 0, match.start()) + 1
        line_prefix = scrubbed[line_start : match.start()]
        if _is_valid_cpf_mod11(digits) or _CPF_CONTEXT_RE.search(line_prefix):
            bare_cpf_count += 1
            return "[REDACTED_CPF]"
        return digits

    scrubbed = _BARE_CPF_RE.sub(_replace_bare_cpf, scrubbed)
    counts["cpf"] += bare_cpf_count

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
