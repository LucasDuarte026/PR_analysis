# Security Policy

## Supported Versions

Only the latest stable release series receives active security patches, dependency updates, and DevSecOps gate verification.

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `1.0.x` | :white_check_mark: | Current official stable release (`v1.0.0`) |
| `< 1.0.0` | :x: | Pre-release development snapshots — upgrade to `1.0.x` |

---

## Automated 4-Layer DevSecOps Controls

This repository enforces defense-in-depth security controls prior to commits and pushes via [`scripts/security_audit.sh`](./scripts/security_audit.sh) and `Makefile` targets:

1. **Secret Scanning (`TruffleHog` — `make security-secrets`)**: Inspects recent Git commit history (when initialized) and working-tree files (`src/`, `scripts/`, `tests/`, `.github/`, `templates/`) for verified secrets, API keys, and private credentials.
2. **Static Application Security Testing (`Semgrep` — `make security-sast`)**: Runs custom high-signal Python/Flask/SQL/LGPD rules (`config/semgrep_rules.yml`) across `src/` and `scripts/` in blocking mode (`--error`).
3. **Supply-Chain & CI Hardening (`Trivy` — `make security-infra`)**: Scans `uv.lock` for `HIGH`/`CRITICAL` CVEs and audits `.github/workflows/pr_analyser.yml` and `templates/message_integration_pr_analyser.yml` for misconfigurations and leaked secrets.
4. **AI Agent Skill Auditing (`SkillSpector` — `make security-skills`)**: Audits bundled agent skills under `.agents/skills/` against prompt injection, data exfiltration, `__pycache__` pollution, and unsafe tool patterns using a verified baseline.

Run the complete local verification suite before proposing or submitting a pull request:

```bash
make security-audit
```

---

## Data Privacy & LGPD Zero-PII Guarantee

- **Outbound LLM Trust Boundary (`src/pr_analyser/security/pii_redactor.py`)**: `CascadingLLMClient` deterministically scrubs emails (`[REDACTED_EMAIL]`), Brazilian CPFs (`[REDACTED_CPF]`), API/Bearer tokens (`[REDACTED_SECRET]`), Discord webhooks, and URL-embedded credentials (`[REDACTED_CREDENTIALS]`) from both `system_prompt` and `user_prompt` before any external HTTP request leaves the host.
- **Prompt Injection Telemetry**: Suspicious instruction-override payloads inside diffs are flagged in `injection_warnings` metadata without altering execution flow.
- **Defense-in-Depth Output Scrubbing (`src/pr_analyser/publishers/markdown_comment.py`)**: Rendered sticky PR comments pass through `redact_pii_and_secrets()` a second time before disk write or GitHub REST API posting.
- **Safe Persistence & Path Confinement**: `RulesVectorIndex` persists TF-IDF metadata using JSON + float32 blobs in SQLite (zero `pickle` deserialization), and `SnapshotCodeSearch` strictly validates `Path.resolve().is_relative_to(worktree_path)` to block path traversal and temporal leakage.
- **GitHub Token Hygiene (`src/pr_analyser/publishers/github_poster.py`)**: HTTP exceptions and error responses are scrubbed so `GITHUB_TOKEN` or Bearer credentials never appear in logs or return payloads.

---

## Reporting a Vulnerability

**Do not disclose security vulnerabilities publicly in GitHub Issues or Pull Requests.**

If you discover a vulnerability, secret exposure, or LGPD/PII leak vector:

1. **GitHub Private Vulnerability Reporting**: Navigate to the **Security** tab of this repository and select **Report a vulnerability** (preferred private channel).
2. **Direct Maintainer Contact**: Contact the repository maintainers privately with:
   - Affected component (`security`, `git_loader`, `harness`, `rag`, `llm`, `graph`, `publishers`, or `cli`).
   - Minimal reproduction steps or proof of concept (with all real customer data, tokens, and DSNs redacted).
   - Impact assessment and suggested remediation, if known.

We aim to acknowledge reports within **48 hours** and deliver a validated patch with a regression test on the active `1.0.x` release line.
