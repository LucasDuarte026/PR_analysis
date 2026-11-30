## Summary

Describe what changed, which module(s) under `src/pr_analyser/` were touched, and why.

- **Branch Type:** `feature/*` | `fix/*` | `hotfix/*` | `refactor/*` | `docs/*` | `chore/*` (never commit directly to `main`)
- **Related Issue / Spec:** `#` or `REQ-XX` (`docs/sdd_specs.md`)

---

## Type of Change

- [ ] `feat`: New backward-compatible feature (`MINOR`)
- [ ] `fix`: Bug fix or security/harness hardening (`PATCH`)
- [ ] `refactor`: Code cleanup without behavior change
- [ ] `docs`: Documentation / SDD / `docs/CHANGELOG.md` update
- [ ] `test`: Unit tests or Golden-Set eval additions
- [ ] `chore`: Build, CI/DevSecOps, dependencies, or release bump

---

## Verification & Governance Checklist

### 1. Automated Tests & SDD Zero Doc-Drift
- [ ] Ran full verification gate: `make check` (`ruff check src tests`, `compileall`, and all `pytest` unit + Golden-Set eval suites pass)
- [ ] Updated module `README.md` (`src/pr_analyser/`, `security/`, `git_loader/`, `harness/`, `rag/`, `llm/`, `graph/`, `publishers/`, or `scripts/`) if code inside those directories changed
- [ ] Updated `VERSION` and `docs/CHANGELOG.md` (when releasing or bumping SemVer)
- [ ] All Markdown links use portable relative paths (zero local absolute paths or file-scheme URIs)

### 2. DevSecOps Gate & LGPD Zero-PII Compliance
- [ ] Ran `make security-audit` (`TruffleHog` + `Semgrep` + `Trivy` + `SkillSpector`) with zero active findings
- [ ] Verified no `.env`, API tokens, `*.sqlite*`, `*.db`, or `aulas/` artifacts were staged
- [ ] Verified LGPD Zero-PII redaction invariants (`pii_redactor.py`, `CascadingLLMClient`, `render_sticky_pr_comment`) remain intact
- [ ] Verified `SnapshotCodeSearch` path-confinement and `open_pr_snapshot` detached `git worktree` cleanup remain intact
