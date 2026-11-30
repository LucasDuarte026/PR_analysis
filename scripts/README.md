# `scripts` Directory (DevSecOps Automation)

## Objective
Host operational shell automation scripts that enforce pre-commit and pre-push security hygiene outside Python runtime code.

## Files & Responsibilities
- **`security_audit.sh`**: 4-layer DevSecOps orchestrator running `TruffleHog` (`secrets`), `Semgrep` (`sast` via `config/semgrep_rules.yml`), `Trivy` (`infra` scanning `uv.lock` + `.github/workflows/pr_analyser.yml` + `templates/message_integration_pr_analyser.yml`), and `SkillSpector` (`skills` scanning `.agents/skills/my_version_control` with verified baseline).

## Strict Auto-Documentation Directive
Whenever a new audit layer or operational script is added here, update this `README.md`, [../SECURITY.md](../SECURITY.md), and [../Makefile](../Makefile).

## Dependencies
- Host binaries in `/home/luska/.local/bin/`: `trufflehog`, `semgrep`, `trivy`, `skillspector`.

## Future Enhancements
- Add optional `trivy image` scan target if a `Dockerfile` is introduced for standalone webhook hosting.
