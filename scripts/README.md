# `scripts` Directory (DevSecOps Automation)

## Objective
Host operational shell automation scripts that enforce pre-commit and pre-push security hygiene outside Python runtime code.

## Files & Responsibilities
- **`security_audit.sh`**: 4-layer DevSecOps orchestrator running `TruffleHog` (`secrets`), `Semgrep` (`sast` via `config/semgrep_rules.yml`), `Trivy` (`infra` scanning `uv.lock` + `.github/workflows/pr_analyser.yml` + `templates/message_integration_pr_analyser.yml`), and `SkillSpector` (`skills` scanning `.agents/skills/my_version_control` with verified baseline).
- **`webhook_session.sh`**: Time-bounded (default `1h`) orchestrator that starts `pr_analyser.cli serve` on `127.0.0.1:8787`, waits for `/health`, opens the `ngrok` tunnel, guards against `ERR_NGROK_334`/port conflicts (`--replace`), and tears down both processes on timeout or `Ctrl+C`.

## Strict Auto-Documentation Directive
Whenever a new audit layer or operational script is added here, update this `README.md`, [../SECURITY.md](../SECURITY.md), and [../Makefile](../Makefile).

## Dependencies
- Host binaries in `/home/luska/.local/bin/`: `trufflehog`, `semgrep`, `trivy`, `skillspector`.
- Optional host binary for `webhook_session.sh`: `ngrok`.

## Future Enhancements
- Add optional `trivy image` scan target if a `Dockerfile` is introduced for standalone webhook hosting.
