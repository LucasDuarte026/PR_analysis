#!/usr/bin/env bash
# 4-Layer DevSecOps Orchestrator for PR_analyser.
# Executes automated security verification across:
#   1. secrets : TruffleHog (Git history when present + working-tree targets)
#   2. sast    : Semgrep (static Python/SQL/LGPD rules in config/semgrep_rules.yml)
#   3. infra   : Trivy (supply-chain CVEs in uv.lock + GitHub Actions workflow configs)
#   4. skills  : SkillSpector (agent skill audit against prompt injection & bytecode pollution)

set -euo pipefail

export PATH="/home/luska/.local/bin:$PATH"
export SEMGREP_SEND_METRICS=off

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

MODE="${1:-all}"
FAILURES=0

check_binary() {
    local bin_name="$1"
    if ! command -v "$bin_name" >/dev/null 2>&1; then
        echo "[ERROR] Required binary '$bin_name' not found in PATH (/home/luska/.local/bin)." >&2
        return 1
    fi
}

print_header() {
    local title="$1"
    echo ""
    echo "========================================================================"
    echo " $title"
    echo "========================================================================"
}

run_secrets() {
    print_header "1/4 [TruffleHog] Scanning Git History & Repository Files for Secrets"
    check_binary "trufflehog" || return 1

    if git rev-parse --verify HEAD >/dev/null 2>&1; then
        local base_commit="HEAD~20"
        if ! git rev-parse --verify "$base_commit" >/dev/null 2>&1; then
            base_commit="$(git rev-list --max-parents=0 HEAD | tail -n 1)"
        fi
        echo "-> Scanning Git history since $base_commit (verified credentials only)..."
        trufflehog git file://. \
            --since-commit "$base_commit" \
            --only-verified \
            --fail || return 1
    else
        echo "-> [INFO] Repository has no commits yet; skipping git-history scan."
    fi

    echo "-> Scanning src/, scripts/, tests/, .github/, and templates/..."
    trufflehog filesystem \
        src/ scripts/ tests/ .github/ templates/ \
        --only-verified \
        --fail || return 1

    echo "[OK] TruffleHog completed with zero verified secret leaks."
}

run_sast() {
    print_header "2/4 [Semgrep] Static Application Security Testing (SAST)"
    check_binary "semgrep" || return 1

    echo "-> Scanning src/ and scripts/ with config/semgrep_rules.yml..."
    semgrep scan \
        --config config/semgrep_rules.yml \
        --error \
        --quiet \
        src/ scripts/ || return 1

    echo "[OK] Semgrep completed with zero blocking vulnerabilities."
}

run_infra() {
    print_header "3/4 [Trivy] Dependency Supply-Chain & CI Workflow Hardening"
    check_binary "trivy" || return 1

    local trivy_cache="$HOME/.cache/trivy"
    local free_mb
    free_mb="$(df -Pm "$HOME" | awk 'NR==2 {print $4}')"
    local skip_db_flag=()

    if [ -f "$trivy_cache/db/trivy.db" ]; then
        skip_db_flag=(--skip-db-update)
    elif [ "$free_mb" -lt 2200 ]; then
        trivy_cache="/dev/shm/trivy-cache"
        export TMPDIR="/dev/shm"
        echo "[WARN] Free space under \$HOME (${free_mb} MB < 2200 MB); using RAM cache ($trivy_cache)."
    fi

    echo "-> Scanning requirements.txt for HIGH/CRITICAL CVEs and leaked secrets..."
    trivy fs \
        --cache-dir "$trivy_cache" \
        "${skip_db_flag[@]}" \
        --scanners vuln,secret \
        --severity HIGH,CRITICAL \
        --ignore-unfixed \
        --exit-code 1 \
        --quiet \
        requirements.txt || return 1

    echo "-> Scanning GitHub Actions workflows for misconfigurations and secrets..."
    local workflow_file
    for workflow_file in .github/workflows/pr_analyser.yml templates/message_integration_pr_analyser.yml; do
        echo "   [Trivy] Inspecting $workflow_file..."
        trivy fs \
            --cache-dir "$trivy_cache" \
            "${skip_db_flag[@]}" \
            --scanners misconfig,secret \
            --severity CRITICAL \
            --exit-code 1 \
            --quiet \
            "$workflow_file" || return 1
    done

    echo "[OK] Trivy completed with zero CRITICAL/HIGH blocking findings."
}

run_skills() {
    print_header "4/4 [SkillSpector] Auditing Agent Skills Against Prompt Injection"
    check_binary "skillspector" || return 1

    if find .agents/skills -type d -name "__pycache__" -o -name "*.pyc" 2>/dev/null | grep -q .; then
        echo "[ERROR] Compiled Python bytecode (__pycache__/*.pyc) detected inside .agents/skills/." >&2
        return 1
    fi

    echo "-> Scanning .agents/skills/my_version_control with verified baseline (--no-llm)..."
    skillspector scan .agents/skills/my_version_control \
        --no-llm \
        --baseline .agents/skills/my_version_control/.skillspector-baseline.yaml \
        --fail-on-findings || return 1

    echo "[OK] SkillSpector completed with zero active skill security findings."
}

run_stage() {
    local stage_name="$1"
    local stage_fn="$2"

    if ! "$stage_fn"; then
        echo "[FAIL] Stage '$stage_name' reported blocking issues." >&2
        FAILURES=$((FAILURES + 1))
    fi
}

case "$MODE" in
    secrets)
        run_stage "secrets (TruffleHog)" run_secrets
        ;;
    sast)
        run_stage "sast (Semgrep)" run_sast
        ;;
    infra)
        run_stage "infra (Trivy)" run_infra
        ;;
    skills)
        run_stage "skills (SkillSpector)" run_skills
        ;;
    quick)
        run_stage "secrets (TruffleHog)" run_secrets
        run_stage "sast (Semgrep)" run_sast
        run_stage "skills (SkillSpector)" run_skills
        ;;
    all)
        run_stage "secrets (TruffleHog)" run_secrets
        run_stage "sast (Semgrep)" run_sast
        run_stage "infra (Trivy)" run_infra
        run_stage "skills (SkillSpector)" run_skills
        ;;
    *)
        echo "Usage: $0 {all|quick|secrets|sast|infra|skills}" >&2
        exit 2
        ;;
esac

echo ""
echo "========================================================================"
if [ "$FAILURES" -eq 0 ]; then
    echo " DEVSECOPS RESULT: APPROVED (all requested layers passed)"
    echo "========================================================================"
    exit 0
else
    echo " DEVSECOPS RESULT: REJECTED ($FAILURES failing stage(s))"
    echo "========================================================================"
    exit 1
fi
