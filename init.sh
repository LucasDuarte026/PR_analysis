#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "[PR_analyser] Working directory: $ROOT_DIR"

if [ ! -x ".venv/bin/python" ]; then
    echo "[PR_analyser] Virtualenv .venv not found yet (created in F01 via 'make setup')."
    exit 0
fi

echo "[PR_analyser] L1: Running ruff..."
.venv/bin/ruff check src tests

echo "[PR_analyser] L2/L3: Running pytest..."
.venv/bin/pytest -q
