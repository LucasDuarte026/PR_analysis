#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON_BIN="${PROJECT_ROOT}/.venv/bin/python"

DURATION="${PR_ANALYSER_TUNNEL_DURATION:-1h}"
PORT="${PR_ANALYSER_WEBHOOK_PORT:-8787}"
NGROK_DOMAIN="${PR_ANALYSER_NGROK_DOMAIN:-catcher-unclip-ferris.ngrok-free.dev}"
REPLACE=true
SERVER_PID=""
LOG_FILE=""

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Start the local PR_analyser webhook server (127.0.0.1:<port>) and open a
time-bounded ngrok tunnel, automatically replacing any existing local instance
and stopping both on timeout or Ctrl+C.

Options:
  --duration <dur>   Tunnel/server lifetime for timeout(1) (default: 1h)
  --port <port>      Local webhook port (default: 8787)
  --url <domain>     Static ngrok domain (default: catcher-unclip-ferris.ngrok-free.dev)
  --replace          Stop existing local ngrok / pr_analyser.cli serve before starting (default)
  --no-replace       Fail if local ngrok or port <port> is already in use
  -h, --help         Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --duration)
      [[ $# -ge 2 ]] || { echo "Error: --duration requires a value." >&2; exit 2; }
      DURATION="$2"
      shift 2
      ;;
    --port)
      [[ $# -ge 2 ]] || { echo "Error: --port requires a value." >&2; exit 2; }
      PORT="$2"
      shift 2
      ;;
    --url)
      [[ $# -ge 2 ]] || { echo "Error: --url requires a value." >&2; exit 2; }
      NGROK_DOMAIN="$2"
      shift 2
      ;;
    --replace)
      REPLACE=true
      shift
      ;;
    --no-replace)
      REPLACE=false
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option '$1'." >&2
      usage >&2
      exit 2
      ;;
  esac
done

if ! [[ "${PORT}" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
  echo "Error: --port must be an integer between 1 and 65535 (got '${PORT}')." >&2
  exit 2
fi

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "Error: Python virtualenv not found at '${PYTHON_BIN}'. Run 'make setup' first." >&2
  exit 1
fi

if ! command -v ngrok >/dev/null 2>&1; then
  echo "Error: 'ngrok' binary not found in PATH." >&2
  exit 1
fi

LOG_FILE="/tmp/pr_analyser_serve_${PORT}.log"

cleanup() {
  local exit_code=$?
  if [[ -n "${SERVER_PID}" ]] && kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo ""
    echo "[webhook-session] Stopping local PR_analyser server (PID ${SERVER_PID})..."
    kill -TERM "${SERVER_PID}" 2>/dev/null || true
    for _ in 1 2 3 4 5 6; do
      if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
        break
      fi
      sleep 0.5
    done
    if kill -0 "${SERVER_PID}" 2>/dev/null; then
      kill -KILL "${SERVER_PID}" 2>/dev/null || true
    fi
    wait "${SERVER_PID}" 2>/dev/null || true
  fi
  exit "${exit_code}"
}

trap cleanup EXIT INT TERM

is_port_busy() {
  "${PYTHON_BIN}" -c "import socket, sys; s = socket.socket(); s.settimeout(0.5); rc = s.connect_ex(('127.0.0.1', ${PORT})); s.close(); sys.exit(0 if rc == 0 else 1)"
}

EXISTING_NGROK_PIDS="$(pgrep -f "ngrok.*${NGROK_DOMAIN}" || true)"
EXISTING_SERVE_PIDS="$(pgrep -f "pr_analyser\\.cli serve.*--port ${PORT}" || true)"

stop_matching_processes() {
  local pattern="$1"
  local label="$2"
  local pids
  pids="$(pgrep -f "${pattern}" || true)"
  if [[ -n "${pids}" ]]; then
    echo "[webhook-session] Stopping existing ${label} process(es): ${pids//$'\n'/ }"
    # Send CONT first in case a previous process was left suspended (STAT: T).
    pkill -CONT -f "${pattern}" 2>/dev/null || true
    pkill -TERM -f "${pattern}" 2>/dev/null || true
    sleep 1
    if pgrep -f "${pattern}" >/dev/null 2>&1; then
      pkill -KILL -f "${pattern}" 2>/dev/null || true
      sleep 0.5
    fi
  fi
}

if [[ "${REPLACE}" == "true" ]]; then
  stop_matching_processes "ngrok.*${NGROK_DOMAIN}" "local ngrok"
  stop_matching_processes "pr_analyser\\.cli serve.*--port ${PORT}" "local PR_analyser server"
else
  if [[ -n "${EXISTING_NGROK_PIDS}" ]]; then
    echo "Error: Local ngrok already running for '${NGROK_DOMAIN}' (PID: ${EXISTING_NGROK_PIDS//$'\n'/ })." >&2
    echo "Hint: Re-run with '--replace' to restart it cleanly, or stop the existing process first." >&2
    exit 1
  fi
  if is_port_busy; then
    echo "Error: Port 127.0.0.1:${PORT} is already in use (PIDs: ${EXISTING_SERVE_PIDS:-unknown})." >&2
    echo "Hint: Re-run with '--replace' if it is an old PR_analyser server, or free port ${PORT}." >&2
    exit 1
  fi
fi

echo "[webhook-session] Starting PR_analyser webhook server on 127.0.0.1:${PORT}..."
(
  cd "${PROJECT_ROOT}"
  exec "${PYTHON_BIN}" -m pr_analyser.cli serve --host 127.0.0.1 --port "${PORT}"
) >"${LOG_FILE}" 2>&1 &
SERVER_PID=$!

READY=false
for _ in $(seq 1 30); do
  if ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "Error: PR_analyser server exited unexpectedly during startup. Last log lines:" >&2
    tail -n 30 "${LOG_FILE}" >&2 || true
    exit 1
  fi
  if "${PYTHON_BIN}" -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${PORT}/health', timeout=1)" >/dev/null 2>&1; then
    READY=true
    break
  fi
  sleep 0.5
done

if [[ "${READY}" != "true" ]]; then
  echo "Error: PR_analyser server did not become healthy on 127.0.0.1:${PORT}/health within 15s." >&2
  tail -n 30 "${LOG_FILE}" >&2 || true
  exit 1
fi

echo "[webhook-session] Server healthy (PID ${SERVER_PID}, log: ${LOG_FILE})."
echo "[webhook-session] Opening ngrok tunnel https://${NGROK_DOMAIN} -> 127.0.0.1:${PORT} for ${DURATION}..."
echo "[webhook-session] Press Ctrl+C anytime to close both tunnel and server."

set +e
NGROK_ARGS=(http --url="https://${NGROK_DOMAIN}" "${PORT}")
if [[ ! -t 0 ]]; then
  NGROK_ARGS+=(--log=stdout)
fi
timeout --foreground "${DURATION}" ngrok "${NGROK_ARGS[@]}"
NGROK_RC=$?
set -e

if [[ "${NGROK_RC}" -eq 124 ]]; then
  echo "[webhook-session] Time limit (${DURATION}) reached. Closing session cleanly."
  exit 0
fi

exit "${NGROK_RC}"
