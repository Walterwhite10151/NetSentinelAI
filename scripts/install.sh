#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

SKIP_VENV=0
SKIP_DB_INIT=0
MODELS_ROOT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-venv) SKIP_VENV=1; shift ;;
    --skip-db-init) SKIP_DB_INIT=1; shift ;;
    --models-root) MODELS_ROOT="$2"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

echo "=== NetSentinel AI 2.0 Installer (Linux / macOS) ==="

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: python3 >= 3.11 is required on PATH." >&2
  exit 1
fi

PY_BIN="python3"
if [[ "$SKIP_VENV" -eq 0 ]]; then
  if [[ ! -x "$REPO_ROOT/.venv/bin/python" ]]; then
    echo "Creating virtual environment in .venv..."
    python3 -m venv .venv
  fi
  PY_BIN="$REPO_ROOT/.venv/bin/python"
  echo "Installing dependencies from requirements.txt..."
  "$PY_BIN" -m pip install --upgrade pip
  "$PY_BIN" -m pip install -r requirements.txt
fi

echo "Verifying dependency consistency (pip check)..."
"$PY_BIN" -m pip check

if [[ "$SKIP_DB_INIT" -eq 0 ]]; then
  echo "Initializing local SQLite baseline and incident databases..."
  "$PY_BIN" scripts/init_db.py
fi

OS_NAME="$(uname -s)"
if [[ "$OS_NAME" == "Linux" ]]; then
  echo "Linux privilege note: for non-root passive capture, run with sudo or grant capabilities:"
  echo "  sudo setcap cap_net_raw,cap_net_admin=eip \"\$(readlink -f '$PY_BIN')\""
elif [[ "$OS_NAME" == "Darwin" ]]; then
  echo "macOS privilege note: install Wireshark ChmodBPF or run as root so /dev/bpf* is readable."
fi

if [[ -n "$MODELS_ROOT" && -d "$MODELS_ROOT" ]]; then
  echo "Verifying model bundles under $MODELS_ROOT..."
  "$PY_BIN" scripts/verify_bundles.py --models-root "$MODELS_ROOT" >/dev/null
fi

echo "Running launcher preflight validation (DEMO check-only)..."
"$PY_BIN" scripts/start_netsentinel.py --mode demo --check-only

echo "Installation and preflight complete."
echo "Next: export NETSENTINEL_MODELS_ROOT=<PATH_TO_MODELS_V2> and launch with:"
echo "  $PY_BIN scripts/start_netsentinel.py --mode live"
