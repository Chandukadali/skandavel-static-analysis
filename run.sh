#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

HOST="${SKANDAVEL_HOST:-0.0.0.0}"
PORT="${SKANDAVEL_PORT:-8000}"

echo "=== Skandavel Static Analysis Workbench (macOS / Linux) ==="

PY_BIN=""
for candidate in python3 python; do
  if command -v "$candidate" >/dev/null 2>&1; then
    if "$candidate" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
      PY_BIN="$candidate"
      break
    fi
  fi
done

if [[ -z "$PY_BIN" ]]; then
  echo "[ERROR] Python 3.9+ is required." >&2
  exit 1
fi

if [[ ! -x "backend/venv/bin/python" ]]; then
  echo "[*] Creating virtual environment in backend/venv..."
  "$PY_BIN" -m venv backend/venv
fi

VENV_PY="$REPO_ROOT/backend/venv/bin/python"
"$VENV_PY" install_deps.py

echo ""
echo "[READY] Local browser: http://127.0.0.1:${PORT}"
echo "[READY] API docs     : http://127.0.0.1:${PORT}/api/docs"
echo ""
exec "$VENV_PY" backend/main.py --host "$HOST" --port "$PORT"
