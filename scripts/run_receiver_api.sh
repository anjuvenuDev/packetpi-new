#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="$ROOT_DIR/.venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  echo "Missing .venv. Run: scripts/setup.sh" >&2
  exit 1
fi

exec sudo "$PYTHON_BIN" -m uvicorn receiver.receiver_api:app --host 0.0.0.0 --port 8001
