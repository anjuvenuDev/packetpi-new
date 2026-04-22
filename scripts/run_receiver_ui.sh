#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

STREAMLIT_BIN="$ROOT_DIR/.venv/bin/streamlit"
if [ ! -x "$STREAMLIT_BIN" ]; then
  echo "Missing .venv. Run: scripts/setup.sh" >&2
  exit 1
fi

exec "$STREAMLIT_BIN" run ui/streamlit_receiver.py --server.address 0.0.0.0 --server.port 8501
