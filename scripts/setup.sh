#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-python3}"

if [ ! -d ".venv" ]; then
  "$PYTHON_BIN" -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

mkdir -p logs
if [ ! -f "logs/events.json" ]; then
  printf '[]\n' > logs/events.json
fi

if [ ! -f "config.json" ]; then
  cp config.example.json config.json
fi

cat <<'EOF'
PACKETPI setup complete.

Next:
  1. Edit config.json on the receiver and set the sniffing interface.
  2. Start receiver API: scripts/run_receiver_api.sh
  3. Start sender API:   scripts/run_sender_api.sh
  4. Start websites:     scripts/run_receiver_ui.sh and scripts/run_sender_ui.sh
EOF
