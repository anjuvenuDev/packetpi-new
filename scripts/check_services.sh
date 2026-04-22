#!/usr/bin/env bash
set -euo pipefail

SENDER_API="${SENDER_API:-http://127.0.0.1:8000}"
RECEIVER_API="${RECEIVER_API:-http://127.0.0.1:8001}"

echo "Receiver:"
curl -fsS "$RECEIVER_API/health"
echo

echo "Sender:"
curl -fsS "$SENDER_API/health"
echo
