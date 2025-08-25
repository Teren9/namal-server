#!/usr/bin/env bash
set -euo pipefail
HOST=${HOST:-0.0.0.0}
PORT=${PORT:-3001}
SAVE_DIR=${SAVE_DIR:-captures}
sudo python3 tcp_server.py --host "$HOST" --port "$PORT" --save "$SAVE_DIR" --debug

