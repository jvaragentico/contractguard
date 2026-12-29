#!/usr/bin/env bash
# Continuous discovery loop: enqueue new high-value token contracts every 30 min.
# The API's inline worker picks queued scans up automatically.
PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
V="${CG_VENV:-$HOME/cg-venv}"
cd "$PROJ/backend" || exit 1
while true; do
  "$V/bin/python" -m app.discover --max-new 200 --depth quick >> /tmp/cg_discover.log 2>&1
  sleep 1800
done
