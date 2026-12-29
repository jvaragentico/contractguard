#!/usr/bin/env bash
# ContractGuard — backend (FastAPI) setup + start. Run INSIDE WSL / Linux.
# Usage:  wsl -d Ubuntu -- bash /mnt/c/.../contractguard/start_backend.sh
set -e
PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
V="${CG_VENV:-$HOME/cg-venv}"

# 1) venv on the native Linux FS (fast installs; a project .venv on /mnt/c is slow)
if [ ! -x "$V/bin/python" ]; then
  python3 -m venv "$V" || true
fi

# 2) bootstrap pip (Ubuntu 24.04 venvs ship without pip)
if ! "$V/bin/python" -m pip --version >/dev/null 2>&1; then
  curl -sSL --max-time 60 -o /tmp/get-pip.py https://bootstrap.pypa.io/get-pip.py
  "$V/bin/python" /tmp/get-pip.py --quiet
fi

# 3) deps (idempotent; eth-hash[pycryptodome] is required for the app to boot)
"$V/bin/python" -m pip install --timeout 120 \
  "fastapi>=0.115" "uvicorn[standard]>=0.30" "sqlalchemy>=2.0" "pydantic>=2.7" \
  "httpx>=0.27" "python-multipart>=0.0.9" "jinja2>=3.1" "reportlab>=4.2" \
  "eth-abi>=5.0" "eth-utils>=4.0" "pytest>=8.0" "eth-hash[pycryptodome]"

# 4) already running?
if curl -s --max-time 3 http://127.0.0.1:8000/docs >/dev/null 2>&1; then
  echo "API already running on :8000"
  exit 0
fi

# 5) start
cd "$PROJ/backend"
nohup "$V/bin/python" -m uvicorn app.main:app --host 0.0.0.0 --port 8000 >/tmp/cg_api.log 2>&1 &
sleep 6
tail -8 /tmp/cg_api.log
echo "API ready: http://localhost:8000/docs"

# 6) optional continuous discovery loop (enqueue new high-value tokens every 30 min)
if ! pgrep -f "app.discover" >/dev/null 2>&1; then
  nohup bash "$PROJ/discover_loop.sh" >>/tmp/cg_discover.log 2>&1 &
  echo "discovery loop started (logs: /tmp/cg_discover.log)"
else
  echo "discovery loop already running"
fi
