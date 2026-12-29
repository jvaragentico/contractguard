#!/usr/bin/env bash
# Start backend API (with inline worker) + Next.js frontend for local use.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export CG_INLINE_WORKER=1
cd "$ROOT/backend"
"$ROOT/.venv/bin/python" -m uvicorn app.main:app --host 0.0.0.0 --port 8000 &
BACK=$!
cd "$ROOT/frontend"
npm run start -- -p 3000 &
FRONT=$!
trap 'kill $BACK $FRONT 2>/dev/null || true' EXIT INT TERM
echo "API   http://localhost:8000  (docs: /docs)"
echo "UI    http://localhost:3000"
wait
