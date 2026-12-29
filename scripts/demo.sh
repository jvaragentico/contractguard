# Demo: run two reference scans (SKUUB reflection token + verified ETH token) and print report paths.
#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="$ROOT/.venv/bin/python"
cd "$ROOT/backend"
echo "== 1) SKUUB (polygon, unverified, reflection accounting) =="
"$PY" -m app.cli scan --chain polygon --address 0xf4d55360aa80ee4982e91c7b015fbd37dcceff35 --depth standard
echo
echo "== 2) Verified ERC20 on Ethereum (Slither + Mythril) =="
"$PY" -m app.cli scan --chain ethereum --address 0xefca9c47633b5b85bafa28c75c9b273e00dc09f7 --depth standard
