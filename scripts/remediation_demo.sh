#!/usr/bin/env bash
# Mission n2 acceptance #8/#9: run the vulnerable test copy + fixed test copy.
set -euo pipefail
cd "$(dirname "$0")/../examples/vault"
/home/max/.foundry/bin/forge test --use /home/max/contractguard/tools/solc/solc-0.8.33-arm -vv
