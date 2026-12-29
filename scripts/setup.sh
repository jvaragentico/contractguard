#!/usr/bin/env bash
# One-shot setup: python 3.12 venv (backend + slither), python 3.11 venv (mythril),
# echidna binary, native solc 0.8.33 (aarch64), foundry, frontend deps.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UV="${UV:-$HOME/.hermes/tools/uv-0.13.5-linux-arm64/uv}"
cd "$ROOT"

mkdir -p tools/solc tools/solcjs
if [ ! -x .venv/bin/python ]; then
  "$UV" venv --python 3.12 .venv
  "$UV" pip install --python .venv/bin/python -r backend/requirements.txt
fi

# Mythril: needs py3.11 + z3-solver 4.13.4 wheel on aarch64 (0.24.8 pins <=4.12.5 which has no arm wheel)
if [ ! -x .venv-myth2/bin/myth ]; then
  "$UV" venv --python 3.11 .venv-myth2
  "$UV" pip install --python .venv-myth2/bin/python --no-deps mythril==0.24.8
  "$UV" pip install --python .venv-myth2/bin/python 'z3-solver==4.13.4.0' blake2b-py 'coloredlogs>=10' \
    'coincurve>=13' cytoolz asn1crypto configparser 'coverage<7,>6' 'py_ecc>=1.4.7,<5' 'eth-abi>=4,<5' \
    'eth-account>=0.8' ethereum-input-decoder 'eth-hash>=0.3.1,<0.4' eth-keyfile 'eth-rlp>=0.3,<0.4' \
    eth-utils 'hexbytes<0.3' jinja2 'MarkupSafe<2.1' mock 'mypy-extensions<1' numpy 'persistent>=4.2' \
    py-flags 'py-evm==0.7.0a1' 'py-solc-x<2' py-solc pyparsing 'rlp>=3,<4' semantic_version scikit-learn \
    'transaction>=2.2.1' matplotlib certifi requests pyasn1 pyasn1-modules ply 'setuptools<81'
fi

# Echidna (aarch64)
if [ ! -x tools/echidna ]; then
  curl -sL https://github.com/crytic/echidna/releases/download/v2.4.0/echidna-2.4.0-aarch64-linux.tar.gz \
    | tar xz -C tools
fi

# Native solc 0.8.33 for aarch64 (solidity releases ship arm only from 0.8.33)
if [ ! -x tools/solc/solc-0.8.33-arm ]; then
  curl -sL https://github.com/argotorg/solidity/releases/download/v0.8.33/solc-static-linux-arm \
    -o tools/solc/solc-0.8.33-arm && chmod +x tools/solc/solc-0.8.33-arm
fi
cat > tools/solc/solc <<EOF
#!/bin/sh
exec $ROOT/tools/solc/solc-0.8.33-arm "\$@"
EOF
chmod +x tools/solc/solc
ln -sf "$ROOT/tools/solc/solc" "$ROOT/.venv/bin/solc-native" 2>/dev/null || true

# Foundry
if [ ! -x "$HOME/.foundry/bin/forge" ]; then
  curl -sL https://foundry.paradigm.xyz | bash
  "$HOME/.foundry/bin/foundryup"
fi

cd frontend && npm install --no-audit --no-fund
echo "setup done"
