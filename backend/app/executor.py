"""On-chain execution: direct calls, AtomicFlashExecutor deploy, and Aave V3 flash-loan calls.

All signing is done locally by Foundry `cast`; the private key is supplied per request and
never persisted (only derived sender address is stored).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

from eth_abi import encode
from eth_utils import keccak

from . import config


class ExecutionError(RuntimeError):
    pass


def _cast(args: list[str], timeout: int = 180) -> str:
    cmd = [config.CAST_BIN, *args]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise ExecutionError((p.stderr or p.stdout or "cast failed").strip())
    return p.stdout.strip()


def normalize_key(private_key: str) -> str:
    k = (private_key or "").strip()
    if not k:
        raise ExecutionError("private key required")
    if not k.startswith("0x"):
        k = "0x" + k
    if not re.fullmatch(r"0x[0-9a-fA-F]{64}", k):
        raise ExecutionError("private key must be 32-byte hex (0x + 64 hex chars)")
    return k


def derive_address(private_key: str) -> str:
    return _cast(["wallet", "address", "--private-key", normalize_key(private_key)]).strip()


def compile_executor(force: bool = False) -> dict[str, str]:
    src = config.ROOT / "contracts" / "AtomicFlashExecutor.sol"
    out = config.DATA_DIR / "build" / "atomic"
    out.mkdir(parents=True, exist_ok=True)
    bin_path = out / "AtomicFlashExecutor.bin"
    abi_path = out / "AtomicFlashExecutor.abi"
    if force or not bin_path.exists() or not abi_path.exists() or src.stat().st_mtime > bin_path.stat().st_mtime:
        p = subprocess.run(
            [config.NATIVE_SOLC, "--bin", "--abi", "--optimize", str(src), "-o", str(out)],
            capture_output=True, text=True, timeout=120,
        )
        if p.returncode != 0:
            raise ExecutionError((p.stderr or p.stdout or "solc failed").strip())
    return {"binary": bin_path.read_text().strip(), "abi": abi_path.read_text().strip()}


def _parse_receipt(out: str) -> dict[str, Any]:
    try:
        data = json.loads(out)
    except Exception:
        # cast may emit a couple of JSON lines
        for line in reversed(out.splitlines()):
            if line.strip().startswith("{"):
                try:
                    data = json.loads(line)
                    break
                except Exception:
                    pass
        else:
            raise ExecutionError(f"could not parse cast output: {out[:400]}")
    if not isinstance(data, dict):
        raise ExecutionError(f"unexpected cast output: {out[:400]}")
    return data


def _format_receipt(data: dict[str, Any]) -> dict[str, Any]:
    def hx(v: Any) -> int | None:
        if v is None:
            return None
        try:
            return int(v, 16) if isinstance(v, str) and v.startswith("0x") else int(v)
        except Exception:
            return None

    status = hx(data.get("status"))
    return {
        "tx_hash": data.get("transactionHash") or data.get("hash"),
        "status": "confirmed" if status in (1, None) else "failed",
        "block_number": hx(data.get("blockNumber")),
        "gas_used": hx(data.get("gasUsed")),
        "effective_gas_price": hx(data.get("effectiveGasPrice")),
        "contract_address": data.get("contractAddress"),
        "raw": data,
    }


def send_transaction(private_key: str, chain: str, to: str, value_wei: int = 0,
                     data: str = "0x", rpc_url: str | None = None,
                     gas_limit: int | None = None, timeout: int = 180) -> dict[str, Any]:
    key = normalize_key(private_key)
    rpc = config.rpc_url(chain, rpc_url)
    args = ["send", "--json", "--private-key", key, "--rpc-url", rpc]
    if value_wei:
        args += ["--value", str(int(value_wei))]
    if gas_limit:
        args += ["--gas-limit", str(int(gas_limit))]
    args += ["--data", data or "0x", to]
    out = _cast(args, timeout=timeout)
    receipt = _format_receipt(_parse_receipt(out))
    receipt["sender"] = derive_address(key)
    receipt["target"] = to
    return receipt


def deploy_executor(private_key: str, chain: str, rpc_url: str | None = None,
                    timeout: int = 180) -> dict[str, Any]:
    key = normalize_key(private_key)
    rpc = config.rpc_url(chain, rpc_url)
    art = compile_executor()
    bytecode = art["binary"]
    if not bytecode.startswith("0x"):
        bytecode = "0x" + bytecode
    out = _cast(["send", "--json", "--private-key", key, "--rpc-url", rpc, "--create", bytecode], timeout=timeout)
    receipt = _format_receipt(_parse_receipt(out))
    receipt["sender"] = derive_address(key)
    if not receipt.get("contract_address"):
        raise ExecutionError("deployment receipt missing contractAddress")
    receipt["target"] = receipt["contract_address"]
    return receipt


def encode_execute(target: str, value_wei: int = 0, data: str = "0x") -> str:
    sel = keccak(text="execute(address,uint256,bytes)")[:4]
    raw = bytes.fromhex((data or "0x")[2:]) if (data or "0x") not in ("0x", "") else b""
    return "0x" + (sel + encode(["address", "uint256", "bytes"], [target, int(value_wei), raw])).hex()


def encode_execute_batch(targets: list[str], values: list[int], datas: list[str]) -> str:
    sel = keccak(text="executeBatch(address[],uint256[],bytes[])")[:4]
    raws = [bytes.fromhex((d or "0x")[2:]) if (d or "0x") not in ("0x", "") else b"" for d in datas]
    return "0x" + (sel + encode(
        ["address[]", "uint256[]", "bytes[]"], [targets, [int(v) for v in values], raws],
    )).hex()


def encode_flash_execute(pool: str, asset: str, amount: int, targets: list[str],
                         values: list[int], datas: list[str]) -> str:
    sel = keccak(text="flashExecute(address,address,uint256,address[],uint256[],bytes[])")[:4]
    raws = [bytes.fromhex((d or "0x")[2:]) if (d or "0x") not in ("0x", "") else b"" for d in datas]
    return "0x" + (sel + encode(
        ["address", "address", "uint256", "address[]", "uint256[]", "bytes[]"],
        [pool, asset, int(amount), targets, [int(v) for v in values], raws],
    )).hex()


def encode_withdraw(token: str, amount: int) -> str:
    sel = keccak(text="withdraw(address,uint256)")[:4]
    return "0x" + (sel + encode(["address", "uint256"], [token, int(amount)])).hex()
