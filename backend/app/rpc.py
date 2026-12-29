"""Minimal JSON-RPC client + bytecode selector scanner."""
from __future__ import annotations

import logging
import time
from typing import Any

import httpx
from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_utils import keccak

log = logging.getLogger("cg.rpc")

# Known selectors for function-inventory and pair-feature detection.
KNOWN_SELECTORS = {
    # ERC20 / metadata
    "0x06fdde03": "name", "0x95d89b41": "symbol", "0x313ce567": "decimals",
    "0x18160ddd": "totalSupply", "0x70a08231": "balanceOf", "0xdd62ed3e": "allowance",
    "0xa9059cbb": "transfer", "0x23b872dd": "transferFrom", "0x095ea7b3": "approve",
    "0x42966c68": "burn", "0x79cc6790": "burnFrom", "0x40c10f19": "mint",
    "0xa0712d68": "mint(uint256)", "0x1249c58b": "mint()",
    # Uniswap V2 pair
    "0x0902f1ac": "getReserves", "0x022c0d9f": "swap", "0x6a627842": "mint(address)",
    "0x89afcb44": "burn(address)", "0xbc25cf77": "skim", "0xfff6cae9": "sync",
    "0xd21220a7": "token1", "0x0dfe1681": "token0", "0xc45a0155": "factory",
    "0x1a686502": "liquidity", "0x3850c7bd": "slot0", "0xddca3f43": "fee",
    # ERC4626 / vaults
    "0x01e1d114": "totalAssets", "0x07a2d13a": "convertToAssets", "0xc6e6f592": "convertToShares",
    "0x6e553f65": "deposit(uint256,address)", "0xba087652": "redeem(uint256,address,address)",
    "0xb3d7f6b9": "previewDeposit", "0x4cdad506": "previewRedeem", "0x38d52e0f": "asset",
    # oracle / proxy / admin
    "0x50d25bcd": "latestAnswer", "0xfeaf968c": "latestRoundData", "0x181f5a77": "latestTimestamp",
    "0x5c60da1b": "implementation", "0x3659cfe6": "upgradeTo(address)", "0x4f1ef286": "upgradeToAndCall",
    "0x2e1a7d4d": "withdraw(uint256)", "0x3ccfd60b": "withdraw()", "0x8da5cb5b": "owner",
    "0xf2fde38b": "transferOwnership", "0x715018a6": "renounceOwnership",
    "0x8456cb59": "pause", "0x5c975abb": "paused", "0x3f4ba83a": "unpause",
    "0x1c5c0b8a": "initialize", "0xc4d66de8": "initialize(address)",
    "0x0a8ee0d9": "initialize(address,address)", "0x8f32d59b": "initialized",
    "0xa22cb465": "setApprovalForAll", "0x01ffc9a7": "supportsInterface",
    "0x4300079c": "flashLoan", "0x5cffe9de": "flashLoanSimple", "0xab9c4b5d": "flashLoan",
    "0x6f6e6e6e": "oracle", "0x556f0dc7": "latestRound", "0x668a0f02": "latestRound",
}


def selector(sig: str) -> str:
    return "0x" + keccak(text=sig)[:4].hex()


def encode_call(sig: str, types: list[str] | None = None, values: list[Any] | None = None) -> str:
    sel = keccak(text=sig)[:4]
    if types:
        return "0x" + (sel + abi_encode(types, values or [])).hex()
    return "0x" + sel.hex()


class RpcError(Exception):
    pass


class RpcClient:
    def __init__(self, url: str, timeout: float = 20.0):
        self.url = url
        self.timeout = timeout
        self._client = httpx.Client(timeout=timeout, headers={"content-type": "application/json"})
        self._id = 0
        self.calls = 0

    def close(self):
        self._client.close()

    def call(self, method: str, params: list[Any]) -> Any:
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params}
        last_err: Exception | None = None
        for attempt in range(3):
            try:
                r = self._client.post(self.url, json=payload)
                r.raise_for_status()
                data = r.json()
                self.calls += 1
                if "error" in data:
                    raise RpcError(str(data["error"]))
                return data.get("result")
            except RpcError:
                raise
            except Exception as e:  # network hiccup -> retry
                last_err = e
                time.sleep(0.4 * (attempt + 1))
        raise RpcError(f"rpc {method} failed: {last_err}")

    # Convenience wrappers -------------------------------------------------
    def chain_id(self) -> int:
        return int(self.call("eth_chainId", []), 16)

    def block_number(self) -> int:
        return int(self.call("eth_blockNumber", []), 16)

    def get_code(self, address: str) -> str:
        return self.call("eth_getCode", [address, "latest"]) or "0x"

    def get_storage(self, address: str, slot: str) -> str:
        return self.call("eth_getStorageAt", [address, slot, "latest"]) or "0x" + "0" * 64

    def eth_call(self, to: str, data: str) -> bytes:
        res = self.call("eth_call", [{"to": to, "data": data}, "latest"])
        if not res or res == "0x":
            return b""
        return bytes.fromhex(res[2:])

    def call_uint(self, to: str, sig: str, types: list[str] | None = None, values: list[Any] | None = None,
                  out_type: str = "uint256") -> int | None:
        try:
            raw = self.eth_call(to, encode_call(sig, types, values))
            if not raw:
                return None
            return int(abi_decode([out_type], raw)[0])
        except Exception:
            return None

    def call_address(self, to: str, sig: str, types: list[str] | None = None, values: list[Any] | None = None) -> str | None:
        try:
            raw = self.eth_call(to, encode_call(sig, types, values))
            if len(raw) < 32:
                return None
            addr = "0x" + raw[-20:].hex()
            if int(addr, 16) == 0:
                return None
            return addr
        except Exception:
            return None

    def call_string(self, to: str, sig: str) -> str | None:
        try:
            raw = self.eth_call(to, encode_call(sig))
            if len(raw) < 64:
                return None
            return abi_decode(["string"], raw)[0]
        except Exception:
            return None

    def call_bool(self, to: str, sig: str) -> bool | None:
        try:
            raw = self.eth_call(to, encode_call(sig))
            if len(raw) < 32:
                return None
            return bool(int.from_bytes(raw[:32], "big"))
        except Exception:
            return None


def scan_selectors(code_hex: str) -> dict[str, str]:
    """Walk EVM opcodes and collect PUSH4 constants (selector-like values)."""
    if not code_hex or code_hex == "0x":
        return {}
    h = code_hex[2:] if code_hex.startswith("0x") else code_hex
    try:
        code = bytes.fromhex(h)
    except ValueError:
        return {}
    found: set[str] = set()
    i = 0
    n = len(code)
    while i < n:
        op = code[i]
        if 0x60 <= op <= 0x7f:  # PUSH1..PUSH32
            size = op - 0x5f
            if op == 0x63 and i + 4 < n:
                found.add("0x" + code[i + 1:i + 5].hex())
            i += 1 + size
        else:
            i += 1
    out = {}
    for sel in found:
        if sel in KNOWN_SELECTORS:
            out[sel] = KNOWN_SELECTORS[sel]
    return out


def normalize_address(addr: str) -> str:
    a = (addr or "").strip()
    if not a.startswith("0x"):
        a = "0x" + a
    if len(a) != 42:
        raise ValueError(f"invalid EVM address: {addr}")
    int(a, 16)
    return a.lower()


def checksum_safe(addr: str) -> str:
    """Return address as given (checksum may be absent); never invents a checksum."""
    return addr
