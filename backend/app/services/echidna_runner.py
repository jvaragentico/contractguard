"""Echidna stateful fuzzing: generates a property harness and runs it on a network fork."""
from __future__ import annotations

import subprocess
import time
from pathlib import Path

from eth_utils import to_checksum_address

from .. import config

HARNESS_TMPL = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20X {{
    function balanceOf(address) external view returns (uint256);
    function totalSupply() external view returns (uint256);
}}

interface IUniswapPairX {{
    function getReserves() external view returns (uint112, uint112, uint32);
    function token0() external view returns (address);
}}

contract CGInvariants {{
    IERC20X constant TOKEN = IERC20X({token});
    IUniswapPairX constant PAIR = IUniswapPairX({pair});

    // Invariant: the pair cannot claim more of the token than totalSupply.
    function echidna_pair_balance_le_supply() public view returns (bool) {{
        return TOKEN.balanceOf({pair}) <= TOKEN.totalSupply();
    }}

    // Invariant: the pair's token reserve never exceeds the token's total supply.
    function echidna_reserve_le_supply() public view returns (bool) {{
        (uint112 r0, uint112 r1, ) = PAIR.getReserves();
        uint256 side = PAIR.token0() == {token} ? uint256(r0) : uint256(r1);
        return side <= TOKEN.totalSupply();
    }}
}}
"""


def generate(ctx: dict) -> str | None:
    pairs = ctx.get("pairs") or []
    if not pairs:
        return None
    return HARNESS_TMPL.format(token=to_checksum_address(ctx["address"]),
                               pair=to_checksum_address(pairs[0]["pool"]))


def run(workdir: Path, ctx: dict, timeout: int = 60, rpc: str | None = None) -> dict:
    src = generate(ctx)
    workdir.mkdir(parents=True, exist_ok=True)
    if not src:
        return {"status": "skipped", "passed": None, "error": "no pair for invariant harness",
                "output": "", "duration_ms": 0, "command": ""}
    harness = workdir / "Harness.sol"
    harness.write_text(src)
    cfg = workdir / "echidna.yaml"
    cfg.write_text("testMode: property\nseqLen: 30\ntestLimit: 20000\nshrinkLimit: 1000\n")
    cmd = [config.ECHIDNA_BIN, str(harness), "--contract", "CGInvariants", "--config", str(cfg),
           "--format", "text"]
    if rpc:
        cmd += ["--rpc-url", rpc]
    import os
    env = os.environ.copy()
    env["PATH"] = str(config.TOOLS_DIR / "solc") + os.pathsep + env.get("PATH", "")
    env["SOLC_VERSION"] = "0.8.33"
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=str(workdir), env=env)
        dur = int((time.time() - t0) * 1000)
        out = (proc.stdout or "") + (proc.stderr or "")
        (workdir / "echidna.log").write_text(out)
        ok = proc.returncode == 0
        failed = "FAILED" in out or "failed!" in out.lower()
        return {"status": "passed" if ok and not failed else "failed", "passed": ok and not failed,
                "output": out[-4000:], "duration_ms": dur, "command": " ".join(cmd)}
    except subprocess.TimeoutExpired as e:
        raw = e.stdout or b""
        out = raw.decode(errors="replace") if isinstance(raw, bytes) else str(raw or "")
        return {"status": "timeout", "passed": None, "output": out[-2000:] or f"echidna timeout {timeout}s",
                "duration_ms": int((time.time() - t0) * 1000), "command": " ".join(cmd)}
    except Exception as e:
        return {"status": "error", "passed": None, "output": str(e), "duration_ms": int((time.time() - t0) * 1000),
                "command": " ".join(cmd)}
