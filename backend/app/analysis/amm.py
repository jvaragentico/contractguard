"""MODULE C — Reserve and AMM security."""
from __future__ import annotations

from ..discovery import all_lines, find_line
from ..onchain import fmt_amount
from ..rules import make_finding


def analyze(ctx: dict) -> list[dict]:
    out: list[dict] = []
    src = ctx.get("source") or ""
    addr = ctx["address"]
    token = ctx.get("token") or {}
    decimals = token.get("decimals")
    ts = token.get("total_supply")
    pairs = ctx.get("pairs") or []

    # --- AMM-01: pair balance vs recorded reserve ----------------------------
    for p in pairs:
        tb = p.get("token_balance_raw")
        rr = p.get("recorded_reserve_raw")
        if tb is None or rr is None or rr == 0:
            continue
        if tb > rr and not (ts and ts > 0 and tb > ts):
            gap = tb - rr
            gap_bps = gap / rr * 10000
            out.append(make_finding(
                "AMM-01", confidence="confirmed", status="confirmed",
                contract_address=addr, target_address=p["pool"], function_name="sync",
                description=(f"balanceOf(pair) = {fmt_amount(tb, decimals)} exceeds recorded reserve "
                             f"{fmt_amount(rr, decimals)} by {fmt_amount(gap, decimals)} "
                             f"({gap_bps:.2f} bps). skim() extracts the excess; sync() bakes it into reserves."),
                preconditions="Anyone can transfer tokens to the pair; pair exposes sync()/skim().",
                tx_sequence="1. donate token to pair (or fee-on-transfer accrues); 2. call pair.sync() to set reserves to "
                            "the inflated balance; 3. swap against the shifted price.",
                economic_impact=f"Excess {fmt_amount(gap, decimals)} sits in the pool and can be skimmed or used to move price.",
                expected="balanceOf(pair) == getReserves() reserve for the token",
                observed=f"balance={fmt_amount(tb, decimals)} reserve={fmt_amount(rr, decimals)}",
                evidence={"pool": p["pool"], "dex": p.get("dex"), "token_balance_raw": tb,
                          "recorded_reserve_raw": rr, "gap_raw": gap, "gap_bps": gap_bps,
                          "pair_functions": p.get("pair_functions")},
            ))

    # --- AMM-02 sync() + getReserves in source -------------------------------
    if ".sync()" in src and "getReserves" in src:
        lines = sorted(set(all_lines(src, ".sync()", 4) + all_lines(src, "getReserves", 4)))
        out.append(make_finding(
            "AMM-02", confidence="medium", status="hypothesis", contract_address=addr,
            lines=lines[:10],
            description="Source calls pair.sync() and reads getReserves(); a donation/fee-on-transfer immediately "
                        "before sync() changes both the reserves and the price the protocol consumes.",
            evidence={"source_lines": lines[:10]},
        ))

    # --- AMM-03 getReserves spot dependence in protocol code -----------------
    if "getReserves()" in src and not any(f["code"] in ("ORA-01", "AMM-02") for f in out):
        lines = all_lines(src, "getReserves()", 6)
        out.append(make_finding(
            "AMM-03", confidence="medium", status="hypothesis", contract_address=addr,
            lines=lines,
            description="Protocol consumes Uniswap-V2-style getReserves() as a price/value source (spot dependence).",
            evidence={"source_lines": lines},
            references=["rule:AMM-03"],
        ))

    # --- AMM-04 LP invariant sanity (only when a pair + source present) ------
    if pairs and "getReserves" in src and ("mint(" in src or "burn(" in src):
        # not claimed as a bug; informational observation only
        pass
    return out
