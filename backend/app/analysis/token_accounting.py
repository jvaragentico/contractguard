"""MODULE A — Token accounting analysis."""
from __future__ import annotations

from ..discovery import find_line, all_lines
from ..onchain import fmt_amount
from ..rules import make_finding, RULES

REFLECTION_KEYS = ["_rOwned", "_tOwned", "_rTotal", "_tTotal", "_getRate", "_reflectFee",
                   "tokenFromReflection", "reflectionFromToken"]
FOT_KEYS = ["_takeFee", "isExcludedFromFee", "_isExcludedFromFee", "feeOnTransfer", "takeFee",
            "feeAmount", "swapAndLiquify", "totalFees"]
REBASE_KEYS = ["rebase", "_elastic", "rebaseable", "gons", "sharesPerToken"]
BURN_MINT_PAT = ["function mint(", "function burn("]


def analyze(ctx: dict) -> list[dict]:
    out: list[dict] = []
    src = ctx.get("source") or ""
    token = ctx.get("token") or {}
    addr = ctx["address"]
    chain = ctx["chain"]
    decimals = token.get("decimals")
    ts = token.get("total_supply")
    pairs = ctx.get("pairs") or []
    reflection_src = any(k in src for k in REFLECTION_KEYS)
    reflection_lines = sorted({l for k in ["_rOwned", "_tOwned", "_rTotal", "_tTotal", "_getRate", "_reflectFee"]
                               if k in src for l in all_lines(src, k, 3)})

    # --- TOK-01: on-chain proof: pair balance/reserve exceeds total supply -------
    tok01_emitted = False
    for p in pairs:
        tb = p.get("token_balance_raw")
        rr = p.get("recorded_reserve_raw")
        if tb is None or ts is None:
            continue
        if ts > 0 and (tb > ts or (rr is not None and rr > ts)):
            tok01_emitted = True
            token_balance = fmt_amount(tb, decimals)
            recorded_reserve = fmt_amount(rr, decimals)
            ts_fmt = fmt_amount(ts, decimals)
            gap_raw = max(tb - ts, (rr or 0) - ts)
            gap_tokens = fmt_amount(gap_raw, decimals)
            gap_bps = (gap_raw / ts * 10000) if ts else 0.0
            pf = p.get("pair_functions") or {}
            evidence = {
                "pool": p["pool"], "dex": p.get("dex"),
                "reserve_in_usd": p.get("reserve_in_usd"),
                "recorded_reserve_raw": rr,
                "token_balance_raw": tb, "total_supply_raw": ts,
                "recorded_reserve": recorded_reserve, "token_balance": token_balance,
                "total_supply": ts_fmt,
                "gap_raw": gap_raw, "gap_tokens": gap_tokens, "gap_bps": gap_bps,
                "pair_functions.sync": "sync" in pf.values(),
                "pair_functions.skim": "skim" in pf.values(),
                "pair_functions.swap": "swap" in pf.values(),
                "pair_functions.mint": any(v.startswith("mint") for v in pf.values()),
                "pair_functions.burn": any(v.startswith("burn") for v in pf.values()),
                "pair_functions.getReserves": "getReserves" in pf.values(),
                "liquidity_readable": p.get("liquidity_readable"),
                "token_side_usd": 0.0,
                "reflection_source": reflection_src,
                "source_lines": reflection_lines if reflection_src else [],
            }
            out.append(make_finding(
                "TOK-01",
                title="Pair balance exceeds total supply (reflection rate broken)",
                severity="P0", confidence="confirmed", status="confirmed",
                contract_address=addr, target_address=p["pool"], function_name="balanceOf",
                lines=reflection_lines if reflection_src else [],
                description=(f"balanceOf(pair) = {token_balance} is larger than totalSupply = {ts_fmt} "
                             f"(phantom balance {gap_tokens}, {gap_bps:.2f} bps of supply). "
                             f"The reflected-to-actual conversion is wrong: the pair claims more of the token than exists, "
                             f"and one sync() bakes that phantom reserve into the pool."),
                preconditions=("Token exposes a public accounting path whose reflected/actual conversion can drift "
                               "(e.g. _rOwned/_rTotal split) and a V2 pair holds the token."),
                tx_sequence=("1. Read token.balanceOf(pair) -> %s; 2. call pair.sync() -> reserves snap to balanceOf(pair) "
                             "and the phantom balance becomes the price; 3. swap/skim against the pool." % token_balance),
                economic_impact=("Pool reserves now exceed real supply; any swap/skim/sync touching the pool prices the "
                                 "token from a phantom balance (liquidity USD read: %s)." % p.get("reserve_in_usd")),
                expected="balanceOf(pair) <= totalSupply()",
                observed=f"balanceOf(pair)={token_balance} > totalSupply={ts_fmt}",
                evidence=evidence,
                references=["platform:onchain-eth_call", "rule:TOK-01"] + (["source:_rOwned"] if reflection_src else []),
            ))

    # --- TOK-01 static hypothesis when reflection code present but no imbalance measured ----
    if reflection_src and not tok01_emitted:
        out.append(make_finding(
            "TOK-01", severity="P1", confidence="medium", status="hypothesis", contract_address=addr,
            function_name="_getRate", lines=reflection_lines,
            description=("Reflection accounting (_rOwned/_tOwned/_rTotal/_tTotal/_getRate) detected in verified source. "
                         "The conversion between reflected and actual balances is the primary manipulation surface; "
                         "no on-chain pair balance exceeds totalSupply in the sampled pools."),
            evidence={"indicators": [k for k in REFLECTION_KEYS if k in src], "pairs_checked": len(pairs),
                      "source_lines": reflection_lines},
            references=["rule:TOK-01"],
        ))

    # --- TOK-04: live balances with zero total supply -----------------------
    if ts == 0:
        for p in pairs:
            tb = p.get("token_balance_raw") or 0
            if tb > 0:
                out.append(make_finding(
                    "TOK-04", confidence="confirmed", status="confirmed", contract_address=addr,
                    function_name="totalSupply", lines=all_lines(src, "totalSupply", 3),
                    description=f"totalSupply() returns 0 while balanceOf(pair) = {fmt_amount(tb, decimals)}.",
                    evidence={"pool": p["pool"], "token_balance_raw": tb, "total_supply_raw": ts},
                ))
                break

    # --- TOK-02 fee-on-transfer static hypothesis --------------------------
    fot_hits = [k for k in FOT_KEYS if k in src]
    if fot_hits:
        lines = sorted({l for k in fot_hits for l in all_lines(src, k, 2)})
        out.append(make_finding(
            "TOK-02", confidence="low", status="hypothesis", contract_address=addr,
            function_name="transfer", lines=lines[:12],
            description=("Fee-on-transfer machinery detected in source (" + ", ".join(fot_hits) + "). "
                         "Any integrator crediting the requested amount instead of the received amount loses the fee."),
            preconditions="A protocol accepts this token and credits transfer(amount) rather than balance delta.",
            evidence={"indicators": fot_hits, "source_lines": lines[:12]},
        ))

    # --- TOK-03 rebasing ----------------------------------------------------
    rb_hits = [k for k in REBASE_KEYS if k in src]
    if rb_hits:
        lines = sorted({l for k in rb_hits for l in all_lines(src, k, 2)})
        out.append(make_finding(
            "TOK-03", confidence="low", status="hypothesis", contract_address=addr,
            lines=lines[:12],
            description="Rebase/share accounting indicators found: " + ", ".join(rb_hits),
            evidence={"indicators": rb_hits, "source_lines": lines[:12]},
        ))

    # --- TOK-05 mint/burn ---------------------------------------------------
    if not any(f["code"] == "TOK-05" for f in out):
        for pat in BURN_MINT_PAT:
            ln = find_line(src, pat)
            if ln:
                name = pat.split()[1].split("(")[0]
                body = src[src.find(pat): src.find(pat) + 400]
                public = "public" in body or "external" in body
                if public:
                    out.append(make_finding(
                        "TOK-05", severity="P2", confidence="low", status="potential",
                        contract_address=addr, function_name=name, lines=[ln],
                        description=f"Public/external {name}() without an obvious access guard in the first 400 chars; "
                                    "verify authorization and supply accounting.",
                        evidence={"snippet": body[:240]},
                    ))
                    break

    # --- TOK-06 rounding in reflection conversion ---------------------------
    if reflection_src and "_getRate" in src:
        ln = find_line(src, "_getRate")
        out.append(make_finding(
            "TOK-06", severity="P3", confidence="low", status="potential", contract_address=addr,
            function_name="_getRate", lines=[ln] if ln else [],
            description="Integer division in _getRate() truncates the reflected rate; repeated dust transfers can "
                        "accumulate rounding loss/gain. Verify rounding favours the protocol.",
            evidence={"snippet": "see _getRate()"},
            references=["rule:TOK-06"],
        ))

    # --- TOK-07 donation / balance-based accounting -------------------------
    if ("balanceOf(address(this))" in src or "balanceOf(this)" in src) and ("totalSupply" in src):
        lines = all_lines(src, "balanceOf(address(this))", 4) + all_lines(src, "balanceOf(this)", 4)
        if lines:
            out.append(make_finding(
                "TOK-07", confidence="low", status="potential", contract_address=addr,
                lines=sorted(lines)[:8],
                description="Contract reads its own token balance for accounting; direct transfers (donations) can "
                            "change that balance without updating internal state.",
                evidence={"source_lines": sorted(lines)[:8]},
            ))
    return out
