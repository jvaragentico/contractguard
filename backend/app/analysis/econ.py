"""MODULE D — DeFi economic security."""
from __future__ import annotations

from ..discovery import all_lines
from ..rules import make_finding


def analyze(ctx: dict) -> list[dict]:
    out: list[dict] = []
    src = ctx.get("source") or ""
    addr = ctx["address"]
    selectors = ctx.get("selectors") or {}
    sel_names = set(selectors.values())
    vault_src = any(k in src for k in ["convertToShares", "convertToAssets", "totalAssets", "ERC4626"])
    vault_chain = {"convertToShares", "convertToAssets"} <= sel_names and "totalAssets" in sel_names

    # --- ECO-01 vault share inflation ---------------------------------------
    if vault_src or vault_chain:
        lines = sorted(set(all_lines(src, "convertToShares", 3) + all_lines(src, "totalAssets", 3) + all_lines(src, "deposit(", 3)))
        out.append(make_finding(
            "ECO-01", confidence="medium", status="hypothesis", contract_address=addr,
            function_name="convertToShares", lines=lines[:10],
            description=("ERC-4626-style vault: share issuance is a classic first-depositor inflation surface. "
                         "If supply is 0 and assets can be donated, the next depositor can receive 0 shares. "
                         "Confirm supply/assets before rating it exploitable."),
            preconditions="Vault has zero (or dust) share supply and accepts direct asset donations.",
            tx_sequence="1. deposit 1 wei (mint 1 share); 2. donate N assets to vault; 3. victim deposit rounds down to 0 shares; "
                        "4. attacker redeems and takes donation + victim assets.",
            economic_impact="Victim deposit is captured by the attacker (rounding loss up to full deposit).",
            evidence={"selectors": sorted(sel_names & {"convertToShares", "convertToAssets", "totalAssets", "asset"}),
                      "source_lines": lines[:10]},
        ))

    # --- ECO-02 rounding in conversion math ----------------------------------
    if "convertToShares" in src or "convertToAssets" in src:
        lines = all_lines(src, " / ", 6)
        if lines:
            out.append(make_finding(
                "ECO-02", confidence="low", status="potential", contract_address=addr,
                function_name="convertToShares", lines=sorted(lines)[:6],
                description="Share/asset conversions divide before multiplying or do not document rounding direction.",
                evidence={"source_lines": sorted(lines)[:6]},
            ))

    # --- ECO-03 liquidation / bad debt ---------------------------------------
    low = src.lower()
    if ("liquidat" in low and ("collateral" in low or "health" in low)):
        lines = all_lines(src, "liquidat", 3)
        out.append(make_finding(
            "ECO-03", confidence="low", status="potential", contract_address=addr,
            lines=lines[:6],
            description="Lending/liquidation logic detected; review health-factor boundaries, liquidation fee accounting "
                        "and stale-price exposure for bad-debt paths.",
            evidence={"source_lines": lines[:6]},
        ))

    # --- ECO-04 reward distribution -----------------------------------------
    if "rewardPerToken" in src or "accRewardPerShare" in src or "rewardRate" in src:
        lines = all_lines(src, "rewardPerToken", 3) + all_lines(src, "accRewardPerShare", 3) + all_lines(src, "rewardRate", 3)
        out.append(make_finding(
            "ECO-04", confidence="low", status="potential", contract_address=addr,
            lines=sorted(lines)[:6],
            description="Reward accounting detected; check whether rewards can be flash-claimed by depositing just before "
                        "distribution or by re-entering during claim.",
            evidence={"source_lines": sorted(lines)[:6]},
        ))

    # --- ECO-05 flash-loan dependency ----------------------------------------
    if "flashLoan" in src or "flash(" in src:
        out.append(make_finding(
            "ECO-05", confidence="low", status="potential", contract_address=addr,
            description="Protocol interacts with or depends on flash liquidity; single-transaction attack paths are possible.",
            evidence={},
        ))

    # --- ECO-06 collateral valuation ----------------------------------------
    if "collateral" in low and ("price" in low or "oracle" in low):
        lines = all_lines(src, "collateral", 3)
        out.append(make_finding(
            "ECO-06", confidence="low", status="potential", contract_address=addr,
            lines=lines[:6],
            description="Collateral valuation present; verify oracle source, decimals and LTV bounds.",
            evidence={"source_lines": lines[:6]},
        ))
    return out
