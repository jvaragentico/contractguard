"""MODULE B — Oracle security (static hypotheses + live freshness check)."""
from __future__ import annotations

import re

from .. import config
from ..discovery import find_line, all_lines
from ..rules import make_finding


def analyze(ctx: dict) -> list[dict]:
    out: list[dict] = []
    src = ctx.get("source") or ""
    addr = ctx["address"]
    chain = ctx["chain"]
    # On-chain Chainlink feed health (confirmed live reads) — independent of source.
    for d in ctx.get("oracle_findings") or []:
        out.append(make_finding(
            d["code"], severity=d["severity"], confidence="confirmed", status="confirmed",
            contract_address=addr, title=d["title"], description=d["description"],
            evidence=d["evidence"]))
    if not src:
        return out

    # --- ORA-01 spot price from AMM reserves --------------------------------
    uses_reserves = "getReserves()" in src or ".getReserves" in src
    uses_pair_balance = ("balanceOf(" in src and ("pair" in src.lower() or "pool" in src.lower()))
    has_twap = "observe(" in src or "consult(" in src or "twap" in src.lower()
    if (uses_reserves or uses_pair_balance) and not has_twap:
        lines = sorted(set(all_lines(src, "getReserves()", 4) + all_lines(src, "balanceOf(", 4)))[:10]
        out.append(make_finding(
            "ORA-01", confidence="medium", status="hypothesis", contract_address=addr,
            lines=lines,
            description=("Protocol reads price directly from AMM reserves/pair balances (getReserves/balanceOf) "
                         "without a TWAP. Spot reserves are movable inside one transaction (swap/flash loan/donation)."),
            preconditions="Attacker can move reserves in the same tx before the protocol reads price.",
            tx_sequence="1. flash-borrow quote token; 2. swap to skew reserves; 3. protocol prices via getReserves(); "
                        "4. liquidate/borrow/mint at skewed price; 5. repay flash loan.",
            economic_impact="Value extracted equals the price error times protocol exposure (collateral, issuance or swap size).",
            evidence={"getReserves_lines": all_lines(src, "getReserves()", 6),
                      "balanceOf_lines": all_lines(src, "balanceOf(", 6), "twap_indicators": has_twap},
            references=["rule:ORA-01"],
        ))

    # --- Chainlink latestAnswer / latestRoundData ----------------------------
    if "latestAnswer" in src:
        ln = find_line(src, "latestAnswer")
        out.append(make_finding(
            "ORA-02", title="Chainlink latestAnswer() used without freshness check",
            confidence="medium", status="hypothesis", contract_address=addr,
            lines=[ln] if ln else [],
            description=("latestAnswer() returns only the value: no updatedAt or round validation is possible. "
                         "A stale or deprecated feed silently drives protocol decisions."),
            evidence={"line": ln},
        ))
    if "latestRoundData" in src:
        ln = find_line(src, "latestRoundData")
        freshness = bool(re.search(r"updatedAt\s*[\+\-\*/]?\s*[^;]{0,80}(block\.timestamp|MAX_DELAY|maxDelay|heartbeat)", src)) \
            or bool(re.search(r"block\.timestamp\s*-\s*updatedAt", src))
        answered = "answeredInRound" in src
        if not freshness:
            out.append(make_finding(
                "ORA-02", title="Chainlink latestRoundData() freshness not validated",
                confidence="high", status="hypothesis", contract_address=addr,
                lines=[ln] if ln else [],
                description=("latestRoundData() is called but updatedAt is not compared with block.timestamp/MAX_DELAY"
                             + ("" if answered else " and answeredInRound is not checked") + "."),
                evidence={"line": ln, "freshness_check_found": freshness, "answeredInRound": answered},
            ))
        if "1e8" in src and "decimals()" not in src:
            out.append(make_finding(
                "ORA-03", confidence="medium", status="hypothesis", contract_address=addr,
                lines=[ln] if ln else [],
                description="Feed value scaled by hardcoded 1e8 while token decimals are not normalized via feed.decimals().",
                evidence={"hardcoded_1e8": True},
            ))
        if config.CHAINS[chain].get("supports_sequencer") and "sequencer" not in src.lower():
            out.append(make_finding(
                "ORA-05", confidence="medium", status="hypothesis", contract_address=addr,
                lines=[ln] if ln else [],
                description=f"{chain} is an L2 but no sequencer uptime feed check is present before trusting the price.",
                evidence={"chain": chain},
            ))
        if "try " in src and src.find("try ") < src.find("latestRoundData"):
            out.append(make_finding(
                "ORA-06", confidence="low", status="potential", contract_address=addr,
                lines=[ln] if ln else [],
                description="latestRoundData() is wrapped in try/catch fallback; verify the fallback source and staleness.",
                evidence={"try_catch": True},
            ))

    # --- single oracle source ------------------------------------------------
    oracle_calls = sum(src.count(k) for k in ["latestRoundData", "latestAnswer", "getReserves()"])
    if oracle_calls >= 1 and "aggregator" not in src.lower() and "feeds[" not in src:
        # only note when there is no multi-feed aggregation at all
        pass
    return out
