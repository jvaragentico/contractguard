"""Rule catalogue: stable rule codes, default severities and remediation guidance."""
from __future__ import annotations

RULES: dict[str, dict] = {
    "TOK-01": {
        "title": "Reflection accounting: reflected/actual balance conversion",
        "severity": "P0", "category": "token",
        "why": "A _rOwned/_rTotal split token where a public path converts in the wrong direction "
               "(raw vs scaled) or where an outsider can move _tTotal without holding a balance; "
               "balanceOf(pair) > totalSupply() is the smoking gun.",
        "fix": "Convert through one function pair (tokenFromReflection/reflectionFromToken) with "
               "rounding that always favours the protocol, and require _rOwned[account] <= _rTotal.",
    },
    "TOK-02": {
        "title": "Fee-on-transfer accounting inconsistency",
        "severity": "P1", "category": "token",
        "why": "Protocols that credit the requested amount instead of the received amount lose funds on every "
               "fee-on-transfer token and can be drained by repeated transfers.",
        "fix": "Measure balance before/after transfer and credit the delta; document supported token semantics.",
    },
    "TOK-03": {
        "title": "Rebasing token accounting",
        "severity": "P1", "category": "token",
        "why": "Rebasing balances change without transfers; stored shares or cached balances become stale and "
               "can be arbitraged.",
        "fix": "Account in shares (not balances), use round-down conversions for protocol claims and round-up for debt.",
    },
    "TOK-04": {
        "title": "totalSupply / internal supply mismatch",
        "severity": "P1", "category": "token",
        "why": "A zero or inconsistent totalSupply while balances exist breaks share math and pool accounting.",
        "fix": "Derive totalSupply from the same storage the balance logic uses; forbid zero supply with live balances.",
    },
    "TOK-05": {
        "title": "Unsafe burn or mint mechanism",
        "severity": "P2", "category": "token",
        "why": "Unrestricted or uncapped mint/burn lets a privileged or public path change balances without "
               "corresponding value.",
        "fix": "Guard mint/burn with explicit roles and caps; emit events and keep internal accounting in sync.",
    },
    "TOK-06": {
        "title": "Rounding and precision manipulation",
        "severity": "P2", "category": "token",
        "why": "Division before multiplication or zero-favouring rounding can be repeated to extract value.",
        "fix": "Multiply before dividing; round in favour of the protocol; enforce minimum amounts.",
    },
    "TOK-07": {
        "title": "Donation / balance-based accounting",
        "severity": "P2", "category": "token",
        "why": "Accounting that reads balanceOf(this) can be inflated by direct transfers, changing price or share value.",
        "fix": "Track internal totals or use a donation-resistant share model with virtual shares/assets.",
    },
    "TOK-08": {
        "title": "Zero-balance edge case",
        "severity": "P3", "category": "token",
        "why": "Unhandled zero balances can cause division by zero, revert loops or free value.",
        "fix": "Handle zero supply/balance explicitly and test the first-depositor path.",
    },
    "ORA-01": {
        "title": "Spot price derived from AMM reserves",
        "severity": "P1", "category": "oracle",
        "why": "getReserves()/balanceOf(pair) is a spot price that a flash loan or a single swap can move within one "
               "transaction; protocols trusting it can be liquidated or drained.",
        "fix": "Use a TWAP (observe/consult) with a meaningful window, or a chainlink feed with freshness checks, "
               "and validate the price against a second source.",
    },
    "ORA-02": {
        "title": "Oracle freshness not validated",
        "severity": "P1", "category": "oracle",
        "why": "latestAnswer() or latestRoundData() without checking updatedAt lets stale prices drive liquidations.",
        "fix": "Read latestRoundData(), require updatedAt <= MAX_DELAY and answeredInRound >= roundId, revert on failure.",
    },
    "ORA-03": {
        "title": "Oracle decimal normalization",
        "severity": "P2", "category": "oracle",
        "why": "Mixing 8-decimal feeds with 18-decimal token amounts without scaling produces wrong valuations by 1e10.",
        "fix": "Normalize through a single helper using feed.decimals() and token decimals.",
    },
    "ORA-04": {
        "title": "Single manipulable price source",
        "severity": "P2", "category": "oracle",
        "why": "One oracle with no fallback or sanity bound can be pushed to an arbitrary value.",
        "fix": "Aggregate independent feeds, add deviation bounds and fallbacks, and cap per-block price moves.",
    },
    "ORA-05": {
        "title": "Missing L2 sequencer uptime check",
        "severity": "P2", "category": "oracle",
        "why": "On L2s a down sequencer freezes prices while liquidations remain possible after restart.",
        "fix": "Check the sequencer uptime feed and a grace period before trusting prices on L2.",
    },
    "ORA-06": {
        "title": "Oracle fallback / aggregation error",
        "severity": "P2", "category": "oracle",
        "why": "Fallback or averaging logic can silently select a stale or manipulated value.",
        "fix": "Make fallback explicit, verify each source's freshness, and bound the accepted deviation.",
    },
    "ORA-07": {
        "title": "Chainlink feed stale (answer older than heartbeat)",
        "severity": "P1", "category": "oracle",
        "why": "A feed whose answer is older than twice its heartbeat is dead; consumers that read it without "
               "checking updatedAt value collateral off a stale price.",
        "fix": "Read latestRoundData(), require updatedAt within the heartbeat and answeredInRound >= roundId.",
    },
    "ORA-08": {
        "title": "Oracle pinned at circuit-breaker floor/ceiling",
        "severity": "P1", "category": "oracle",
        "why": "minAnswer/maxAnswer caps freeze the feed at the floor/ceiling while the true price diverges, "
               "over- or under-valuing collateral.",
        "fix": "Detect answers at the circuit-breaker bounds and fall back to a second source.",
    },
    "ORC-02": {
        "title": "Lending solvency path priced from a spot pool",
        "severity": "P1", "category": "oracle",
        "why": "Health-factor / liquidation math reads getReserves()/slot0 instead of a validated feed, so a "
               "single-block price move flips positions healthy<->liquidatable.",
        "fix": "Price collateral only from a validated feed with stale/min-max checks.",
    },
    "ORC-03": {
        "title": "Price function derives value from spot reserves",
        "severity": "P1", "category": "oracle",
        "why": "A price/quote/value/collateral function reads getReserves()/slot0 and nothing else; the returned "
               "value is whatever the last swap left behind and can be set by a flash loan in one transaction.",
        "fix": "Price with a validated feed plus a TWAP fallback and circuit breakers.",
    },
    "TOK-06": {
        "title": "Privileged function without an access check",
        "severity": "P0", "category": "general",
        "why": "A mint/set-balance function has no owner/role/sender guard, so anyone can inflate supply or rewrite "
               "holder balances.",
        "fix": "Add an onlyOwner/onlyRole guard or require(msg.sender == ...) to every supply/balance-changing function.",
    },
    "EVM-07": {
        "title": "Unprotected initializer",
        "severity": "P0", "category": "general",
        "why": "initialize() has no access control or initializer modifier, so anyone can (re-)initialize the contract "
               "and seize its state.",
        "fix": "Guard initialize() with onlyOwner plus an 'initializer' modifier that runs exactly once.",
    },
    "EVM-21": {
        "title": "ecrecover result not checked for address(0)",
        "severity": "P0", "category": "general",
        "why": "Signature recovery returns address(0) on failure; using it without a zero-address guard lets an invalid "
               "signature authorize actions.",
        "fix": "require(recovered != address(0), 'invalid signature') before trusting the recovered signer.",
    },
    "AMM-01": {
        "title": "Pair balance exceeds recorded reserve",
        "severity": "P2", "category": "amm",
        "why": "Excess tokens can be skimmed, or a sync() bakes the donation into reserves and shifts the spot price; "
               "protocols assuming reserves == balance can be arbitraged.",
        "fix": "Account for balance/price changes; do not rely on skim(); when pricing use TWAP and check sync effects.",
    },
    "AMM-02": {
        "title": "Unsafe reliance on pair.sync()",
        "severity": "P2", "category": "amm",
        "why": "sync() sets reserves to current balances; a donation or fee-on-transfer makes the pool price jump.",
        "fix": "Call sync() only with known balance deltas and re-read reserves after it.",
    },
    "AMM-03": {
        "title": "getReserves() spot dependence",
        "severity": "P2", "category": "amm",
        "why": "Reserve-based pricing is manipulable inside a transaction, especially with flash loans.",
        "fix": "Use cumulative price or TWAP; verify reserves are fresh (timestamp) before use.",
    },
    "AMM-04": {
        "title": "LP accounting / invariant violation",
        "severity": "P2", "category": "amm",
        "why": "Incorrect LP share accounting can leak value to minters/burners or break x*y=k assumptions.",
        "fix": "Check invariant after swaps, enforce minimum liquidity, and account for fee-on-transfer tokens.",
    },
    "ECO-01": {
        "title": "Vault share inflation (first depositor)",
        "severity": "P1", "category": "economic",
        "why": "An empty ERC-4626 vault can be seeded with 1 wei + donation; later depositors receive rounded-down shares.",
        "fix": "Use virtual shares/assets (ERC-4626 offset) or require a minimum first deposit; mint dead shares.",
    },
    "ECO-02": {
        "title": "Rounding direction in economic math",
        "severity": "P2", "category": "economic",
        "why": "Rounding that favours the user on both sides of a conversion is repeatable for profit.",
        "fix": "Round-down when issuing shares/assets to users, round-up when computing debt or required collateral.",
    },
    "ECO-03": {
        "title": "Liquidation / bad debt path",
        "severity": "P2", "category": "economic",
        "why": "Liquidation math that ignores fees, decimals or price staleness can leave bad debt or be gamed.",
        "fix": "Simulate liquidation at boundary health factors and verify protocol solvency in invariant tests.",
    },
    "ECO-04": {
        "title": "Reward distribution accounting",
        "severity": "P2", "category": "economic",
        "why": "Rewards computed from current balances can be flash-claimed by depositing just before distribution.",
        "fix": "Use checkpointed reward-per-token with a minimum staking duration or lock.",
    },
    "ECO-05": {
        "title": "Flash-loan dependency",
        "severity": "P3", "category": "economic",
        "why": "Any single-transaction dependency can be amplified with flash liquidity.",
        "fix": "Document flash exposure and test attack paths with a flash loan in a fork test.",
    },
    "ECO-06": {
        "title": "Collateral valuation / debt calculation",
        "severity": "P2", "category": "economic",
        "why": "Valuation errors (decimals, price source, ltv) misprice collateral and can create undercollateralized debt.",
        "fix": "Use validated oracle prices, explicit LTV bounds, and invariant tests for total debt <= collateral value.",
    },
    "GEN-01": {
        "title": "Reentrancy", "severity": "P1", "category": "general",
        "why": "External calls before state updates allow an attacker contract to re-enter and observe/alter inconsistent state.",
        "fix": "Apply checks-effects-interactions and a reentrancy guard on state-changing external entry points.",
    },
    "GEN-02": {
        "title": "Access-control weakness", "severity": "P1", "category": "general",
        "why": "Missing or overly broad authorization lets anyone change privileged state.",
        "fix": "Guard admin functions with roles/onlyOwner and emit events; test unauthorized calls.",
    },
    "GEN-03": {
        "title": "Unchecked external call", "severity": "P2", "category": "general",
        "why": "Ignoring the success flag of a low-level call continues execution on failure.",
        "fix": "Require(success) or use Address.functionCall; bubble up revert data.",
    },
    "GEN-04": {
        "title": "Unsafe delegatecall", "severity": "P2", "category": "general",
        "why": "delegatecall to an untrusted or upgradable target can overwrite storage or selfdestruct the proxy.",
        "fix": "Restrict delegatecall targets and storage layout; validate selectors and results.",
    },
    "GEN-05": {
        "title": "Signature verification / replay", "severity": "P2", "category": "general",
        "why": "ecrecover without nonce, chainid or domain separation allows replay and malleability.",
        "fix": "Use EIP-712 with nonces and chainid; check s value and signer != address(0).",
    },
    "GEN-06": {
        "title": "Initialization front-run", "severity": "P2", "category": "general",
        "why": "A public initialize() without an initializer guard can be called by anyone to take ownership.",
        "fix": "Use OpenZeppelin initializer/reinitializer guards and initialize atomically on deploy.",
    },
    "GEN-07": {
        "title": "Proxy storage collision", "severity": "P2", "category": "general",
        "why": "Appending state in an upgradeable implementation can collide with the proxy's admin/impl slots.",
        "fix": "Use namespaced storage (ERC-7201) or reserve gaps and review storage layout across upgrades.",
    },
    "GEN-08": {
        "title": "Upgrade authorization", "severity": "P1", "category": "general",
        "why": "An upgrade path callable by anyone or without validation can replace the implementation with malicious code.",
        "fix": "Restrict upgradeTo/upgradeToAndCall and validate the new implementation.",
    },
    "GEN-09": {
        "title": "Denial of service", "severity": "P3", "category": "general",
        "why": "Unbounded loops or push transfers can make a function revert permanently.",
        "fix": "Bound loops, use pull payments, and test with many participants.",
    },
    "GEN-10": {
        "title": "tx.origin authorization", "severity": "P3", "category": "general",
        "why": "tx.origin authorization is phishable through an intermediate contract.",
        "fix": "Use msg.sender for authorization.",
    },
    "GEN-11": {
        "title": "Integer / precision error", "severity": "P2", "category": "general",
        "why": "Unchecked arithmetic or truncated math can produce wrong balances.",
        "fix": "Use checked math with explicit bounds and normalize decimals.",
    },
    "GEN-12": {
        "title": "Timestamp dependence", "severity": "P3", "category": "general",
        "why": "Logic depending on block.timestamp can be manipulated by block producers within a small window.",
        "fix": "Allow a tolerance window and avoid exact timestamp equality.",
    },
    "GEN-13": {
        "title": "Assertion violation (symbolic)", "severity": "P2", "category": "general",
        "why": "Symbolic execution found a path reaching an assertion/require failure.",
        "fix": "Validate inputs and invariants explicitly; prefer require() for input validation.",
    },
    "GEN-14": {
        "title": "Static analyzer observation (Slither)", "severity": "P4", "category": "general",
        "why": "Informational observation reported by Slither; not a vulnerability by itself.",
        "fix": "Review and address if relevant to the deployment context.",
    },
    "TOK-09": {
        "title": "Reflection unit mixing: raw amount subtracted from a scaled balance",
        "severity": "P0", "category": "token",
        "why": "_rOwned/_gonBalances/_shares entries are scaled by a rate; subtracting a raw token amount "
               "without converting through tokenFromReflection/_getRate makes the scaled balance and real "
               "supply drift apart on every call. On a pair this is the phantom-reserve / holder-drain class.",
        "fix": "Convert the amount exactly once through the rate before touching the scaled entry, and "
               "decrement _rTotal by the same reflected units.",
    },
    "TOK-10": {
        "title": "Custom burn: balance and total supply reduced inconsistently",
        "severity": "P0", "category": "token",
        "why": "A burn that changes total supply without decrementing the holder's balance (or vice versa) "
               "breaks the balance/supply invariant; the leftover stays claimable and supply-based math is wrong.",
        "fix": "_burn must decrement the holder balance and total supply together, and check balanceOf(from) >= amount.",
    },
    "TOK-11": {
        "title": "Privileged balance modification without an access check",
        "severity": "P0", "category": "token",
        "why": "An external/public mint/setBalance/blacklist/sweep that writes accounting state with no "
               "onlyOwner/onlyRole/require(msg.sender==...) guard lets any address rewrite balances.",
        "fix": "Gate with onlyOwner/AccessControl, put the owner behind a timelock, and emit events.",
    },
    "TOK-12": {
        "title": "Nonstandard balanceOf(): computed rather than stored balance",
        "severity": "P1", "category": "token",
        "why": "balanceOf() returns a rate/share/gons calculation instead of the stored balance; consumers that "
               "treat it as a plain ERC-20 balance inherit the conversion and its rounding.",
        "fix": "Document the getter semantics and expose an explicit underlyingBalance(); integrations must read "
               "the same function the token uses internally.",
    },
    "LP-03": {
        "title": "Token transfer hook writes accounting the pool reads",
        "severity": "P2", "category": "amm",
        "why": "The ERC-20 _update/_transfer hook touches reflection/pair/price state, so a plain transfer changes "
               "what an AMM pair believes it holds while getReserves() keeps the old number.",
        "fix": "Keep _update to balance movement; never write pool reserves or price state from a transfer hook.",
    },
    "ECON-02": {
        "title": "Credits nominal amount for a fee-on-transfer token",
        "severity": "P1", "category": "economic",
        "why": "transferFrom(..., amount) followed by crediting the full amount without measuring the contract's "
               "balance delta under-funds the protocol for tax tokens.",
        "fix": "Measure balanceOf(this) before/after transferFrom and credit the delta.",
    },
    "LEND-03": {
        "title": "Debt changes without accruing interest",
        "severity": "P1", "category": "economic",
        "why": "borrow/repay/liquidate mutates debt while an accrual function exists but is not called first, "
               "computing interest from stale state.",
        "fix": "Call the accrual routine at the top of every debt-changing entry point.",
    },
    "LEND-04": {
        "title": "Share rounding floors the protocol's claim",
        "severity": "P2", "category": "economic",
        "why": "withdraw/redeem computes shares with a floor division and no ceiling step, so each exit burns "
               "fewer shares than the assets taken.",
        "fix": "Round shares up on withdraw and assets down on deposit.",
    },
    "LEND-06": {
        "title": "Liquidation path has no health-factor check",
        "severity": "P1", "category": "economic",
        "why": "A public liquidate/seize function that never reads health factor/threshold lets a healthy "
               "borrower be liquidated at will.",
        "fix": "Require healthFactor < 1e18 inside the liquidation function before any seizure/repay.",
    },
    "LEND-07": {
        "title": "Borrow LTV meets/exceeds the liquidation threshold",
        "severity": "P1", "category": "economic",
        "why": "LTV >= liquidation threshold makes every max borrow instantly liquidatable.",
        "fix": "Keep LTV strictly below the liquidation threshold with a volatility buffer.",
    },
    "LEND-08": {
        "title": "Interest calculation ignores elapsed time",
        "severity": "P2", "category": "economic",
        "why": "Interest/debt math multiplies by a rate but never references block.timestamp/number or the last "
               "accrual.",
        "fix": "Multiply by elapsed time/blocks (or a per-second index) before applying the rate.",
    },
    "STAKE-01": {
        "title": "notifyRewardAmount overwrites leftover rewards",
        "severity": "P1", "category": "economic",
        "why": "rewardRate/periodFinish are reassigned without adding the old period's unpaid rewards.",
        "fix": "Carry the leftover: amount += rewardRate * (periodFinish - now) before recomputing.",
    },
    "STAKE-02": {
        "title": "Unstake transfers before updating stake accounting",
        "severity": "P1", "category": "economic",
        "why": "withdraw/unstake sends tokens before decrementing the staked mapping — reentrancy can drain it.",
        "fix": "Decrease the staked balance and total before transferring; add a reentrancy guard.",
    },
    "STAKE-03": {
        "title": "Unstake path ignores the lock/cooldown period",
        "severity": "P1", "category": "economic",
        "why": "A lock/cooldown variable exists but the withdrawal path never checks block.timestamp against it.",
        "fix": "Require block.timestamp >= position.lockEnd before releasing stake.",
    },
    "RWD-01": {
        "title": "Reward accounting reads live balanceOf(this)",
        "severity": "P2", "category": "economic",
        "why": "Reward rate/earned math uses the contract's live reward-token balance, which a donation changes "
               "without updating rewardRate/periodFinish.",
        "fix": "Track accounted rewards in a state variable and use balanceOf only for solvency assertions.",
    },
}

SEVERITY_LABELS = {"P0": "CRITICAL", "P1": "HIGH", "P2": "MEDIUM", "P3": "LOW", "P4": "INFO"}
STATUS_LABELS = {
    "confirmed": "Confirmed vulnerability",
    "hypothesis": "Strongly supported hypothesis",
    "potential": "Potential risk requiring manual verification",
    "info": "Informational observation",
}
SEVERITY_ORDER = {"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}


def make_finding(code: str, *, title: str | None = None, severity: str | None = None,
                 confidence: str = "medium", status: str = "hypothesis", module: str = "",
                 contract_address: str | None = None, target_address: str | None = None,
                 function_name: str | None = None,
                 lines: list[int] | None = None, description: str = "", why_matters: str | None = None,
                 preconditions: str = "", tx_sequence: str = "", economic_impact: str = "",
                 expected: str = "", observed: str = "", remediation: str | None = None,
                 evidence: dict | None = None, references: list[str] | None = None) -> dict:
    rule = RULES.get(code, {})
    return {
        "code": code,
        "title": title or rule.get("title", code),
        "severity": severity or rule.get("severity", "P3"),
        "confidence": confidence,
        "status": status,
        "category": rule.get("category", "general"),
        "module": module,
        "contract_address": contract_address,
        "target_address": target_address,
        "function_name": function_name,
        "lines": lines or [],
        "description": description,
        "why_matters": why_matters if why_matters is not None else rule.get("why", ""),
        "preconditions": preconditions,
        "tx_sequence": tx_sequence,
        "economic_impact": economic_impact,
        "expected": expected,
        "observed": observed,
        "remediation": remediation if remediation is not None else rule.get("fix", ""),
        "evidence": evidence or {},
        "references": references or [],
    }
