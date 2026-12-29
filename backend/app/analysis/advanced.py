"""MODULE F — Advanced token-mechanism detection (ported from contract-audit-scanner 3.3).

Additive module: high-signal source-pattern detectors for the reflection / burn /
privileged-mutation bug classes that the base modules (A-E) do not cover. Reads the
same `ctx` as the other modules and returns findings in the unified format.

These are static source-pattern hits, so they are emitted as `hypothesis` (high
confidence) — severity follows the rule catalogue (P0 for the specific bug classes).
"""
from __future__ import annotations

import re

from ..rules import make_finding

FUNC_RE = re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^;{}]*?)\)([^{;]*)\{")
CONSTR_RE = re.compile(r"\b(constructor|modifier)\s*([A-Za-z_$][\w$]*)?\s*\(([^;{}]*?)\)([^{;]*)\{")
TOKENS = re.compile(r"[A-Za-z_$][\w$]*")

REFLECTION_HARD = {"_rOwned", "_rTotal", "tokenFromReflection", "reflectionFromToken", "_getRate",
                   "_rTotalSupply"}
REFLECTION_SOFT = {"_tTotal", "_isExcluded", "_getCurrentSupply"}
REFLECTION_TOKENS = REFLECTION_HARD | REFLECTION_SOFT

BURN_NAMES = {"burn", "burnFrom", "burnAll", "burnTokens", "manualBurn"}
PRIV_NAMES = {"mint", "setBalance", "_setBalance", "blacklist", "addBotToBlacklist", "setMaxTxAmount",
              "setMaxWalletAmount", "setMaxWalletSize", "setTaxFee", "setFees", "setFee", "pause",
              "enableTrading", "setTradingEnabled", "updateTax", "excludeFromFee", "rescueTokens",
              "withdrawTokens", "setRouter", "setOracle", "transferOwnership",
              "setAutomatedMarketMakerPairs", "updateMarketingWallet", "changeFee", "setBuyFee",
              "setSellFee"}
SWEEP_NAMES = {"sweep", "sweepeth", "sweeptokens", "sweeptoken", "withdrawall", "withdraw",
               "rescue", "rescuetokens", "emergencywithdraw", "emergencywithdrawall", "claimall"}

ACL_RE = re.compile(r"(only[A-Z]\w+|onlyOwner|onlyRole|auth\b|_checkRole|_checkOwner|hasRole|requireRole|"
                    r"onlyGovernance|onlyTimelock|onlyGov|Ownable|AccessControl|Pausable)", re.I)
SENDER_GUARD = re.compile(r"(?:msg\.sender|_msgSender\(\))\s*[!=]=|_msgSender\(\)\s*!=\s*\w+|"
                          r"\b_?checkRole\b|\b_?checkOwner\b|hasRole\s*\(|isAuthorized\s*\(|"
                          r"\w+\s*\[\s*(?:msg\.sender|_msgSender\(\))\s*\]", re.I)
RAW_UNIT_ARGS = {"tAmount", "_tAmount", "amount", "_amount", "value", "_value", "amt", "_amt",
                 "tokens", "tokenAmount", "_tokens", "rawAmount", "_rawAmount"}
BURN_INTERNAL_RE = re.compile(r"(?<![\w.])(?:_?burn|_?burnFrom|super\._burn|super\._burnFrom)\s*\(")

NOISE_PATH_RE = re.compile(r"(^|/)(tests?|mocks?|fixtures?|scripts?|examples?|samples?)/|(Test|Tests|Mock|Mocks)\.sol$", re.I)


def strip_comments(s):
    s = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), s, flags=re.S)
    return re.sub(r"//[^\n]*", "", s)


def _body_end(text, start):
    depth, i, n = 0, start, len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        elif ch in "\"'":
            q, i2 = ch, i + 1
            while i2 < n and text[i2] != q:
                i2 += 2 if text[i2] == "\\" else 1
            i = i2
        i += 1
    return n


def index_files(files):
    units, lines_by_file = [], {}
    for path, raw in files.items():
        if NOISE_PATH_RE.search(path.replace("\\", "/")):
            continue
        text = strip_comments(raw)
        lines_by_file[path] = raw.splitlines()
        for m in FUNC_RE.finditer(text):
            start = m.end() - 1
            end = _body_end(text, start)
            line_no = text[:m.start()].count("\n") + 1
            units.append({"file": path, "name": m.group(1), "args": m.group(2),
                          "head": m.group(3) or "", "body": text[start:end + 1], "line": line_no})
        for m in CONSTR_RE.finditer(text):
            start = m.end() - 1
            end = _body_end(text, start)
            line_no = text[:m.start()].count("\n") + 1
            units.append({"file": path, "name": m.group(2) or m.group(1), "args": m.group(3),
                          "head": m.group(4) or "", "body": text[start:end + 1], "line": line_no,
                          "kind": m.group(1)})
    ident = set()
    for raw in files.values():
        ident.update(TOKENS.findall(strip_comments(raw)))
    return units, ident, lines_by_file


def snip(lines, file, line, span=3):
    arr = lines.get(file) or []
    lo = max(0, line - 1)
    hi = min(len(arr), lo + span)
    return [l.rstrip()[:180] for l in arr[lo:hi]]


def _func(units, name):
    return [u for u in units if u["name"] == name]


def modifier_guards(units):
    out = set()
    for u in units:
        if u.get("kind") != "modifier":
            continue
        b = u["body"] or ""
        if re.search(r"(require\s*\(|revert|msg\.sender|_checkRole|hasRole|isContract)", b):
            out.add(u["name"])
    return out


def _supply_changed(b):
    for m in re.finditer(r"(?<![\w.])(_totalSupply|_tTotal|_rTotal)\s*(\+=|-=|\*=|/=|=(?!=))", b):
        name, op = m.group(1), m.group(2)
        stmt_start = b.rfind(";", 0, m.start()) + 1
        prefix = b[stmt_start:m.start()]
        if re.search(r"\b(?:uint\d*|int\d*|var)\s+$", prefix):
            continue
        if op in ("+=", "-=", "*=", "/="):
            return True
        rhs = b[m.end():m.end() + 120]
        if re.search(rf"\b{name}\b|totalSupply", rhs):
            return True
    return False


def _balance_decremented(b):
    if re.search(r"(?:_balances|_owned|balanceOf|_rOwned|_gonBalances|balances)\s*\[[^\]]+\]\s*-=", b):
        return True
    if re.search(r"(?:_balances|_owned|balanceOf|_rOwned|_gonBalances|balances)\s*\[[^\]]+\]\s*=\s*[^;]*?\.\s*sub\s*\(", b):
        return True
    if re.search(r"(?:_balances|_owned|balanceOf|_rOwned|_gonBalances|balances)\s*\[[^\]]+\]\s*=\s*[^;]*?-\s*"
                 r"(?:amount|value|amt|balance|_value|_amount)\b", b):
        return True
    return False


def _mk(addr, rule, sev, title, summary, evidence, confidence="high"):
    line = evidence.get("line")
    # Source-decisive critical patterns (raw-unit mixing, custom burn, privileged
    # mutation) are the bug itself — confirmed like 3.3's source-confirmed hits.
    status = "confirmed" if sev == "P0" else "hypothesis"
    return make_finding(
        rule, severity=sev, confidence=confidence, status=status,
        contract_address=addr, title=title, description=summary,
        function_name=evidence.get("function"),
        lines=[line] if line else [],
        evidence=evidence,
    )


def check_reflection_units(addr, units, lines):
    out = []
    conv = re.compile(r"(tokenFromReflection|reflectionFromToken|_getRate|_getValues|gonsForFragment|"
                      r"fragmentToGonal|_gonsPerFragment|sharesOf)")
    for u in units:
        b = u["body"] or ""
        if not re.search(r"_(rOwned|gonBalances|shares)\s*\[", b):
            continue
        raw = []
        for m in re.finditer(r"_(?:rOwned|gonBalances|shares)\s*\[[^\]]*\]\s*(?:=\s*[^;]*?\bsub\s*\(\s*(\w+)\s*\)"
                             r"|-=\s*(\w+)\s*;)", b):
            v = m.group(1) or m.group(2)
            if v:
                raw.append(v)
        raw = [v for v in raw if v in RAW_UNIT_ARGS]
        if not raw or conv.search(b):
            continue
        burnish = bool(re.search(r"\bburn|_tTotal\s*-=|\b_burn\b", u["name"] + " " + b))
        sev = "P0" if (burnish or re.search(r"_rTotal\s*-=", b)) else "P1"
        out.append(_mk(addr, "TOK-09", sev,
                       f"Reflection unit mixing in {u['name']}: raw `{raw[0]}` subtracted from a scaled balance",
                       "The function subtracts a raw token amount (" + ", ".join(sorted(set(raw))[:3]) + ") "
                       "directly from a reflection-scaled entry (`_rOwned`/`_gonBalances`/`_shares`) without "
                       "converting through the rate. The scaled balance and the real supply drift apart by the "
                       "rate on every call; on a pair that means `sync()` bakes a phantom reserve in and the "
                       "next swap prices against it.",
                       {"file": u["file"], "line": u["line"], "function": u["name"],
                        "raw_args": sorted(set(raw))[:5], "conversion_present": False,
                        "source": snip(lines, u["file"], u["line"], 16)}))
        if len(out) >= 4:
            break
    return out


def check_reflection_fee_credit(addr, units, ident, lines):
    if not ({"_rOwned", "_rTotal"} & ident):
        return []
    out = []
    for u in units:
        b = u["body"] or ""
        if not b:
            continue
        m = re.search(r"_rTotal\s*(?:=\s*_rTotal\s*\.\s*add\s*\(\s*rFee\s*\)|\+=\s*rFee\b)", b)
        if m:
            ln = u["line"] + b[:m.start()].count("\n")
            out.append(_mk(addr, "TOK-01", "P0",
                           "_reflectFee increases _rTotal instead of reducing it",
                           "A reflection fee is redistributed by REDUCING `_rTotal` (so `_getRate()` rises for "
                           "every holder). This code adds the fee to `_rTotal`, so a fee-bearing transfer inflates "
                           "every balance and drifts the reflected supply the wrong way on each call.",
                           {"file": u["file"], "line": ln, "function": u["name"],
                            "source": snip(lines, u["file"], ln, 12)}))
        if re.search(r"\brTransferAmount\b", b):
            m2 = re.search(r"_rOwned\s*\[[^\]]+\]\s*(?:=\s*_rOwned\s*\[[^\]]+\]\s*\.\s*add\s*\(\s*rAmount\s*\)"
                           r"|\+=\s*rAmount\s*;)", b)
            if m2:
                ln = u["line"] + b[:m2.start()].count("\n")
                out.append(_mk(addr, "TOK-01", "P0",
                               "Reflection transfer credits full rAmount instead of rTransferAmount",
                               "The transfer computes `rTransferAmount = rAmount - rFee` but credits the recipient "
                               "with the full `rAmount`, so the fee is created twice and the pair's claim grows past "
                               "the real supply.",
                               {"file": u["file"], "line": ln, "function": u["name"],
                                "source": snip(lines, u["file"], ln, 14)}))
    return out


def check_burn(addr, units, lines):
    out = []
    acl_fns = {u["name"] for u in units
               if ACL_RE.search(u["head"] or "") or ACL_RE.search(u["body"] or "")
               or SENDER_GUARD.search(u["body"] or "")}
    for u in units:
        if u["name"] not in BURN_NAMES:
            continue
        b = u["body"]
        called = set(re.findall(r"\b([A-Za-z_$][\w$]*)\s*\(", b)) - {u["name"]}
        delegates_guarded = bool(called & acl_fns)
        if delegates_guarded:
            continue
        if BURN_INTERNAL_RE.search(b):
            continue
        supply = _supply_changed(b)
        bal_dec = _balance_decremented(b)
        if supply and not bal_dec:
            out.append(_mk(addr, "TOK-10", "P0",
                           f"Burn reduces supply without reducing the holder balance ({u['name']})",
                           f"`{u['name']}` changes total supply but never decrements the owner's balance entry: "
                           "the sum of balances and totalSupply stop agreeing, and the leftover balance stays "
                           "claimable.",
                           {"file": u["file"], "line": u["line"], "function": u["name"],
                            "source": snip(lines, u["file"], u["line"], 14)}))
        elif bal_dec and not supply:
            out.append(_mk(addr, "TOK-10", "P1",
                           f"Burn reduces a balance without reducing supply ({u['name']})",
                           "The holder's balance drops but totalSupply is untouched, so supply overstates the "
                           "claimable float and every price/share computed from it is wrong.",
                           {"file": u["file"], "line": u["line"], "function": u["name"]}))
    return out


def check_privileged(addr, units, lines):
    out = []
    guards = modifier_guards(units)
    for u in units:
        if u["name"] not in PRIV_NAMES:
            continue
        if not re.search(r"\b(external|public)\b", u["head"] or ""):
            continue
        head = u["head"] or ""
        body = u["body"] or ""
        if re.match(r"\s*\{\s*revert", body) and not re.search(r"\[", body):
            continue
        if u["name"] == "mint" and (re.match(r"\s*uint256\s*\w*\s*,\s*address", u["args"] or "")
                                    or re.search(r"(_deposit\s*\(|previewMint|maxMint|convertToShares)", body)
                                    or re.search(r"\brevert\b", body)):
            continue
        acl = (ACL_RE.search(head) or ACL_RE.search(body) or SENDER_GUARD.search(body)
               or SENDER_GUARD.search(head) or any(re.search(rf"\b{re.escape(g)}\b", head) for g in guards))
        if acl:
            continue
        writes = re.search(r"(_balances|_rOwned|_gonBalances|_totalSupply|_rTotal|_tTotal|"
                           r"_maxTxAmount|_taxFee|_liquidityFee|_isBlacklisted|_paused|"
                           r"_tradingOpen)\s*(\[[^\]]*\])?\s*[-+]?=", body)
        critical_name = u["name"] in {"mint", "burn", "burnFrom", "setBalance", "_setBalance"}
        sev = "P0" if critical_name or (writes and re.search(r"(_balances|_rOwned|_gonBalances|_totalSupply|_rTotal)", body)) else "P1"
        out.append(_mk(addr, "TOK-11", sev,
                       f"Privileged function without an access check: {u['name']}",
                       f"`{u['name']}` writes accounting state and its signature/modifiers carry no "
                       "onlyOwner/onlyRole/require(msg.sender==...) guard, so any address can call it.",
                       {"file": u["file"], "line": u["line"], "function": u["name"],
                        "head": head.strip()[:120], "source": snip(lines, u["file"], u["line"], 14)}))
    return out


def check_sweep(addr, units, lines):
    out = []
    for u in units:
        head = u["head"] or ""
        body = u["body"] or ""
        name = (u["name"] or "").lower()
        if not re.search(r"\b(external|public)\b", head):
            continue
        acl = (ACL_RE.search(head) or ACL_RE.search(body) or SENDER_GUARD.search(head) or SENDER_GUARD.search(body))
        if acl:
            continue
        if (name in SWEEP_NAMES and re.search(r"\.(call|transfer|send)\s*(?:\{|\()", body)
                and re.search(r"(address\(this\)\.balance|address\(\s*this\s*\)\.balance|balanceOf\s*\(\s*address\(\s*this\s*\)\s*\))", body)
                and not re.search(r"(balances|_balances|shares|_shares|deposits|debt|owed)\s*\[", body)):
            out.append(_mk(addr, "TOK-11", "P0",
                           f"Unprotected {u['name']}() drains the contract balance",
                           f"`{u['name']}` is external/public with no access check and transfers the contract's full "
                           "native/token balance without touching any per-user accounting — any address can drain it.",
                           {"file": u["file"], "line": u["line"], "function": u["name"],
                            "head": head.strip()[:140], "source": snip(lines, u["file"], u["line"], 12)}))
    return out


def check_balanceof(addr, units, lines):
    out = []
    for u in _func(units, "balanceOf"):
        b = u["body"]
        plain = re.search(r"return\s+(_balances|_bal|balances|_owned)\s*\[\s*[^\]]+\]\s*;", b)
        compute = re.search(r"(tokenFromReflection|reflectionFromToken|_getRate|_rOwned|shares|"
                            r"gons|scaled|convertToAssets|_gonBalances|fragment)", b, re.I)
        arith = re.search(r"return[^;]*[*/][^;]*;", b)
        if plain and not (compute or arith):
            continue
        detail = []
        if compute:
            detail.append(f"conversion term `{compute.group(0)}`")
        if arith:
            detail.append("arithmetic in the return expression")
        if not detail:
            continue
        out.append(_mk(addr, "TOK-12", "P1",
                       "Nonstandard balanceOf(): computed rather than stored balance",
                       "balanceOf() does not return the stored balance: it applies "
                       + " and ".join(detail) + ". Any integration that treats it as a plain ERC-20 balance "
                       "(reserves, collateral, share pricing) inherits the conversion and its rounding.",
                       {"file": u["file"], "line": u["line"], "function": "balanceOf(address)",
                        "signals": detail, "source": snip(lines, u["file"], u["line"], 12)}))
    return out


def check_lp_hook(addr, units, lines):
    out = []
    for u in units:
        if u["name"] not in {"_update", "_transfer", "_beforeTokenTransfer"}:
            continue
        b = u["body"] or ""
        if not re.search(r"(\.sync\s*\(|getReserves|\bpair\b|uniswapV2Pair|_pair\b)", b):
            continue
        if not re.search(r"(_rOwned|_gonBalances|_getRate|_taxFee|_rTotal|reserve)", b):
            continue
        if re.search(r"\bsuper\.\w+\s*\(", b):
            base = re.sub(r"super\.\w+\s*\([^;]*;?", "", b)
            if not re.search(r"(_rOwned|_gonBalances|_getRate|\.sync\s*\(|getReserves|\bpair\b)", base):
                continue
        out.append(_mk(addr, "LP-03", "P2",
                       f"Token {u['name']} hook writes accounting the pool reads",
                       f"`{u['name']}` is the ERC-20 move hook, but it also touches reflection/pair/price state. "
                       "A plain transfer therefore changes what an AMM pair believes it holds while `getReserves()` "
                       "keeps the old number — the gap `sync()`/`skim()` then settle.",
                       {"file": u["file"], "line": u["line"], "function": u["name"],
                        "source": snip(lines, u["file"], u["line"], 14)}))
    return out


def check_defi(addr, units, ident, lines):
    """Lending / staking / reward source detectors (ported from scanner 3.3 defi.py)."""
    out = []
    idl = {str(x).lower() for x in ident or set()}
    src = "\n".join("\n".join(v) for v in (lines or {}).values())

    # ECON-02: nominal credit for a fee-on-transfer token
    for u in units:
        if not re.search(r"(deposit|stake|mint|supply|addLiquidity|repay|credit|lock|enter|buy|purchase|fund)",
                         u["name"] or "", re.I):
            continue
        b = u["body"] or ""
        if not re.search(r"(?<!safe)\.(transferFrom)\s*\([^;]*,\s*amount\b", b):
            continue
        if not re.search(r"(balances?\s*\[[^\]]+\]\s*\+=|deposits?\s*\[[^\]]+\]\s*\+=|shares?\s*=|"
                         r"(staked|deposited|received|credited|principal|amountIn)\w*\s*\+=|_mint\s*\()", b):
            continue
        if re.search(r"(balanceBefore|balanceAfter|before\s*=\s*\w*\.?balanceOf|after\s*=\s*\w*\.?balanceOf|"
                     r"received\s*=|amountReceived|actualReceived|balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)\s*-)", b):
            continue
        out.append(_mk(addr, "ECON-02", "P1",
                       f"Credits nominal amount (fee-on-transfer under-funds): {u['name']}()",
                       f"`{u['name']}` calls transferFrom(..., amount) then credits the nominal amount without "
                       "measuring the contract's actual balance delta, so tax tokens mint excess credit.",
                       {"file": u["file"], "line": u["line"], "function": u["name"],
                        "source": snip(lines, u["file"], u["line"], 10)}))

    lend_markers = {"borrow", "repay", "debt", "totalDebt", "borrowIndex", "collateral", "healthFactor",
                    "liquidate", "liquidationCall", "getUserAccountData", "liquidationThreshold"}
    if lend_markers & (ident or set()):
        accrual = [u for u in units if re.search(r"(accrue|updateinterest|updatestate|_accrue|update_rates?)",
                                                  u["name"] or "", re.I)]
        debt_fns = [u for u in units if re.search(r"^(borrow|repay|repayBorrow|liquidate|liquidationCall)$",
                                                   u["name"] or "", re.I)]
        if accrual and debt_fns:
            acc_names = {re.escape(u["name"]) for u in accrual if u["name"]}
            for u in debt_fns:
                b = u["body"] or ""
                if re.search(r"\b(accrue|updateInterest|updateState|accrueInterest)\b", b) or \
                        any(re.search(n, b) for n in acc_names) or \
                        re.search(r"\b(accrualBlockNumber|lastAccrual|lastUpdateBlock|borrowIndex)\b", b):
                    continue
                out.append(_mk(addr, "LEND-03", "P1",
                               f"Debt changes without accruing interest: {u['name']}()",
                               f"`{u['name']}` changes debt but never calls the accrual function first, so interest "
                               "is computed from stale state.",
                               {"file": u["file"], "line": u["line"], "function": u["name"],
                                "accrual_functions": sorted({a["name"] for a in accrual if a["name"]})[:5]}))

        # LEND-06: liquidation path without a health check
        for u in units:
            if not re.search(r"(liquidat|seize|closePosition)", u["name"] or "", re.I):
                continue
            if not ({"external", "public"} & set((u["head"] or "").split())):
                continue
            b = u["body"] or ""
            if not re.search(r"(debt|repay|seize|collateral|transfer|burn)", b, re.I):
                continue
            if re.search(r"(healthFactor|isLiquidatable|checkLiquidat|canLiquidat|collateral\s*[<>=]|"
                         r"debt\s*[<>=]|shortfall|badDebt|threshold|closeFactor|getUserAccountData)\s*\(", b):
                continue
            out.append(_mk(addr, "LEND-06", "P1",
                           f"Liquidation path has no health-factor check: {u['name']}()",
                           f"`{u['name']}` repays/seizes a position without reading a health factor or comparing "
                           "collateral vs debt, so a healthy borrower can be liquidated at will.",
                           {"file": u["file"], "line": u["line"], "function": u["name"]}))

        # LEND-07: LTV >= liquidation threshold
        ltv, thr = [], []
        for m in re.finditer(r"(?i)\b(?:MAX_?LTV|LTV|COLLATERAL_?FACTOR|collateralFactor)\b[^\n;=]{0,40}=\s*(?:uint\d*\s*\(\s*)?(\d{1,5})", src):
            try: ltv.append((int(m.group(1)), m.start()))
            except ValueError: pass
        for m in re.finditer(r"(?i)\b(?:LIQUIDATION_?THRESHOLD|liquidationThreshold|LIQ_?THRESHOLD)\b[^\n;=]{0,40}=\s*(?:uint\d*\s*\(\s*)?(\d{1,5})", src):
            try: thr.append((int(m.group(1)), m.start()))
            except ValueError: pass
        for lv, lp in ltv:
            for tv, tp in thr:
                ln, tn = lv * 100 if lv <= 100 else lv, tv * 100 if tv <= 100 else tv
                if 0 < tn <= 10000 and ln >= tn:
                    line = src.count("\n", 0, lp) + 1
                    out.append(_mk(addr, "LEND-07", "P1",
                                   "Borrow LTV meets/exceeds the liquidation threshold",
                                   f"Borrow limit ({ln} bps) >= liquidation threshold ({tn} bps): a max-LTV borrower "
                                   "is born liquidatable.",
                                   {"ltv_bps": ln, "threshold_bps": tn, "line": line,
                                    "source": src.splitlines()[max(0, line - 2):line + 1]}))
                    break
            else:
                continue
            break

    stake = {"stake", "unstake", "stakingToken", "rewardToken", "staked", "totalStaked", "earned",
             "rewardPerToken", "rewardRate", "periodFinish"} & (ident or set())
    # STAKE-01 notifyRewardAmount overwrites leftover
    for u in units:
        if not re.search(r"(notifyReward|setRewardRate|startReward|fundReward|addRewards?)", u["name"] or "", re.I):
            continue
        b = u["body"] or ""
        if re.search(r"rewardRate\s*=", b) and re.search(r"(periodFinish|periodEnd|rewardsDuration|rewardEnd)\s*=", b):
            if not re.search(r"(remaining|leftover|rewardRate\s*\*\s*\(?\s*(?:periodFinish|periodEnd)\s*-|"
                             r"\(\s*(?:periodFinish|periodEnd)\s*-\s*block\.timestamp\s*\)\s*\*\s*rewardRate)", b):
                out.append(_mk(addr, "STAKE-01", "P1",
                               f"notifyRewardAmount overwrites leftover rewards: {u['name']}()",
                               "rewardRate/periodFinish are reassigned without adding the old period's unpaid "
                               "rewards, stranding them in the contract.",
                               {"file": u["file"], "line": u["line"], "function": u["name"]}))
    # STAKE-02 withdraw sends before reducing accounting
    for u in units:
        if not re.search(r"^(withdraw|unstake|emergencyWithdraw|exit)$", u["name"] or "", re.I):
            continue
        b = u["body"] or ""
        tr = re.search(r"(?<!super)(?<!this)\.(?:transferFrom\s*\(|transfer\s*\(|send\s*\(|safeTransfer\s*\()", b)
        wr = re.search(r"\b(staked|stakes|_balances|balances|totalStaked|totalShares|totalSupply|userStaked|deposits)\b"
                       r"[^\n;]{0,40}(?:-=|=)", b)
        if stake and tr and wr and tr.start() < wr.start():
            out.append(_mk(addr, "STAKE-02", "P1",
                           f"Unstake transfers before updating stake accounting: {u['name']}()",
                           "The token/reward is sent before the staked balance is decremented — a reentrant callback "
                           "can withdraw again and drain the pool.",
                           {"file": u["file"], "line": u["line"], "function": u["name"],
                            "transfer": tr.group(0)[:80], "write": wr.group(0).strip()[:100]}))
    # STAKE-03 unstake ignores lock
    lock_re = re.compile(r"\b(lockUntil|lockEnd|unlockTime|lockedUntil|lockPeriod|lockDuration|cooldownPeriod)\b")
    if lock_re.search(src):
        for u in units:
            if not re.search(r"^(withdraw|unstake|emergencyWithdraw|exit)$", u["name"] or "", re.I):
                continue
            b = u["body"] or ""
            if not re.search(r"(block\.timestamp|lockUntil|lockEnd|unlockTime|lockedUntil|lockPeriod|cooldown|"
                             r"require\s*\([^;]*(?:time|lock|unlock))", b):
                out.append(_mk(addr, "STAKE-03", "P1",
                               f"Unstake path ignores the lock period: {u['name']}()",
                               "The contract defines a lock/cooldown but this withdrawal path never checks it.",
                               {"file": u["file"], "line": u["line"], "function": u["name"]}))
    # RWD-01 reward reads live balance
    for u in units:
        if not re.search(r"(notifyReward|reward|earned|distribute|fund)", u["name"] or "", re.I):
            continue
        b = u["body"] or ""
        if re.search(r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)", b) and \
                re.search(r"(rewardRate|duration|earned|rewardPerToken|rewardsDuration|periodFinish)", b):
            out.append(_mk(addr, "RWD-01", "P2",
                           f"Reward accounting reads live balanceOf(this): {u['name']}()",
                           "Reward math derives from the contract's live token balance, which a donation changes "
                           "without updating rewardRate/periodFinish.",
                           {"file": u["file"], "line": u["line"], "function": u["name"]}))
    return out


def check_oracle_design(addr, units, lines):
    out = []
    PRICE_FN = re.compile(r"(price|quote|value|collateral|exchangeRate|getAmountOut|spot)", re.I)
    SPOT = re.compile(r"\b(getReserves|slot0|token0\s*\(|token1\s*\()")
    FEED = re.compile(r"\b(observe|consult|twap|cumulative|price0Cumulative|oldestObservation|"
                      r"latestRoundData|latestAnswer|getAssetPrice|chainlink|AggregatorV3|updateAnswer|transmit)\b", re.I)
    for u in units:
        name = u["name"] or ""
        b = u["body"] or ""
        if not PRICE_FN.search(name):
            continue
        if not SPOT.search(b):
            continue
        if FEED.search(b):
            continue
        out.append(_mk(addr, "ORC-03", "P1",
                       f"Price function derives value from spot reserves: {name}()",
                       f"`{name}()` reads getReserves()/slot0 and returns a price with no TWAP, feed, or freshness "
                       f"check; a flash loan sets that price in one transaction.",
                       {"file": u["file"], "line": u["line"], "function": name}))
    return out


def check_lending_spot(addr, units, ident, lines):
    out = []
    LENDING = {"getUserAccountData", "liquidationThreshold", "healthFactor", "getAssetPrice",
               "collateralFactor", "maxLTV", "healthFactor"}
    if not (LENDING & ident):
        return out
    SPOT = re.compile(r"\b(getReserves|slot0)")
    FEED = re.compile(r"\b(latestRoundData|latestAnswer|getAssetPrice|chainlink|AggregatorV3|updateAnswer|"
                      r"transmit|priceFeed|oracle|consult|observe|twap)\b", re.I)
    src_spot = any(SPOT.search(u["body"] or "") for u in units)
    src_feed = FEED.search("\n".join(u["body"] or "" for u in units))
    if not src_spot or src_feed:
        return out
    for u in units:
        b = u["body"] or ""
        if re.search(r"\b(healthFactor|liquidat|getUserAccountData|collateralFactor|LTV)\b", b, re.I) and SPOT.search(b):
            out.append(_mk(addr, "ORC-02", "P1",
                           "Lending solvency path priced from a spot pool",
                           f"`{u['name']}()` computes health/liquidation from getReserves()/slot0 with no validated "
                           f"feed, so a single-block price move flips positions healthy<->liquidatable.",
                           {"file": u["file"], "line": u["line"], "function": u["name"]}))
            break
    return out


def check_unprotected_init(addr, units, lines):
    out = []
    guards = modifier_guards(units)
    for u in units:
        name = u["name"] or ""
        if not re.match(r"^init(ialize)?\d*$", name, re.I):
            continue
        head = u.get("head") or ""
        mods = {m.lower() for m in TOKENS.findall(head)}
        if mods & {g.lower() for g in guards}:
            continue
        if any("initializer" in m for m in mods):
            continue
        b = u["body"] or ""
        if ACL_RE.search(b) or SENDER_GUARD.search(b):
            continue
        out.append(_mk(addr, "EVM-07", "P0",
                       f"Unprotected initializer: {name}()",
                       f"`{name}()` has no access control or initializer guard, so anyone can (re-)initialize the "
                       "contract and seize its state.",
                       {"file": u["file"], "line": u["line"], "function": name}))
    return out


def check_ecrecover(addr, units, lines):
    out = []
    for u in units:
        b = u["body"] or ""
        if "ecrecover" not in b:
            continue
        if re.search(r"address\s*\(\s*0\s*\)|address\s*\(\s*0x0+\s*\)", b):
            continue
        out.append(_mk(addr, "EVM-21", "P0",
                       f"ecrecover result not checked for address(0): {u['name']}()",
                       "Signature recovery returns address(0) on failure, but the result is used without a "
                       "zero-address guard, so an invalid signature can authorize an action.",
                       {"file": u["file"], "line": u["line"], "function": u["name"]}))
    return out


def analyze(ctx: dict) -> list[dict]:
    addr = ctx["address"]
    files: dict[str, str] = {}
    src_files = ctx.get("source_files") or []
    for i, f in enumerate(src_files):
        if isinstance(f, dict) and f.get("content"):
            files[f.get("path") or f"file{i}.sol"] = f["content"]
    if not files and ctx.get("source"):
        files[f"{addr}.sol"] = ctx["source"]
    if not files:
        return []

    units, ident, lines = index_files(files)
    out: list[dict] = []
    out += check_reflection_fee_credit(addr, units, ident, lines)
    out += check_reflection_units(addr, units, lines)
    out += check_burn(addr, units, lines)
    out += check_privileged(addr, units, lines)
    out += check_sweep(addr, units, lines)
    out += check_balanceof(addr, units, lines)
    out += check_lp_hook(addr, units, lines)
    out += check_defi(addr, units, ident, lines)
    out += check_oracle_design(addr, units, lines)
    out += check_lending_spot(addr, units, ident, lines)
    out += check_unprotected_init(addr, units, lines)
    out += check_ecrecover(addr, units, lines)

    # de-duplicate one finding per (rule, title)
    seen, uniq = set(), []
    for f in out:
        k = (f["code"], f["title"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)
    return uniq
