"""On-chain context collection: token data, DEX pairs, prices, proxy resolution."""
from __future__ import annotations

import logging
import time
from typing import Any

from eth_utils import keccak

from . import config
from .rpc import RpcClient, normalize_address, scan_selectors, selector

log = logging.getLogger("cg.onchain")

EIP1967_IMPL = "0x" + (int.from_bytes(keccak(text="eip1967.proxy.implementation"), "big") - 1).to_bytes(32, "big").hex()
EIP1967_ADMIN = "0x" + (int.from_bytes(keccak(text="eip1967.proxy.admin"), "big") - 1).to_bytes(32, "big").hex()
EIP1967_BEACON = "0x" + (int.from_bytes(keccak(text="eip1967.proxy.beacon"), "big") - 1).to_bytes(32, "big").hex()
EIP1822_IMPL = "0x" + keccak(text="PROXIABLE").hex()
ZOS_IMPL = "0x" + keccak(text="org.zeppelinos.proxy.implementation").hex()
ZOS_ADMIN = "0x" + keccak(text="org.zeppelinos.proxy.admin").hex()


def _slot_addr(value: str) -> str | None:
    if not value or value in ("0x", "0x0"):
        return None
    v = value[2:] if value.startswith("0x") else value
    if len(v) < 40:
        return None
    addr = "0x" + v[-40:].lower()
    if int(addr, 16) == 0:
        return None
    return addr


def detect_proxy(rpc: RpcClient, address: str, code: str) -> dict:
    impl = _slot_addr(rpc.get_storage(address, EIP1967_IMPL))
    beacon = _slot_addr(rpc.get_storage(address, EIP1967_BEACON))
    admin = _slot_addr(rpc.get_storage(address, EIP1967_ADMIN))
    proxy_type = None
    if impl:
        proxy_type = "eip1967"
    elif beacon:
        proxy_type = "eip1967-beacon"
        impl = rpc.call_address(beacon, "implementation()")
    if not proxy_type and code.startswith("0x363d3d373d3d3d363d73"):
        # EIP-1167 minimal proxy
        embedded = "0x" + code[2 + 20:2 + 20 + 40]
        if len(embedded) == 42:
            impl = embedded.lower()
            proxy_type = "eip1167"
    if not proxy_type:
        lp = _slot_addr(rpc.get_storage(address, EIP1822_IMPL))
        if lp:
            impl = lp
            proxy_type = "eip1822"
    if not proxy_type:
        zp = _slot_addr(rpc.get_storage(address, ZOS_IMPL))
        if zp:
            impl = zp
            proxy_type = "zeppelinos-unstructured"
            admin = admin or _slot_addr(rpc.get_storage(address, ZOS_ADMIN))
    if not proxy_type and "delegatecall" in code:
        proxy_type = "proxy-like (delegatecall in bytecode)"
    return {
        "is_proxy": bool(proxy_type),
        "proxy_type": proxy_type,
        "implementation": impl,
        "admin": admin,
        "beacon": beacon,
    }


def token_info(rpc: RpcClient, address: str) -> dict:
    name = rpc.call_string(address, "name()")
    symbol = rpc.call_string(address, "symbol()")
    decimals = rpc.call_uint(address, "decimals()", out_type="uint8")
    ts = rpc.call_uint(address, "totalSupply()")
    return {"name": name, "symbol": symbol, "decimals": decimals, "total_supply": ts}


def _fmt_amount(raw: int | None, decimals: int | None) -> str | None:
    if raw is None:
        return None
    dec = decimals if decimals is not None else 18
    value = raw / (10 ** dec)
    return f"{value:,.4f}"


def fmt_amount(raw: int | None, decimals: int | None) -> str | None:
    return _fmt_amount(raw, decimals)


def quote_price_usd(rpc: RpcClient, chain: str, quote: str, cache: dict) -> float | None:
    key = quote.lower()
    if key in cache:
        return cache[key]
    cfg = config.CHAINS[chain]
    price = None
    if key in cfg["stables"]:
        price = 1.0
    elif key in cfg["feeds"]:
        feed, feed_dec = cfg["feeds"][key]
        ans = rpc.call_uint(feed, "latestAnswer()", out_type="int256")
        if ans is not None and ans > 0:
            price = ans / (10 ** feed_dec)
    if price is None:
        # Fallback: deepest V2 pair quote/stable, stable treated as $1.
        from eth_abi import decode as _dec
        qdec = rpc.call_uint(quote, "decimals()", out_type="uint8") or 18
        best = None
        for dex, factory in cfg["v2_factories"].items():
            for st, sym in cfg["stables"].items():
                try:
                    p = rpc.call_address(factory, "getPair(address,address)", ["address", "address"], [quote, st])
                    if not p:
                        continue
                    t0 = rpc.call_address(p, "token0()")
                    raw = rpc.eth_call(p, selector("getReserves()"))
                    if not t0 or len(raw) < 96:
                        continue
                    r0, r1, _ = _dec(["uint112", "uint112", "uint32"], raw)
                    rq, rs = (r0, r1) if t0.lower() == quote.lower() else (r1, r0)
                    if rq <= 0 or rs <= 0:
                        continue
                    sdec = rpc.call_uint(st, "decimals()", out_type="uint8") or 18
                    val = (rs / 10 ** sdec) / (rq / 10 ** qdec)
                    depth_usd = (rs / 10 ** sdec)
                    if best is None or depth_usd > best[1]:
                        best = (val, depth_usd)
                except Exception:
                    continue
        if best:
            price = best[0]
    cache[key] = price
    return price


def find_pairs(rpc: RpcClient, chain: str, token: str) -> list[dict]:
    cfg = config.CHAINS[chain]
    token = token.lower()
    quotes = [cfg["wrapped"]] + list(cfg["stables"].keys())
    pairs: list[dict] = []
    seen: set[str] = set()
    for dex, factory in cfg["v2_factories"].items():
        for q in quotes:
            if q.lower() == token:
                continue
            try:
                p = rpc.call_address(factory, "getPair(address,address)", ["address", "address"], [token, q])
            except Exception:
                p = None
            if p and p.lower() not in seen:
                seen.add(p.lower())
                pairs.append({"kind": "v2", "dex": dex, "factory": factory, "pool": p.lower(), "quote": q.lower()})
    for dex, factory in cfg["v3_factories"].items():
        for q in quotes:
            if q.lower() == token:
                continue
            for fee in (100, 500, 3000, 10000):
                try:
                    p = rpc.call_address(factory, "getPool(address,address,uint24)",
                                         ["address", "address", "uint24"], [token, q, fee])
                except Exception:
                    p = None
                if p and p.lower() not in seen:
                    seen.add(p.lower())
                    pairs.append({"kind": "v3", "dex": dex, "factory": factory, "pool": p.lower(),
                                  "quote": q.lower(), "fee": fee})
    return pairs


def pair_details(rpc: RpcClient, chain: str, token: str, decimals: int | None, pair: dict) -> dict:
    pool = pair["pool"]
    code = rpc.get_code(pool)
    funcs = scan_selectors(code)
    out = dict(pair)
    out["code_size"] = (len(code) - 2) // 2 if code else 0
    out["pair_functions"] = funcs
    out["liquidity_readable"] = False
    if pair["kind"] == "v2":
        t0 = rpc.call_address(pool, "token0()")
        t1 = rpc.call_address(pool, "token1()")
        res = None
        try:
            raw = rpc.eth_call(pool, selector("getReserves()"))
            if raw and len(raw) >= 96:
                from eth_abi import decode as abi_decode
                r0, r1, _ts = abi_decode(["uint112", "uint112", "uint32"], raw)
                res = (r0, r1)
        except Exception:
            res = None
        out["token0"], out["token1"] = t0, t1
        if res and t0 and t1:
            out["liquidity_readable"] = True
            out["reserve0_raw"], out["reserve1_raw"] = res
            if t0.lower() == token.lower():
                out["reserve_token_raw"], out["reserve_quote_raw"] = res
            else:
                out["reserve_token_raw"], out["reserve_quote_raw"] = res[1], res[0]
        out["pair_supply"] = rpc.call_uint(pool, "totalSupply()")
    else:
        t0 = rpc.call_address(pool, "token0()")
        t1 = rpc.call_address(pool, "token1()")
        out["token0"], out["token1"] = t0, t1
        liq = rpc.call_uint(pool, "liquidity()")
        out["liquidity_raw"] = liq
        out["pair_supply"] = rpc.call_uint(pool, "totalSupply()")
    # token balance held by pool (works for both)
    try:
        bal = rpc.call_uint(token, "balanceOf(address)", ["address"], [pool])
    except Exception:
        bal = None
    out["token_balance_raw"] = bal
    # quote reserves
    quote = pair.get("quote")
    outs = []
    for q in [pair.get("quote")]:
        if q:
            qbal = rpc.call_uint(q, "balanceOf(address)", ["address"], [pool])
            outs.append(qbal)
    out["quote_balance_raw"] = outs[0] if outs else None
    price_cache: dict = {}
    if pair.get("quote"):
        p = quote_price_usd(rpc, chain, pair["quote"], price_cache)
        out["quote_price_usd"] = p
    if out["liquidity_readable"] and out.get("reserve_quote_raw") is not None and out.get("quote_price_usd"):
        qdec_raw = rpc.call_uint(pair["quote"], "decimals()", out_type="uint8")
        qdec = qdec_raw if qdec_raw is not None else 18
        out["reserve_in_usd"] = (out["reserve_quote_raw"] / 10 ** qdec) * out["quote_price_usd"]
    else:
        out["reserve_in_usd"] = None
    out["recorded_reserve_raw"] = out.get("reserve_token_raw")
    out["token_balance"] = _fmt_amount(out.get("token_balance_raw"), decimals)
    out["recorded_reserve"] = _fmt_amount(out.get("recorded_reserve_raw"), decimals)
    out["total_supply"] = None  # filled by caller
    return out


def feed_health(rpc: RpcClient, chain: str) -> list[dict]:
    """On-chain Chainlink feed health: stale answer + circuit-breaker floor/ceiling.

    Returns raw finding dicts (code/severity/title/description/evidence) that the
    oracle module promotes into the unified finding format as `confirmed`.
    """
    from eth_abi import decode as _dec
    cfg = config.CHAINS[chain]
    out: list[dict] = []
    seen: set[str] = set()
    now = int(time.time())
    for feed, feed_dec in cfg["feeds"].values():
        if feed in seen:
            continue
        seen.add(feed)
        try:
            raw = rpc.eth_call(feed, selector("latestRoundData()"))
            if not raw or len(raw) < 160:
                continue
            _rid, ans, _start, updated_at, _answered = _dec(
                ["int80", "int256", "uint256", "uint256", "uint80"], raw)
            age = (now - updated_at) if updated_at else None
            hb = 86400  # default Chainlink heartbeat (24h)
            agg = rpc.call_address(feed, "aggregator()")
            mn = mx = None
            if agg:
                mn = rpc.call_uint(agg, "minAnswer()", out_type="int256")
                mx = rpc.call_uint(agg, "maxAnswer()", out_type="int256")
            price = (ans / (10 ** feed_dec)) if ans else None
            if age is not None and age > max(hb, 3600) * 2:
                out.append({
                    "code": "ORA-07", "severity": "P1",
                    "title": "Chainlink feed stale: answer older than twice the heartbeat",
                    "description": (f"Feed {feed} last updated {age / 3600:.1f}h ago "
                                    f"(answer ${price:,.4f}). A consumer that does not check updatedAt "
                                    "values collateral off a dead answer."),
                    "evidence": {"feed": feed, "age_hours": round(age / 3600, 2),
                                 "updated_at": updated_at, "heartbeat_hours": hb / 3600},
                })
            if mn is not None and ans is not None and ans <= mn:
                out.append({
                    "code": "ORA-08", "severity": "P1",
                    "title": "Oracle pinned at its circuit-breaker floor",
                    "description": ("The aggregator reports minAnswer: the feed is frozen at the floor while "
                                    "the true price can be far lower, so collateral stays overvalued."),
                    "evidence": {"feed": feed, "answer": ans, "min_answer": mn, "max_answer": mx},
                })
            if mx is not None and ans is not None and ans >= mx:
                out.append({
                    "code": "ORA-08", "severity": "P1",
                    "title": "Oracle pinned at its circuit-breaker ceiling",
                    "description": "The aggregator reports maxAnswer; collateral is valued at the cap.",
                    "evidence": {"feed": feed, "answer": ans, "min_answer": mn, "max_answer": mx},
                })
        except Exception as e:
            log.debug("feed health failed %s: %s", feed, e)
    return out


def collect_context(rpc: RpcClient, chain: str, address: str, depth: str = "standard") -> dict:
    address = normalize_address(address)
    cfg = config.CHAINS[chain]
    code = rpc.get_code(address)
    if not code or code == "0x":
        raise ValueError(f"no contract code at {address} on {chain}")
    proxy = detect_proxy(rpc, address, code)
    token = token_info(rpc, address)
    selectors = scan_selectors(code)
    impl_selectors: dict[str, str] = {}
    if proxy.get("is_proxy") and proxy.get("implementation"):
        impl_code = rpc.get_code(proxy["implementation"])
        impl_selectors = scan_selectors(impl_code)
        for sel, name in impl_selectors.items():
            selectors.setdefault(sel, name)
    ctx: dict[str, Any] = {
        "chain": chain,
        "chain_id": cfg["chain_id"],
        "address": address,
        "code": code,
        "code_size": (len(code) - 2) // 2,
        "block_number": rpc.block_number(),
        "proxy": proxy,
        "token": token,
        "selectors": selectors,
        "impl_selectors": impl_selectors,
        "functions": [],
        "pairs": [],
        "dependencies": {"nodes": [], "edges": []},
    }
    # Pair discovery only makes sense for token-ish contracts (balanceOf+totalSupply selectors).
    looks_like_token = "balanceOf" in selectors.values() and "totalSupply" in selectors.values()
    if looks_like_token or depth == "deep":
        pairs = find_pairs(rpc, chain, address)
        for p in pairs[:12]:
            try:
                d = pair_details(rpc, chain, address, token.get("decimals"), p)
            except Exception as e:  # a broken pair must not abort the scan
                log.warning("pair detail failed %s: %s", p.get("pool"), e)
                continue
            d["total_supply"] = token.get("total_supply")
            d["dex"] = p["dex"]
            ctx["pairs"].append(d)
        # token-side USD across pairs (liquidity)
        ctx["liquidity_usd"] = sum((p.get("reserve_in_usd") or 0) for p in ctx["pairs"])
    else:
        ctx["liquidity_usd"] = None

    # Implementations (proxy chain depth 1)
    if proxy.get("is_proxy") and proxy.get("implementation"):
        impl = proxy["implementation"]
        impl_code = rpc.get_code(impl)
        ctx["implementation_code_size"] = (len(impl_code) - 2) // 2 if impl_code else 0
        ctx["implementation_exists"] = bool(impl_code and impl_code != "0x")

    # Graph nodes
    nodes = [{"id": address, "label": f"{token.get('symbol') or 'contract'} {address[:8]}", "type": "contract"}]
    edges = []
    if proxy.get("implementation"):
        nodes.append({"id": proxy["implementation"], "label": "implementation", "type": "implementation"})
        edges.append({"from": address, "to": proxy["implementation"], "label": "delegatecall"})
    for p in ctx["pairs"]:
        pid = p["pool"]
        nodes.append({"id": pid, "label": f"{p['dex']} pair", "type": "pair"})
        edges.append({"from": pid, "to": address, "label": f"holds {token.get('symbol') or 'token'}"})
        for q in [p.get("quote")]:
            if q:
                nodes.append({"id": q, "label": p["dex"] + " quote", "type": "quote"})
                edges.append({"from": pid, "to": q, "label": "quote asset"})
    ctx["dependencies"] = {"nodes": nodes, "edges": edges}
    ctx["oracle_findings"] = feed_health(rpc, chain)
    return ctx


def function_inventory(abi: list | None, source: str | None, selectors: dict[str, str]) -> list[dict]:
    import re
    funcs: list[dict] = []
    if abi:
        for item in abi:
            if item.get("type") == "function":
                inp = ",".join(i.get("type", "") for i in item.get("inputs", []))
                sig = f"{item.get('name')}({inp})"
                funcs.append({
                    "name": item.get("name"), "signature": sig,
                    "selector": selector(sig), "mutability": item.get("stateMutability"),
                    "inputs": item.get("inputs", []), "outputs": item.get("outputs", []),
                    "source": "abi",
                })
        return funcs
    if source:
        pat = re.compile(r"function\s+(\w+)\s*\(([^)]*)\)\s*([^{;]*)")
        for m in pat.finditer(source):
            name = m.group(1)
            args = m.group(2).strip()
            rest = " ".join(m.group(3).split())
            line = source[:m.start()].count("\n") + 1
            types = []
            for a in [x.strip() for x in args.split(",") if x.strip()]:
                parts = a.split()
                if parts:
                    types.append(parts[0])
            sig = f"{name}({','.join(types)})"
            funcs.append({"name": name, "signature": sig, "selector": selector(sig),
                          "mutability": rest, "inputs": [], "outputs": [], "line": line, "source": "source"})
        return funcs
    return [{"name": name, "signature": name, "selector": sel, "mutability": None, "source": "bytecode"}
            for sel, name in selectors.items()]
