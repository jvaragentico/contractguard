"""Discover high-value token contracts (CoinGecko top-by-market-cap) and enqueue new ones.

Continuous feed: the API worker picks queued scans up automatically, so this script
only needs to enqueue addresses that have never been scanned before.

Usage (from backend/):
  python -m app.discover --dry-run            # show what would be enqueued
  python -m app.discover --max-new 200        # enqueue up to 200 new scans
  python -m app.discover --max-new 100 --depth standard
"""
from __future__ import annotations

import argparse
import json
import time

import httpx
from sqlalchemy import select

from . import config
from .models import Scan, SessionLocal, init_db
from .services.continuous import create_scan

# CoinGecko platform id -> ContractGuard canonical chain name
PLATFORMS = {
    "ethereum": "ethereum",
    "binance-smart-chain": "bsc",
    "polygon-pos": "polygon",
    "arbitrum-one": "arbitrum",
    "optimistic-ethereum": "optimism",
    "avalanche": "avalanche",
    "base": "base",
}

UA = {"User-Agent": "ContractGuard/1.4"}
COINS_CACHE = config.DATA_DIR / "discover_coins.json"
COINS_CACHE_TTL = 6 * 3600  # refresh the full coin list every 6h


def _get(c: httpx.Client, url: str, params=None, retries: int = 6):
    """GET with exponential backoff on 429 (CoinGecko free tier rate limits)."""
    last = None
    for attempt in range(retries):
        r = c.get(url, params=params)
        if r.status_code == 429:
            last = r
            time.sleep(min(60.0, 2 ** attempt * 2.0))
            continue
        r.raise_for_status()
        return r
    raise RuntimeError(f"still rate-limited after {retries} tries: {url} ({last})")


def _load_platforms(c: httpx.Client) -> dict[str, dict]:
    """id -> platforms dict, cached on disk (the list changes slowly)."""
    if COINS_CACHE.exists() and (time.time() - COINS_CACHE.stat().st_mtime) < COINS_CACHE_TTL:
        try:
            return json.loads(COINS_CACHE.read_text())
        except Exception:
            pass
    r = _get(c, "https://api.coingecko.com/api/v3/coins/list",
             params={"include_platform": "true"})
    data = {it["id"]: it.get("platforms") or {} for it in r.json()}
    COINS_CACHE.write_text(json.dumps(data))
    return data


def fetch_ranked() -> tuple[dict, dict]:
    """Return (coin_id -> (symbol, market_cap), coin_id -> platforms dict)."""
    ranked: dict[str, tuple[str, float]] = {}
    with httpx.Client(timeout=30, headers=UA) as c:
        for page in range(1, 5):  # top 1000 by market cap
            r = _get(c, "https://api.coingecko.com/api/v3/coins/markets",
                     params={"vs_currency": "usd", "order": "market_cap_desc",
                             "per_page": 250, "page": page})
            for it in r.json():
                ranked[it["id"]] = (it.get("symbol"), float(it.get("market_cap") or 0))
            time.sleep(1.2)  # stay well under the free-tier rate limit
        platforms = _load_platforms(c)
    return ranked, platforms


def build_candidates(ranked: dict, platforms: dict) -> list[tuple[str, str, str]]:
    """Ranked (chain, address, symbol) list, deduped by (chain, address)."""
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str, str]] = []
    for coin_id in sorted(ranked, key=lambda i: -ranked[i][1]):
        sym = ranked[coin_id][0]
        for pl, addr in (platforms.get(coin_id) or {}).items():
            chain = PLATFORMS.get(pl)
            if not chain or not addr:
                continue
            addr = str(addr).strip().lower()
            if not (addr.startswith("0x") and len(addr) == 42):
                continue
            key = (chain, addr)
            if key in seen:
                continue
            seen.add(key)
            out.append((chain, addr, sym))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--max-new", type=int, default=200)
    ap.add_argument("--depth", default="quick", choices=["quick", "standard", "deep"])
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    ranked, platforms = fetch_ranked()
    candidates = build_candidates(ranked, platforms)

    s = SessionLocal()
    try:
        existing = {(r[0], (r[1] or "").lower())
                    for r in s.execute(select(Scan.chain, Scan.address)).all()}
        new = [c for c in candidates if (c[0], c[1]) not in existing][: args.max_new]
        print(f"top-coins={len(ranked)} candidates={len(candidates)} "
              f"already_scanned={len(existing)} new={len(new)}")
        if args.dry_run:
            for chain, addr, sym in new[:25]:
                print(f"  [dry] {chain:10} {addr}  {sym}")
            if len(new) > 25:
                print(f"  ... {len(new) - 25} more")
            return 0
        added = 0
        for chain, addr, sym in new:
            create_scan(s, chain, addr, args.depth)
            added += 1
        s.commit()
        print(f"enqueued {added} new scans (depth={args.depth}); worker will run them")
        return 0
    finally:
        s.close()


if __name__ == "__main__":
    raise SystemExit(main())
