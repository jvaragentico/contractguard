"""Batch scanner: enqueue many addresses and run the pipeline with a worker pool.

Usage:
  python -m app.batch --chain ethereum --file data/batches/eth_1000.json --depth quick --workers 4
File format: JSON list of {"address": "0x...", "eth": 1234.5} (extra fields ignored).
"""
from __future__ import annotations

import argparse
import datetime
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from sqlalchemy import select

from . import config
from .models import Scan, SessionLocal, init_db
from .rpc import normalize_address
from .services import pipeline


def enqueue(chain: str, addresses: list[str], depth: str) -> list[tuple[int, str, str]]:
    s = SessionLocal()
    out = []
    try:
        for addr in addresses:
            a = normalize_address(addr)
            scan = Scan(chain=chain, address=a, depth=depth, status="queued", run_id="pending")
            s.add(scan)
            s.flush()
            ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
            scan.run_id = f"{ts}-c{scan.id}"
            out.append((scan.id, scan.run_id, a))
        s.commit()
    finally:
        s.close()
    return out


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--chain", required=True)
    ap.add_argument("--file", required=True)
    ap.add_argument("--depth", default="quick", choices=["quick", "standard", "deep"])
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args(argv)
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    data = json.loads(Path(args.file).read_text())
    addresses = [d["address"] if isinstance(d, dict) else d for d in data]
    chain = config.resolve_network(args.chain)
    jobs = enqueue(chain, addresses, args.depth)
    print(f"enqueued {len(jobs)} scans on {chain} depth={args.depth} workers={args.workers}", flush=True)
    t0 = time.time()
    done = 0
    failed = 0

    def run(job):
        sid, rid, addr = job
        pipeline.run_scan(sid)
        s = SessionLocal()
        try:
            sc = s.get(Scan, sid)
            return sid, rid, addr, sc.status, (sc.summary or {})
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(run, j) for j in jobs]
        for fut in as_completed(futs):
            try:
                sid, rid, addr, status, summary = fut.result()
            except Exception as e:
                failed += 1
                print("worker error:", e, flush=True)
                continue
            done += 1
            if status != "done":
                failed += 1
            print(f"[{done}/{len(jobs)}] {rid} {addr} {status} findings={summary.get('total','-')} "
                  f"confirmed={summary.get('confirmed','-')} ({int(time.time()-t0)}s)", flush=True)
    print(f"finished in {int(time.time()-t0)}s: done={done-failed} failed={failed}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
