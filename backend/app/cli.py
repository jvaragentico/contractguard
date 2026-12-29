"""ContractGuard CLI: scan a contract synchronously, inspect reports, run migrations."""
from __future__ import annotations

import argparse
import datetime
import json
import sys
from pathlib import Path

from sqlalchemy import select

from . import __version__, config
from .models import Finding, Report, Scan, SessionLocal, TestRun, init_db
from .rpc import normalize_address
from .services import pipeline


def cmd_migrate(_args):
    init_db()
    print("migrations applied")


def cmd_scan(args):
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    chain = config.resolve_network(args.chain)
    addr = normalize_address(args.address)
    s = SessionLocal()
    scan = Scan(chain=chain, address=addr, depth=args.depth, rpc_url=args.rpc, status="queued", run_id="pending")
    s.add(scan)
    s.flush()
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    scan.run_id = f"{ts}-c{scan.id}"
    s.commit()
    sid, run_id = scan.id, scan.run_id
    s.close()
    print(f"scan {run_id} started: {chain} {addr} depth={args.depth}")
    pipeline.run_scan(sid)
    s = SessionLocal()
    scan = s.get(Scan, sid)
    findings = s.execute(select(Finding).where(Finding.scan_id == sid)).scalars().all()
    tests = s.execute(select(TestRun).where(TestRun.scan_id == sid)).scalars().all()
    reports = s.execute(select(Report).where(Report.scan_id == sid)).scalars().all()
    print(f"status: {scan.status}  duration: {scan.duration_ms} ms  error: {scan.error}")
    if scan.summary:
        print("summary:", json.dumps(scan.summary, ensure_ascii=False))
    for f in findings:
        print(f"  [{f.severity}] {f.code} {f.status}/{f.confidence} — {f.title}")
    for t in tests:
        print(f"  test {t.kind} {t.finding_code or ''}: {t.status}")
    for r in reports:
        print(f"  report {r.format}: {r.path}")
    s.close()
    return 0 if scan.status == "done" else 1


def cmd_show(args):
    s = SessionLocal()
    scan = s.execute(select(Scan).where(Scan.run_id == args.run_id)).scalar_one_or_none()
    if not scan:
        print("not found")
        return 1
    print(json.dumps({"run_id": scan.run_id, "status": scan.status, "chain": scan.chain,
                      "address": scan.address, "summary": scan.summary, "error": scan.error}, indent=2))
    s.close()
    return 0


def cmd_list(args):
    s = SessionLocal()
    rows = s.execute(select(Scan).order_by(Scan.id.desc()).limit(args.limit)).scalars().all()
    for r in rows:
        s2 = r.summary or {}
        print(f"{r.run_id}  {r.status:8s}  {r.chain:9s}  {r.address}  findings={s2.get('total', '-')} confirmed={s2.get('confirmed', '-')}")
    s.close()
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="contractguard", description=f"ContractGuard {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate")
    sp = sub.add_parser("scan", help="scan a deployed contract")
    sp.add_argument("--chain", required=True)
    sp.add_argument("--address", required=True)
    sp.add_argument("--depth", default="standard", choices=["quick", "standard", "deep"])
    sp.add_argument("--rpc", default=None)
    sp.set_defaults(func=cmd_scan)
    sh = sub.add_parser("show")
    sh.add_argument("--run-id", required=True)
    sh.set_defaults(func=cmd_show)
    sl = sub.add_parser("list")
    sl.add_argument("--limit", type=int, default=20)
    sl.set_defaults(func=cmd_list)
    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
