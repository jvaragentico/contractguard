"""Re-analyze already-scanned contracts through the current advanced detectors,
inserting any NEW findings (deduped by code+title+address). Uses the backend's
SQLAlchemy session so it opens the DB exactly like the API does."""
import os, glob, sys

sys.path.insert(0, "/mnt/c/Users/jojd1/Desktop/contractguard-v1.4/backend")
from app.models import SessionLocal, Scan, Finding
from app.services.pipeline import _save_finding
import app.analysis.advanced as adv

RUNS = "/mnt/c/Users/jojd1/Desktop/contractguard-v1.4/data/runs"

s = SessionLocal()
scans = s.query(Scan).filter(Scan.status == "done").all()
print(f"{len(scans)} done scans to re-analyze", flush=True)

new_count = 0
by_code = {}
for scan in scans:
    src_dir = os.path.join(RUNS, scan.run_id, "slither", "src")
    if not os.path.isdir(src_dir):
        continue
    files = {}
    for p in glob.glob(src_dir + "/**/*.sol", recursive=True):
        try:
            files[os.path.relpath(p, src_dir)] = open(p, encoding="utf-8", errors="replace").read()
        except Exception:
            continue
    if not files:
        continue
    ctx = {"address": scan.address,
           "source_files": [{"path": k, "content": v} for k, v in files.items()]}
    try:
        findings = adv.analyze(ctx)
    except Exception:
        continue
    for f in findings:
        exists = s.query(Finding.id).filter(
            Finding.code == f["code"], Finding.title == f["title"],
            Finding.contract_address == scan.address).first()
        if exists:
            continue
        f["module"] = "F_advanced"
        _save_finding(s, scan.id, f)
        new_count += 1
        by_code[f["code"]] = by_code.get(f["code"], 0) + 1

s.commit()
print(f"inserted {new_count} new findings")
print("by code:", dict(sorted(by_code.items())))
s.close()
