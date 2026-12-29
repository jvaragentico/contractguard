"""Re-analyze already-scanned contracts through the current advanced detectors,
inserting any NEW findings (deduped by code+title+address)."""
import sqlite3, json, os, glob, sys

sys.path.insert(0, "/mnt/c/Users/jojd1/Desktop/contractguard-v1.4/backend")
import app.analysis.advanced as adv

DB = "/mnt/c/Users/jojd1/Desktop/contractguard-v1.4/data/contractguard.db"
RUNS = "/mnt/c/Users/jojd1/Desktop/contractguard-v1.4/data/runs"

c = sqlite3.connect(DB)
c.row_factory = sqlite3.Row

scans = c.execute("SELECT id, run_id, address, chain FROM scans WHERE status='done'").fetchall()
print(f"{len(scans)} done scans to re-analyze", flush=True)

new_count = 0
by_code = {}
for s in scans:
    src_dir = os.path.join(RUNS, s["run_id"], "slither", "src")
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
    ctx = {"address": s["address"],
           "source_files": [{"path": k, "content": v} for k, v in files.items()]}
    try:
        findings = adv.analyze(ctx)
    except Exception:
        continue
    for f in findings:
        exists = c.execute(
            "SELECT 1 FROM findings WHERE code=? AND title=? AND contract_address=? LIMIT 1",
            (f["code"], f["title"], s["address"])).fetchone()
        if exists:
            continue
        c.execute(
            """INSERT INTO findings (scan_id, code, severity, confidence, status, category, title, module,
               contract_address, function_name, lines, description, why_matters, remediation, evidence, target_address, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,datetime('now'))""",
            (s["id"], f["code"], f["severity"], f.get("confidence", "high"), f.get("status", "hypothesis"),
             f.get("category", "general"), f["title"], "F_advanced", f.get("contract_address"),
             f.get("function_name"), json.dumps(f.get("lines", [])), f.get("description", ""),
             f.get("why_matters", ""), f.get("remediation", ""), json.dumps(f.get("evidence", {})),
             f.get("target_address")))
        new_count += 1
        by_code[f["code"]] = by_code.get(f["code"], 0) + 1

c.commit()
print(f"inserted {new_count} new findings")
print("by code:", dict(sorted(by_code.items())))
c.close()
