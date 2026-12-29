"""Backfill Mission n2 agent runs and attack paths for scans completed before v1.2.

Derived only from recorded contract metadata, findings, tests and tool runs.
Usage: cd backend && ../.venv/bin/python -m app.backfill_agents
"""
from __future__ import annotations

import json
import time

from sqlalchemy import func, select

from .models import AgentRun, AttackPath, Contract, Finding, Scan, SessionLocal, TestRun, ToolRun, init_db
from .services import agents


def _key(f: dict) -> str:
    return f"{f.get('code')}|{f.get('title')}|{f.get('function_name')}|{f.get('severity')}"


def _finding_dict(f: Finding) -> dict:
    return {
        "id": f.id, "code": f.code, "severity": f.severity, "confidence": f.confidence,
        "status": f.status, "category": f.category, "title": f.title, "module": f.module,
        "contract_address": f.contract_address, "function_name": f.function_name,
        "lines": f.lines or [], "description": f.description, "why_matters": f.why_matters,
        "preconditions": f.preconditions, "tx_sequence": f.tx_sequence,
        "economic_impact": f.economic_impact, "expected": f.expected, "observed": f.observed,
        "remediation": f.remediation, "evidence": f.evidence or {}, "references": f.references or [],
        "ai_notes": f.ai_notes,
    }


def run():
    init_db()
    s = SessionLocal()
    done = 0
    try:
        scans = s.execute(select(Scan).where(Scan.status == "done").order_by(Scan.id)).scalars().all()
        for sc in scans:
            if (s.execute(select(func.count(AgentRun.id)).where(AgentRun.scan_id == sc.id)).scalar() or 0) > 0:
                continue
            c = s.execute(select(Contract).where(Contract.scan_id == sc.id).order_by(Contract.id.desc()).limit(1)).scalar_one_or_none()
            meta = (c.metadata_json if c else None) or {}
            ctx = {
                "address": sc.address, "chain": sc.chain, "proxy": meta.get("proxy") or {},
                "pairs": meta.get("pairs") or [], "functions": meta.get("functions") or [],
                "selectors": meta.get("selectors") or {}, "source_files": (c.source_files if c else None) or [],
                "token": meta.get("token") or {}, "meta": meta,
            }
            frows = s.execute(select(Finding).where(Finding.scan_id == sc.id).order_by(Finding.id)).scalars().all()
            fdicts = [_finding_dict(f) for f in frows]
            tests = s.execute(select(TestRun).where(TestRun.scan_id == sc.id)).scalars().all()
            tdicts = [{"finding_code": t.finding_code, "kind": t.kind, "name": t.finding_code, "status": t.status,
                       "passed": t.passed, "output": t.output} for t in tests]
            tools = s.execute(select(ToolRun).where(ToolRun.scan_id == sc.id)).scalars().all()
            tld = [{"tool": t.tool, "status": t.status} for t in tools]
            runs, paths = agents.run_agents(ctx, fdicts, tdicts, tld)
            by_key = {_key(d): d for d in fdicts}
            fmap: dict[str, int] = {}
            for f in frows:
                d = by_key.get(_key(_finding_dict(f)))
                if d:
                    f.lifecycle_status = d.get("lifecycle_status")
                    f.verification_result = d.get("verification_result")
                    f.verified_independent = bool(d.get("verified_independent"))
                    f.patch = d.get("patch")
                    f.regression_test = d.get("regression_test")
                fmap[_key(_finding_dict(f))] = f.id
            for a in runs:
                s.add(AgentRun(scan_id=sc.id, agent=a["agent"], role=a["role"], status=a["status"], task=a["task"],
                               summary=a["summary"], result_json=a.get("result_json"),
                               started_at=a.get("started_at"), finished_at=a.get("finished_at")))
            for ap in paths:
                key = ap.pop("_finding_key", None)
                s.add(AttackPath(scan_id=sc.id, finding_id=fmap.get(key), code=ap.get("code"),
                                 entrypoint=ap.get("entrypoint", ""), permissions=ap.get("permissions", ""),
                                 preconditions=ap.get("preconditions", ""), functions=ap.get("functions") or [],
                                 state_transitions=ap.get("state_transitions") or [],
                                 dependencies=ap.get("dependencies") or [], impact=ap.get("impact", ""),
                                 exploitability=ap.get("exploitability", "theoretical"),
                                 steps=ap.get("steps") or [], status=ap.get("status", "under_investigation")))
            s.commit()
            done += 1
            if done % 20 == 0:
                print(f"backfilled {done}/{len(scans)}", flush=True)
    finally:
        s.close()
    print(f"done: {done} scans", flush=True)


if __name__ == "__main__":
    run()
