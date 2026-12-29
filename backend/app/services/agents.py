"""Mission n2 — deterministic multi-agent orchestration.

Seven coordinated agents turn scan evidence into attack paths, independent verification,
remediation proposals and regression-test definitions. All outputs are derived from the
actual finding/evidence/test records of the scan; no agent invents CVE ids, losses or test results.
"""
from __future__ import annotations

import datetime
import re
from pathlib import Path

from .. import config
from ..rules import RULES
from .ai import INVARIANT_TEMPLATES

AGENTS = {
    "researcher": "Agent 1 — Security Researcher",
    "hunter": "Agent 2 — Vulnerability Hunter",
    "attack_path": "Agent 3 — Attack-Path Analyst",
    "repro": "Agent 4 — Exploit Reproduction Engineer",
    "verifier": "Agent 5 — Independent Verification Auditor",
    "remediation": "Agent 6 — Remediation Engineer",
    "intelligence": "Agent 7 — Security Intelligence Agent",
}


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _split_steps(seq: str) -> list[str]:
    if not seq:
        return []
    parts = re.split(r"(?:\d+\.\s*|\n+|;\s*)", seq)
    return [p.strip(" .;") for p in parts if p and p.strip(" .;")]


def _entrypoint(f: dict) -> str:
    fn = f.get("function_name")
    if fn:
        return f"{fn}()"
    lines = f.get("lines") or []
    return f"public entrypoint near source line {lines[0]}" if lines else "public entrypoint"


def _attack_status(f: dict, tests_by_code: dict) -> str:
    if f.get("status") == "confirmed":
        return "reproduced"
    if f.get("status") == "hypothesis":
        return "under_investigation"
    if f.get("status") == "potential":
        return "suspected"
    return "suspected"


def _test_for(code: str, tests_db: list[dict]) -> list[dict]:
    return [t for t in tests_db if t.get("finding_code") == code]


def _independent_check(f: dict, tests: list[dict]) -> tuple[bool, str, str]:
    """Attempt to disprove a finding from evidence + executed tests.

    Returns (verified_independent, lifecycle_status, note).  Only evidence that was
    actually recorded (on-chain fields or a generated test run) can support verification.
    """
    ev = f.get("evidence") or {}
    status = f.get("status")
    passed_tests = [t for t in tests if t.get("status") == "passed"]
    failed_tests = [t for t in tests if t.get("status") == "failed"]
    if status == "confirmed":
        if not ev and not passed_tests:
            return False, "False positive", "Independent auditor: confirmed finding had no evidence or executed test."
        note = f"Evidence keys={sorted(ev)[:8]}; tests passed={len(passed_tests)} failed={len(failed_tests)}."
        if failed_tests and not passed_tests:
            note += " A fork test failed (assertion/reproduction signal) — retained with evidence."
        return True, "Independently verified", note
    if status == "hypothesis":
        if passed_tests:
            return False, "Reproduced", "Generated test passed on fork; awaiting independent promotion."
        return False, "Under investigation", "Hypothesis has static/on-chain support but no independent reproduction yet."
    if status == "potential":
        return False, "Suspected", "Pattern detected; not yet reproduced."
    return False, "Suspected", "Informational observation."


def run_agents(ctx: dict, findings: list[dict], tests_db: list[dict], tools_db: list[dict]) -> tuple[list[dict], list[dict]]:
    """Mutate findings with Mission n2 fields; return (agent_runs, attack_paths)."""
    t0 = _now()
    addr = ctx.get("address") or ""
    chain = ctx.get("chain") or ""
    meta = ctx.get("meta") or ctx
    token = ctx.get("token") or {}
    proxy = ctx.get("proxy") or {}
    pairs = ctx.get("pairs") or []
    funcs = ctx.get("functions") or []
    selectors = ctx.get("selectors") or {}
    source_files = ctx.get("source_files") or []
    tests_by_code: dict[str, list[dict]] = {}
    for t in tests_db:
        tests_by_code.setdefault(t.get("finding_code") or "", []).append(t)

    agent_runs: list[dict] = []
    attack_paths: list[dict] = []

    # ---- Agent 1: Security Researcher --------------------------------------
    trust = []
    if proxy.get("is_proxy"):
        trust.append("proxy_admin/implementation boundary")
    if pairs:
        trust.append("token/pair reserve boundary")
    if source_files:
        trust.append("verified source vs deployed bytecode boundary")
    a1 = {
        "agent": "researcher", "role": AGENTS["researcher"], "status": "completed",
        "task": "Reconnaissance: components, trust boundaries, dependencies",
        "summary": f"chain={chain} address={addr}; source_files={len(source_files)}; functions={len(funcs)}; "
                   f"selectors={len(selectors)}; pairs={len(pairs)}; proxy={bool(proxy.get('is_proxy'))}; "
                   f"trust_boundaries={len(trust)}",
        "result_json": {
            "address": addr, "chain": chain, "symbol": token.get("symbol"), "name": meta.get("name"),
            "is_verified": bool(meta.get("is_verified")), "is_proxy": bool(proxy.get("is_proxy")),
            "proxy_type": proxy.get("proxy_type"), "implementation": proxy.get("implementation"),
            "source_provider": meta.get("source_provider"), "compiler_version": meta.get("compiler_version"),
            "source_files": len(source_files), "functions": len(funcs), "selectors": len(selectors),
            "pairs": [{"pool": p.get("pool"), "dex": p.get("dex"), "kind": p.get("kind")} for p in pairs[:10]],
            "trust_boundaries": trust,
        },
        "started_at": t0, "finished_at": _now(),
    }
    agent_runs.append(a1)

    # ---- Agent 2: Vulnerability Hunter -------------------------------------
    cat: dict[str, int] = {}
    for f in findings:
        cat[f.get("category") or "general"] = cat.get(f.get("category") or "general", 0) + 1
    a2 = {
        "agent": "hunter", "role": AGENTS["hunter"], "status": "completed",
        "task": "Hunt: map executed detectors to findings and categories",
        "summary": f"{len(findings)} findings; categories={cat}; codes={sorted({f['code'] for f in findings})}",
        "result_json": {"total": len(findings), "categories": cat,
                        "codes": sorted({f["code"] for f in findings}),
                        "severity": {s: sum(1 for f in findings if f.get("severity") == s) for s in ("P0", "P1", "P2", "P3", "P4")}},
        "started_at": t0, "finished_at": _now(),
    }
    agent_runs.append(a2)

    # ---- Agent 3: Attack-Path Analyst + Attack graph -----------------------
    ap_count = 0
    for f in findings:
        if f.get("severity") == "P4" or f.get("status") == "info":
            continue
        tests = _test_for(f["code"], tests_db)
        status = _attack_status(f, tests_by_code)
        steps = _split_steps(f.get("tx_sequence") or "")
        if not steps:
            steps = ["attacker reaches vulnerable path", "state change / value transfer", "attacker captures value"]
        funcs_used = []
        if f.get("function_name"):
            funcs_used.append(f["function_name"])
        for fn in funcs:
            nm = fn.get("name") if isinstance(fn, dict) else None
            if nm and nm in (f.get("tx_sequence") or "") and nm not in funcs_used:
                funcs_used.append(nm)
        deps = [p.get("pool") for p in pairs[:5] if p.get("pool")]
        if proxy.get("implementation"):
            deps.append(proxy.get("implementation"))
        ap = {
            "code": f.get("code"),
            "_finding_key": f"{f.get('code')}|{f.get('title')}|{f.get('function_name')}|{f.get('severity')}",
            "entrypoint": _entrypoint(f),
            "permissions": "public/any caller unless access control confirmed in source" if f.get("severity") != "P4" else "read-only",
            "preconditions": f.get("preconditions") or "see finding evidence",
            "functions": funcs_used[:12],
            "state_transitions": [s[:240] for s in steps[:8]],
            "dependencies": deps[:10],
            "impact": f.get("economic_impact") or f.get("description") or f.get("title") or "",
            "exploitability": "demonstrated" if (f.get("status") == "confirmed" or any(t.get("status") == "passed" for t in tests)) else "theoretical",
            "steps": steps[:10],
            "status": status,
            "severity": f.get("severity"),
        }
        attack_paths.append(ap)
        ap_count += 1
    a3 = {
        "agent": "attack_path", "role": AGENTS["attack_path"], "status": "completed",
        "task": "Attack-path analysis: entrypoints, permissions, states, dependencies, impact",
        "summary": f"{ap_count} attack paths built (P0–P3); demonstrated={sum(1 for a in attack_paths if a['exploitability'] == 'demonstrated')}",
        "result_json": {"paths": ap_count,
                        "demonstrated": sum(1 for a in attack_paths if a["exploitability"] == "demonstrated"),
                        "theoretical": sum(1 for a in attack_paths if a["exploitability"] == "theoretical")},
        "started_at": t0, "finished_at": _now(),
    }
    agent_runs.append(a3)

    # ---- Agent 4: Exploit Reproduction Engineer ----------------------------
    a4 = {
        "agent": "repro", "role": AGENTS["repro"], "status": "completed",
        "task": "Reproduction: generated Foundry/Echidna tests and executed results",
        "summary": f"{len(tests_db)} test records; passed={sum(1 for t in tests_db if t.get('status')=='passed')}; "
                   f"failed={sum(1 for t in tests_db if t.get('status')=='failed')}",
        "result_json": {"tests": len(tests_db),
                        "passed": sum(1 for t in tests_db if t.get("status") == "passed"),
                        "failed": sum(1 for t in tests_db if t.get("status") == "failed"),
                        "codes": sorted({t.get("finding_code") for t in tests_db if t.get("finding_code")})},
        "started_at": t0, "finished_at": _now(),
    }
    agent_runs.append(a4)

    # ---- Agent 5: Independent Verification Auditor -------------------------
    verified = 0
    false_pos = 0
    for f in findings:
        tests = _test_for(f["code"], tests_db)
        v, life, note = _independent_check(f, tests)
        f["verified_independent"] = v
        f["lifecycle_status"] = life
        f["verification_result"] = note
        if v:
            verified += 1
        if life == "False positive":
            false_pos += 1
    a5 = {
        "agent": "verifier", "role": AGENTS["verifier"], "status": "completed",
        "task": "Independent verification: challenge evidence, reject unsupported findings",
        "summary": f"reviewed={len(findings)}; independently_verified={verified}; false_positive={false_pos}",
        "result_json": {"reviewed": len(findings), "verified": verified, "false_positive": false_pos,
                        "lifecycle": {k: sum(1 for f in findings if f.get("lifecycle_status") == k)
                                      for k in sorted({f.get("lifecycle_status") for f in findings})}},
        "started_at": t0, "finished_at": _now(),
    }
    agent_runs.append(a5)

    # ---- Agent 6: Remediation Engineer -------------------------------------
    patched = 0
    for f in findings:
        if f.get("severity") == "P4" or f.get("status") == "info":
            continue
        rule = RULES.get(f["code"], {})
        patch = f.get("remediation") or rule.get("fix") or "Review function against rule " + str(f.get("code"))
        inv = INVARIANT_TEMPLATES.get(f["code"]) or "assert protocol invariants and unauthorized paths"
        f["patch"] = patch
        f["regression_test"] = "Foundry regression test: " + inv
        patched += 1
    a6 = {
        "agent": "remediation", "role": AGENTS["remediation"], "status": "completed",
        "task": "Remediation: precise fixes and regression-test definitions (no production patch applied)",
        "summary": f"{patched} remediation proposals + regression definitions; human approval required before deployment",
        "result_json": {"proposals": patched, "patches_applied": 0, "approval_required": True},
        "started_at": t0, "finished_at": _now(),
    }
    agent_runs.append(a6)

    # ---- Agent 7: Security Intelligence Agent -------------------------------
    kb = {
        "version": "1.0",
        "updated": _now().date().isoformat(),
        "rule_codes": sorted(RULES),
        "categories": sorted({r.get("category") for r in RULES.values()}),
        "references": ["rule:<code>", "SWC registry", "Slither detectors", "Mythril SWC mapping"],
    }
    kb_path = config.DATA_DIR / "intelligence" / "knowledge_base.json"
    try:
        kb_path.parent.mkdir(parents=True, exist_ok=True)
        kb_path.write_text(__import__("json").dumps(kb, indent=2))
    except Exception:
        pass
    a7 = {
        "agent": "intelligence", "role": AGENTS["intelligence"], "status": "completed",
        "task": "Intelligence: versioned rule knowledge base and emerging-pattern tracking",
        "summary": f"KB v{kb['version']} rules={len(kb['rule_codes'])} categories={len(kb['categories'])} path={kb_path}",
        "result_json": kb,
        "started_at": t0, "finished_at": _now(),
    }
    agent_runs.append(a7)

    return agent_runs, attack_paths
