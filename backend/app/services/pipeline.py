"""Multi-stage analysis pipeline (stages 1-6) + report generation."""
from __future__ import annotations

import datetime
import json
import logging
import re
import time
import traceback
from pathlib import Path
from typing import Any

from sqlalchemy import select

from .. import analysis, config, discovery, onchain
from ..models import AgentRun, AttackPath, Contract, Finding, LogEvent, Report, Scan, SessionLocal, TestRun, ToolRun
from ..rules import STATUS_LABELS, SEVERITY_ORDER, make_finding
from ..rpc import RpcClient
from . import agents, ai, echidna_runner, extra_static, foundry_gen, mythril_runner, reports, signing, slither_runner

log = logging.getLogger("cg.pipeline")


def files_hint(meta_src: dict) -> bool:
    name = (meta_src.get("name") or "").lower()
    if "proxy" in name:
        return True
    for f in meta_src.get("files") or []:
        c = f.get("content") or ""
        if "delegatecall" in c and ("implementation" in c.lower() or "upgrade" in c.lower()):
            return True
    return False


class Logger:
    def __init__(self, scan_id: int, run_id: str):
        self.scan_id = scan_id
        self.run_id = run_id
        self.path = config.LOG_DIR / f"{run_id}.log"
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, stage: str, message: str, level: str = "info", data: dict | None = None):
        rec = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "level": level,
               "stage": stage, "message": message, "data": data or {}}
        with self.path.open("a") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        s = SessionLocal()
        try:
            s.add(LogEvent(scan_id=self.scan_id, level=level, stage=stage, message=message, data=data or {}))
            s.commit()
        finally:
            s.close()


def _fetch_holder(chain: str, address: str) -> str | None:
    base = config.CHAINS[chain].get("blockscout")
    if not base:
        return None
    import httpx
    try:
        r = httpx.get(f"{base.rstrip('/')}/api/v2/tokens/{address}/holders", timeout=10,
                      headers={"accept": "application/json", "user-agent": "ContractGuard/1.0"})
        if r.status_code != 200:
            return None
        items = r.json().get("items") or []
        for it in items[:5]:
            a = (it.get("address") or {}).get("hash")
            if a and a.lower() != address.lower():
                return a.lower()
    except Exception:
        return None
    return None


def _save_finding(s, scan_id: int, f: dict) -> Finding:
    row = Finding(
        scan_id=scan_id, code=f["code"], severity=f["severity"], confidence=f["confidence"],
        status=f["status"], category=f["category"], title=f["title"], module=f.get("module", ""),
        contract_address=f.get("contract_address"), target_address=f.get("target_address"),
        function_name=f.get("function_name"),
        lines=f.get("lines") or [], description=f.get("description", ""),
        why_matters=f.get("why_matters", ""), preconditions=f.get("preconditions", ""),
        tx_sequence=f.get("tx_sequence", ""), economic_impact=f.get("economic_impact", ""),
        expected=f.get("expected", ""), observed=f.get("observed", ""),
        remediation=f.get("remediation", ""), evidence=f.get("evidence") or {},
        references=f.get("references") or [], ai_notes=f.get("ai_notes"),
        lifecycle_status=f.get("lifecycle_status"), verification_result=f.get("verification_result"),
        verified_independent=bool(f.get("verified_independent")),
        patch=f.get("patch"), regression_test=f.get("regression_test"),
    )
    s.add(row)
    return row


def _parse_forge_tests(output: str, tests: list[dict]) -> dict[str, bool]:
    res: dict[str, bool] = {}
    for t in tests:
        match = t.get("match") or ""
        # forge prints "[PASS] testName() (...)" lines
        found_pass = re.findall(r"\[PASS\]\s+(\w+)", output)
        found_fail = re.findall(r"\[FAIL[^\]]*\]\s+(\w+)", output)
        names = [n for n in found_pass + found_fail if n.startswith(match)]
        if match and names:
            res[t["name"]] = any(n in found_pass for n in names)
    return res


def run_scan(scan_id: int) -> None:
    t_start = time.time()
    s = SessionLocal()
    scan = s.get(Scan, scan_id)
    if not scan:
        s.close()
        return
    run_id = scan.run_id
    logf = Logger(scan_id, run_id)
    run_dir = config.RUNS_DIR / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    scan.status = "running"
    scan.started_at = datetime.datetime.now(datetime.timezone.utc)
    s.commit()
    s.close()

    def set_stage(stage: str):
        ss = SessionLocal()
        try:
            sc = ss.get(Scan, scan_id)
            sc.stage = stage
            ss.commit()
        finally:
            ss.close()

    rpc: RpcClient | None = None
    findings: list[dict] = []
    tests_db: list[dict] = []
    tools_db: list[dict] = []
    meta: dict[str, Any] = {}
    slither_res: dict = {"status": "skipped", "error": "not run"}
    myth_res: dict = {"status": "skipped", "error": "not run"}
    echidna_res: dict = {"status": "skipped", "error": "not run"}
    ai_summary: dict | None = None

    try:
        depth = scan.depth or "standard"
        timeouts = config.DEPTH_TIMEOUTS.get(depth, config.DEPTH_TIMEOUTS["standard"])
        url = config.rpc_url(scan.chain, scan.rpc_url)
        rpc = RpcClient(url)

        # ---------------- STAGE 1: discovery --------------------------------
        set_stage("discovery")
        logf("discovery", f"chain={scan.chain} address={scan.address} depth={depth}")
        ctx = onchain.collect_context(rpc, scan.chain, scan.address, depth)
        meta_src = discovery.discover(rpc, scan.chain, scan.address, depth)
        logf("discovery", f"bytecode {ctx['code_size']} bytes, block {ctx['block_number']}",
             data={"code_size": ctx["code_size"], "block": ctx["block_number"],
                   "proxy": ctx["proxy"], "selectors": ctx["selectors"]})

        # merge proxy hints from explorer if EIP slots were empty
        hint = meta_src.get("proxy_hint") or {}
        if not ctx["proxy"]["is_proxy"] and (hint.get("implementations") or hint.get("proxy_type")):
            impls = hint.get("implementations") or []
            impl_addr = None
            if impls:
                impl_addr = impls[0].get("address") if isinstance(impls[0], dict) else str(impls[0])
            ctx["proxy"]["is_proxy"] = True
            ctx["proxy"]["proxy_type"] = hint.get("proxy_type") or "explorer-reported"
            ctx["proxy"]["implementation"] = (impl_addr or "").lower() or None
            logf("discovery", "proxy resolved from explorer metadata", data=ctx["proxy"])
            if ctx["proxy"]["implementation"]:
                ic = rpc.get_code(ctx["proxy"]["implementation"])
                ctx["implementation_code_size"] = (len(ic) - 2) // 2
                ctx["implementation_exists"] = bool(ic and ic != "0x")

        # source-level proxy hint (e.g. FiatTokenProxy is a zos proxy)
        if not ctx["proxy"].get("is_proxy") and files_hint(meta_src):
            ctx["proxy"]["is_proxy"] = True
            ctx["proxy"]["proxy_type"] = "proxy-like (source: delegatecall/proxy name)"

        files = meta_src.get("files") or []
        source_available = bool(files)
        if source_available:
            source_provider = meta_src.get("provider")
            ctx["source"] = files[0].get("content", "")
            ctx["source_files"] = files
        else:
            source_provider = meta_src.get("provider") or "none"
            ctx["source"] = ""
            ctx["source_files"] = []
            # if proxy implementation is verified, analyze implementation source too
            impl_src = meta_src.get("implementation_source") or {}
            if ctx["proxy"].get("is_proxy") and impl_src.get("verified") and impl_src.get("files"):
                files = impl_src["files"]
                ctx["source"] = files[0].get("content", "")
                ctx["source_files"] = files
                source_available = True
                source_provider = "blockscout-impl"

        ctx["functions"] = onchain.function_inventory(meta_src.get("abi"), ctx.get("source"), ctx["selectors"])
        ctx["dependencies"] = ctx.get("dependencies") or {"nodes": [], "edges": []}
        if ctx["proxy"].get("implementation") and not any(
                e.get("to") == ctx["proxy"]["implementation"] for e in ctx["dependencies"].get("edges", [])):
            impl = ctx["proxy"]["implementation"]
            if not any(n.get("id") == impl for n in ctx["dependencies"].get("nodes", [])):
                ctx["dependencies"]["nodes"].append({"id": impl, "label": "implementation",
                                                     "type": "implementation"})
            ctx["dependencies"]["edges"].append({"from": ctx["address"],
                                                 "to": impl, "label": "delegatecall"})
        meta = {
            "run_id": run_id, "chain": scan.chain, "address": scan.address, "depth": depth,
            "token": ctx["token"], "name": meta_src.get("name"), "is_verified": bool(meta_src.get("verified") and files),
            "source_provider": source_provider, "compiler_version": meta_src.get("compiler_version"),
            "proxy": ctx["proxy"], "pairs": ctx["pairs"], "liquidity_usd": ctx.get("liquidity_usd"),
            "selectors": ctx["selectors"], "functions": ctx["functions"], "dependencies": ctx["dependencies"],
            "block_number": ctx["block_number"], "code_size": ctx["code_size"],
            "is_stable": scan.address.lower() in config.CHAINS[scan.chain]["stables"],
            "written": None,
        }
        if ctx.get("source"):
            meta["source_lines"] = ctx["source"].count("\n") + 1
        logf("discovery", f"source: {source_provider}, verified={meta['is_verified']}, files={len(ctx['source_files'])}",
             data={"provider": source_provider, "files": [f["path"] for f in ctx["source_files"]][:15],
                   "pairs": [{"pool": p["pool"], "dex": p["dex"], "liq_usd": p.get("reserve_in_usd"),
                              "token_balance_raw": p.get("token_balance_raw"),
                              "reserve_token_raw": p.get("recorded_reserve_raw")} for p in ctx["pairs"]]})

        ss = SessionLocal()
        try:
            ss.add(Contract(
                scan_id=scan_id, address=scan.address, chain=scan.chain,
                name=ctx["token"].get("name") or meta_src.get("name"),
                symbol=ctx["token"].get("symbol"), decimals=ctx["token"].get("decimals"),
                total_supply=str(ctx["token"].get("total_supply")) if ctx["token"].get("total_supply") is not None else None,
                is_verified=meta["is_verified"], is_proxy=bool(ctx["proxy"].get("is_proxy")),
                proxy_type=ctx["proxy"].get("proxy_type"), implementation=ctx["proxy"].get("implementation"),
                source_available=source_available, source_files=ctx["source_files"],
                abi=meta_src.get("abi"), bytecode=ctx["code"][:200000], functions=ctx["functions"],
                dependencies=ctx["dependencies"], metadata_json=meta,
            ))
            ss.commit()
        finally:
            ss.close()

        # ---------------- liquidity floor gate ------------------------------
        # Only scan contracts whose own liquidity or any single pair pool is >= $10k.
        liq = ctx.get("liquidity_usd")
        max_pool = max([(p.get("reserve_in_usd") or 0) for p in (ctx.get("pairs") or [])] or [0])
        min_liq = config.MIN_LIQUIDITY_USD
        if min_liq > 0 and not ((liq or 0) >= min_liq or max_pool >= min_liq):
            summary = {
                "skipped": "low_liquidity", "liquidity_usd": liq, "max_pair_liquidity_usd": max_pool,
                "min_liquidity_usd": min_liq, "counts": {k: 0 for k in ("P0", "P1", "P2", "P3", "P4")},
                "total": 0, "confirmed": 0, "hypotheses": 0, "potential": 0, "informational": 0,
            }
            ss = SessionLocal()
            try:
                sc = ss.get(Scan, scan_id)
                sc.status = "skipped"; sc.stage = "skipped"; sc.error = None
                sc.finished_at = datetime.datetime.now(datetime.timezone.utc)
                sc.duration_ms = int((time.time() - t_start) * 1000)
                sc.summary = summary
                ss.commit()
            finally:
                ss.close()
            logf("skipped", f"liquidity ${(liq or 0):,.0f} below ${min_liq:,.0f} floor — scan skipped", data=summary)
            return

        # ---------------- STAGE 2: static (Slither + own modules) -----------
        set_stage("static")
        if source_available and files:
            sl_dir = run_dir / "slither"
            slither_res = slither_runner.run(sl_dir, files, timeout=timeouts["slither"])
            logf("static", f"slither {slither_res['status']} ({slither_res.get('duration_ms', 0)} ms) solc={slither_res.get('solc_note')}",
                 level="info" if slither_res["status"] == "ok" else "warn",
                 data={"status": slither_res["status"], "error": (slither_res.get("error") or "")[:400],
                       "detectors": len((slither_res.get("json") or {}).get("results", {}).get("detectors", []))})
            ctx["slither"] = {"json": slither_res.get("json"), "status": slither_res["status"]}
        else:
            slither_res = {"status": "skipped", "error": "source code unavailable (unverified contract); Slither requires Solidity source",
                           "duration_ms": 0, "json": None, "text": "", "command": ""}
            logf("static", "slither skipped: no verified source", level="warn")
            ctx["slither"] = {"json": None, "status": "skipped"}
        tools_db.append({"tool": "slither", "command": slither_res.get("command", ""), "status": slither_res["status"],
                         "duration_ms": slither_res.get("duration_ms"),
                         "output_path": str(run_dir / "slither" / "slither.log") if source_available else None,
                         "summary": {"detectors": len((slither_res.get("json") or {}).get("results", {}).get("detectors", [])),
                                     "solc": slither_res.get("solc_note")}})

        # Module A-E own analysis (uses slither results in Module E)
        findings = analysis.run_all(ctx)
        logf("static", f"analysis modules produced {len(findings)} raw findings",
             data={"module_errors": ctx.get("module_errors", {}),
                   "codes": sorted({f["code"] for f in findings})})

        # Complementary static tools: Semgrep (real) + optional Aderyn/Medusa.
        if source_available and files:
            sg = extra_static.run_semgrep(run_dir, files, timeout=timeouts["slither"])
            tools_db.append({"tool": "semgrep", "command": sg.get("command", ""), "status": sg["status"],
                             "duration_ms": sg.get("duration_ms"), "output_path": str(run_dir / "semgrep" / "semgrep.json"),
                             "summary": {"findings": sg.get("count", 0), "error": sg.get("error")}})
            seen = {(f["code"], tuple(f.get("lines") or [])) for f in findings}
            for hit in sg.get("findings") or []:
                code = hit["code"]
                lines = [hit["line"]] if hit.get("line") else []
                key = (code, tuple(lines))
                if key in seen:
                    continue
                seen.add(key)
                f = make_finding(code, confidence="medium", status="hypothesis" if code != "GEN-12" else "potential",
                                 module="extra_static", contract_address=scan.address, lines=lines,
                                 description=hit.get("message") or "Semgrep pattern match",
                                 evidence={"tool": "semgrep", "check_id": hit.get("check_id"), "line": hit.get("line")},
                                 references=["tool:semgrep"])
                findings.append(f)
            for name, runner in (("aderyn", extra_static.run_optional_aderyn), ("medusa", extra_static.run_optional_medusa)):
                r = runner(run_dir, files, timeout=timeouts["slither"])
                tools_db.append({"tool": name, "command": r.get("command", ""), "status": r["status"],
                                 "duration_ms": r.get("duration_ms"), "summary": {"findings": len(r.get("findings") or []),
                                                                                   "error": r.get("error")}})
            logf("static", f"complementary tools: semgrep={sg['status']} findings={sg.get('count', 0)}")
        else:
            for name in ("semgrep", "aderyn", "medusa"):
                tools_db.append({"tool": name, "status": "skipped", "summary": {"reason": "no verified source"}})

        # ---------------- STAGE 3: symbolic (Mythril) -----------------------
        set_stage("symbolic")
        if depth != "quick":
            my_dir = run_dir / "mythril"
            myth_res = mythril_runner.run(my_dir, ctx["code"], timeout=timeouts["mythril"])
            logf("symbolic", f"mythril {myth_res['status']} issues={len(myth_res.get('issues', []))} "
                             f"({myth_res.get('duration_ms', 0)} ms)",
                 level="info" if myth_res["status"] == "ok" else "warn",
                 data={"status": myth_res["status"], "error": (myth_res.get("error") or "")[:400]})
            myth_findings = mythril_runner.to_findings(myth_res.get("issues") or [], scan.address)
            # dedupe against existing (code,function)
            existing = {(f["code"], f.get("function_name")) for f in findings}
            for mf in myth_findings:
                if (mf["code"], mf.get("function_name")) not in existing:
                    mf["module"] = "E_general"
                    findings.append(mf)
            tools_db.append({"tool": "mythril", "command": myth_res.get("command", ""), "status": myth_res["status"],
                             "duration_ms": myth_res.get("duration_ms"),
                             "output_path": str(my_dir / "mythril_report.txt"),
                             "summary": {"issues": len(myth_res.get("issues") or [])}})
        else:
            myth_res = {"status": "skipped", "error": "quick depth skips mythril", "issues": [], "text": "", "duration_ms": 0}
            logf("symbolic", "mythril skipped (quick depth)")
            tools_db.append({"tool": "mythril", "status": "skipped", "summary": {}})

        # ---------------- STAGE 5: AI reasoning -----------------------------
        set_stage("ai")
        provider_name, ai_summary = ai.reason(ctx, findings)
        logf("ai", f"AI reasoning provider={provider_name}", data={"provider": provider_name})
        # attach ai invariants to meta
        meta["ai_invariants"] = ai_summary.get("invariants", [])

        # ---------------- STAGE 6: verification (Foundry + Echidna) ---------
        set_stage("verify")
        generated = foundry_gen.generate_tests(ctx, findings)
        forge_results: dict[str, bool] = {}
        if generated:
            fdir = run_dir / "foundry"
            foundry_gen.write_project(fdir, generated)
            fres = foundry_gen.run_forge(fdir, url, timeout=timeouts["forge"])
            logf("verify", f"forge {fres['status']} passed={fres.get('pass_count')} failed={fres.get('fail_count')}",
                 level="info" if fres["passed"] else "warn",
                 data={"status": fres["status"], "duration_ms": fres.get("duration_ms"),
                       "output_tail": (fres.get("output") or "")[-600:]})
            forge_results = _parse_forge_tests(fres.get("output") or "", generated)
            tools_db.append({"tool": "foundry", "command": fres.get("command", ""), "status": fres["status"],
                             "duration_ms": fres.get("duration_ms"),
                             "output_path": str(fdir / "test" / "Generated.t.sol"),
                             "summary": {"pass": fres.get("pass_count"), "fail": fres.get("fail_count")}})
            for t in generated:
                passed = forge_results.get(t["name"])
                status = "passed" if passed else ("failed" if passed is False else "error")
                tests_db.append({
                    "finding_code": t["finding_code"], "kind": t["kind"], "name": t["name"],
                    "file_path": str(fdir / "test" / "Generated.t.sol"), "source": t["source"],
                    "status": status, "passed": passed,
                    "output": (fres.get("output") or "")[-3000:], "duration_ms": fres.get("duration_ms"),
                })
                # Promotion rule: only executed evidence can confirm a hypothesis.
                for f in findings:
                    if f["code"] == "ECO-01" and t["finding_code"] == "ECO-01" and passed is False \
                            and "mints 0 shares" in (fres.get("output") or ""):
                        f["status"] = "confirmed"
                        f["confidence"] = "confirmed"
                        f["observed"] = (f.get("observed") or "") + " Fork test failed: shares rounded to zero."
        else:
            logf("verify", "no Foundry tests generated (no supported finding)")
            tools_db.append({"tool": "foundry", "status": "skipped", "summary": {"reason": "no supported finding"}})

        if depth in ("standard", "deep") and ctx.get("pairs"):
            e_dir = run_dir / "echidna"
            echidna_res = echidna_runner.run(e_dir, ctx, timeout=timeouts["echidna"], rpc=url)
            logf("verify", f"echidna {echidna_res['status']} ({echidna_res.get('duration_ms', 0)} ms)",
                 level="info" if echidna_res["status"] in ("passed", "skipped") else "warn",
                 data={"status": echidna_res["status"], "output_tail": (echidna_res.get("output") or "")[-500:]})
            tests_db.append({
                "finding_code": "TOK-01" if any(f["code"] == "TOK-01" for f in findings) else None,
                "kind": "echidna", "name": "CGInvariants", "file_path": str(e_dir / "Harness.sol"),
                "source": echidna_runner.generate(ctx) or "", "status": echidna_res["status"],
                "passed": echidna_res.get("passed"), "output": (echidna_res.get("output") or "")[-3000:],
                "duration_ms": echidna_res.get("duration_ms"),
            })
            tools_db.append({"tool": "echidna", "command": echidna_res.get("command", ""),
                             "status": echidna_res["status"], "duration_ms": echidna_res.get("duration_ms"),
                             "output_path": str(e_dir / "echidna.log"), "summary": {}})
        else:
            tools_db.append({"tool": "echidna", "status": "skipped", "summary": {}})

        # ---------------- Mission n2: multi-agent pass ------------------
        set_stage("agents")
        ctx["meta"] = meta
        agent_runs, attack_paths = agents.run_agents(ctx, findings, tests_db, tools_db)
        logf("agents", f"agents completed: {len(agent_runs)} runs, {len(attack_paths)} attack paths",
             data={"agents": [a["agent"] for a in agent_runs], "attack_paths": len(attack_paths)})

        # ---------------- persist findings + agents ----------------------
        findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), 0 if f["status"] == "confirmed" else 1, f["code"]))
        ss = SessionLocal()
        try:
            fmap: dict[str, int] = {}
            for f in findings:
                row = _save_finding(ss, scan_id, f)
                ss.flush()
                fmap[f"{f.get('code')}|{f.get('title')}|{f.get('function_name')}|{f.get('severity')}"] = row.id
            for a in agent_runs:
                ss.add(AgentRun(scan_id=scan_id, agent=a["agent"], role=a["role"], status=a["status"],
                                task=a["task"], summary=a["summary"], result_json=a.get("result_json"),
                                started_at=a.get("started_at"), finished_at=a.get("finished_at")))
            for ap in attack_paths:
                key = ap.pop("_finding_key", None)
                ss.add(AttackPath(scan_id=scan_id, finding_id=fmap.get(key), code=ap.get("code"),
                                  entrypoint=ap.get("entrypoint", ""), permissions=ap.get("permissions", ""),
                                  preconditions=ap.get("preconditions", ""), functions=ap.get("functions") or [],
                                  state_transitions=ap.get("state_transitions") or [],
                                  dependencies=ap.get("dependencies") or [], impact=ap.get("impact", ""),
                                  exploitability=ap.get("exploitability", "theoretical"),
                                  steps=ap.get("steps") or [], status=ap.get("status", "under_investigation")))
            for tr in tests_db:
                ss.add(TestRun(scan_id=scan_id, finding_code=tr.get("finding_code"), kind=tr.get("kind"),
                               file_path=tr.get("file_path"), source=tr.get("source"), status=tr.get("status"),
                               passed=tr.get("passed"), output=tr.get("output"), duration_ms=tr.get("duration_ms")))
            for td in tools_db:
                ss.add(ToolRun(scan_id=scan_id, tool=td["tool"], command=td.get("command", ""),
                               status=td.get("status", "ok"), duration_ms=td.get("duration_ms"),
                               output_path=td.get("output_path"), summary=td.get("summary") or {}))
            ss.commit()
        finally:
            ss.close()

        # ---------------- STAGE 7: reports --------------------------------
        set_stage("report")
        meta["written"] = reports._utc()
        sl_text = slither_runner.render_text(slither_res, meta.get("name") or (ctx["token"].get("symbol")),
                                             scan.address, scan.chain)
        my_text = mythril_runner.render_text(myth_res, scan.address, scan.chain)
        combined = reports.combined_text(run_id, scan.chain, scan.address, meta, findings, sl_text, my_text)
        json_obj = reports.json_report(run_id, scan.chain, scan.address, meta, findings,
                                       tests_db, tools_db, ai_summary, agent_runs, attack_paths)
        rdir = run_dir / "reports"
        rdir.mkdir(parents=True, exist_ok=True)
        paths = {
            "combined": rdir / "3in1_report.txt",
            "platform": rdir / "platform_report.txt",
            "slither": rdir / "slither_report.txt",
            "mythril": rdir / "mythril_report.txt",
            "json": rdir / "findings.json",
            "pdf": rdir / "audit_report.pdf",
        }
        paths["combined"].write_text(combined)
        paths["platform"].write_text(reports.platform_text(run_id, scan.chain, scan.address, meta, findings))
        paths["slither"].write_text(sl_text)
        paths["mythril"].write_text(my_text)
        paths["json"].write_text(json.dumps(json_obj, indent=2, default=str, ensure_ascii=False))
        try:
            reports.pdf_report(paths["pdf"], combined, json_obj)
            pdf_ok = True
        except Exception as e:
            pdf_ok = False
            logf("report", f"pdf failed: {e}", level="warn")
        # signed artifact manifest (HMAC-SHA256)
        try:
            signing.sign_scan_reports(scan_id, run_id, paths)
            paths["manifest"] = rdir / "signatures.json"
            paths["signatures"] = paths["manifest"]
        except Exception as e:
            logf("report", f"signing failed: {e}", level="warn")
        ss = SessionLocal()
        try:
            for fmt in (("txt" if False else "combined"), "platform", "slither", "mythril", "json", "pdf"):
                if paths[fmt].exists():
                    ss.add(Report(scan_id=scan_id, format=fmt, path=str(paths[fmt])))
            if paths.get("manifest") and paths["manifest"].exists():
                ss.add(Report(scan_id=scan_id, format="signatures", path=str(paths["manifest"])))
            ss.commit()
        finally:
            ss.close()

        counts = {s: sum(1 for f in findings if f["severity"] == s) for s in ("P0", "P1", "P2", "P3", "P4")}
        summary = {
            "counts": counts, "total": len(findings),
            "confirmed": sum(1 for f in findings if f["status"] == "confirmed"),
            "hypotheses": sum(1 for f in findings if f["status"] == "hypothesis"),
            "potential": sum(1 for f in findings if f["status"] == "potential"),
            "informational": sum(1 for f in findings if f["status"] == "info"),
            "tools": {t["tool"]: t["status"] for t in tools_db},
            "tests": {"generated": len(tests_db), "passed": sum(1 for t in tests_db if t["status"] == "passed"),
                      "failed": sum(1 for t in tests_db if t["status"] == "failed")},
            "report_pdf": pdf_ok, "ai_provider": provider_name,
            "pairs": len(ctx.get("pairs") or []),
            "liquidity_usd": ctx.get("liquidity_usd"),
            "agents": len(agent_runs), "attack_paths": len(attack_paths),
            "verified_independent": sum(1 for f in findings if f.get("verified_independent")),
            "lifecycle": {k: sum(1 for f in findings if f.get("lifecycle_status") == k)
                          for k in sorted({f.get("lifecycle_status") for f in findings})},
        }
        ss = SessionLocal()
        try:
            sc = ss.get(Scan, scan_id)
            sc.status = "done"; sc.stage = "done"; sc.finished_at = datetime.datetime.now(datetime.timezone.utc)
            sc.duration_ms = int((time.time() - t_start) * 1000); sc.summary = summary; sc.error = None
            ss.commit()
        finally:
            ss.close()
        logf("done", f"scan complete in {int((time.time() - t_start) * 1000)} ms", data=summary)
    except Exception as e:
        tb = traceback.format_exc()
        logf("error", f"scan failed: {e}", level="error", data={"traceback": tb[-2000:]})
        ss = SessionLocal()
        try:
            sc = ss.get(Scan, scan_id)
            sc.status = "failed"; sc.error = f"{e}"; sc.stage = "failed"
            sc.finished_at = datetime.datetime.now(datetime.timezone.utc)
            sc.duration_ms = int((time.time() - t_start) * 1000)
            ss.commit()
        finally:
            ss.close()
    finally:
        if rpc:
            rpc.close()
