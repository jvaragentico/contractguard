"""Report rendering: platform report, slither report, mythril report, 3-in-1, JSON, PDF."""
from __future__ import annotations

import datetime
import json
import textwrap
from pathlib import Path

from .. import config
from ..rules import RULES, SEVERITY_LABELS, SEVERITY_ORDER, STATUS_LABELS

W = 96
BAR = "=" * W


def _utc(dt: datetime.datetime | None = None) -> str:
    dt = dt or datetime.datetime.now(datetime.timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _wrap(text: str, indent: int = 3) -> str:
    out = []
    for para in str(text or "").split("\n"):
        if not para.strip():
            out.append("")
            continue
        out.extend(textwrap.wrap(para, width=W - indent, initial_indent=" " * indent, subsequent_indent=" " * indent))
    return "\n".join(out)


def _fmt_ev(k: str, v) -> str:
    if isinstance(v, bool):
        return f"{k} = {str(v)}"
    if isinstance(v, float):
        return f"{k} = {v}"
    if isinstance(v, (dict, list)):
        s = json.dumps(v, ensure_ascii=False)
        return f"{k} = {s}" if len(s) < 300 else f"{k} = {s[:297]}..."
    return f"{k} = {v}"


def liquidity_tier(meta: dict) -> int:
    if meta.get("pairs"):
        return 2
    if meta.get("is_stable"):
        return 1
    return 0


def platform_text(run_id: str, chain: str, address: str, meta: dict, findings: list[dict]) -> str:
    token = meta.get("token") or {}
    name = token.get("symbol") or meta.get("name") or "token"
    link = f"{config.CHAINS[chain]['explorer']}/address/{address}"
    liq = meta.get("liquidity_usd")
    liq_s = f"${liq:,.0f}" if isinstance(liq, (int, float)) else "n/a"
    tier = liquidity_tier(meta)
    lines: list[str] = []
    header_done = False
    groups = [s for s in ("P0", "P1", "P2", "P3", "P4") if any(f["severity"] == s for f in findings)]
    if not groups:
        lines += [
            "P0 — CRITICAL",
            BAR,
            f"run      : {run_id}",
            f"written  : {meta.get('written') or _utc()}",
            f"token    : {name}  {address}",
            f"chain    : {chain}",
            f"link     : {link}",
            "",
            "No findings.",
            "",
        ]
        return "\n".join(lines)

    idx = 0
    for sev in groups:
        group = [f for f in findings if f["severity"] == sev]
        label = SEVERITY_LABELS.get(sev, sev)
        if not header_done and sev == "P0":
            lines += [f"P{sev[1]} — {label}", BAR,
                      f"run      : {run_id}",
                      f"written  : {meta.get('written') or _utc()}",
                      f"token    : {name}  {address}",
                      f"chain    : {chain}",
                      f"link     : {link}", ""]
            header_done = True
        elif not header_done:
            lines += [BAR, f"run      : {run_id}", f"written  : {meta.get('written') or _utc()}",
                      f"token    : {name}  {address}", f"chain    : {chain}", f"link     : {link}", ""]
            header_done = True
        lines.append(f"{sev} — {label}  ({len(group)})")
        lines.append("")
        for f in group:
            idx += 1
            rule = RULES.get(f["code"], {})
            lines.append(f"{idx}) [{sev}] {label} — {f['title']}")
            lines.append("")
            lines.append(f"   chain        : {chain}")
            lines.append(f"   token        : {name}  {address}")
            lines.append(f"   liquidity    : {liq_s}   |   tier: {tier} (0 = lending reserve, 1 = oracle-priced, 2 = dex token)")
            lines.append(f"   rule         : {f['code']} — {rule.get('title', f['title'])} (catalog default {rule.get('severity', sev)})")
            conf = f["status"] if f["status"] == f["confidence"] else f"{f['status']} ({f['confidence']})"
            lines.append(f"   confidence   : {conf}")
            if f.get("function_name"):
                lines.append(f"   function     : {f['function_name']}")
            if f.get("target_address"):
                lines.append(f"   target       : {f['target_address']}")
            if f.get("lines"):
                lines.append(f"   lines        : {','.join(str(x) for x in f['lines'][:12])}")
            lines.append(_wrap(f.get("description") or ""))
            lines.append(_wrap("why it matters: " + (f.get("why_matters") or "")))
            lines.append(_wrap("fix: " + (f.get("remediation") or "")))
            if f.get("preconditions"):
                lines.append(_wrap("preconditions: " + f["preconditions"]))
            if f.get("tx_sequence"):
                lines.append(_wrap("sequence: " + f["tx_sequence"]))
            if f.get("expected") or f.get("observed"):
                lines.append(_wrap(f"expected: {f.get('expected', '') or 'n/a'} | observed: {f.get('observed', '') or 'n/a'}"))
            if f.get("lifecycle_status"):
                lines.append(_wrap(f"lifecycle: {f.get('lifecycle_status')} | verified_independent: {str(bool(f.get('verified_independent'))).lower()}"))
            if f.get("verification_result"):
                lines.append(_wrap("independent verification: " + f["verification_result"]))
            if f.get("patch"):
                lines.append(_wrap("patch: " + f["patch"]))
            if f.get("regression_test"):
                lines.append(_wrap("regression test: " + f["regression_test"]))
            if f.get("ai_notes"):
                lines.append(_wrap("ai note: " + f["ai_notes"]))
            ev = f.get("evidence") or {}
            if ev:
                lines.append("   evidence:")
                for k in ev:
                    lines.append("     " + _fmt_ev(k, ev[k]))
            lines.append("")
    return "\n".join(lines)


def combined_text(run_id: str, chain: str, address: str, meta: dict, findings: list[dict],
                  slither_text: str, mythril_text: str) -> str:
    counts = {}
    for s in ("P0", "P1", "P2", "P3", "P4"):
        counts[s] = sum(1 for f in findings if f["severity"] == s)
    st = {}
    for f in findings:
        st[f["status"]] = st.get(f["status"], 0) + 1
    delim = "\n" + "=" * W + "\n"
    out = [
        BAR,
        "CONTRACTGUARD — 3-IN-1 SECURITY REPORT  (platform + slither + mythril)",
        BAR,
        f"run      : {run_id}",
        f"written  : {_utc()}",
        f"contract : {meta.get('token', {}).get('symbol') or meta.get('name') or '?'}  {address}",
        f"chain    : {chain}   (chain_id {config.CHAINS[chain]['chain_id']})",
        f"explorer : {config.CHAINS[chain]['explorer']}/address/{address}",
        f"depth    : {meta.get('depth')}",
        "summary  : " + "  ".join(f"{s}={counts[s]}" for s in counts),
        "status   : " + "  ".join(f"{k}={v}" for k, v in sorted(st.items())),
        "",
        "NOTE: confirmed = backed by on-chain evidence or an executed fork test; hypotheses are static/AI",
        "      reasoning not yet reproduced. No exploit, test result or loss estimate is fabricated.",
        delim,
        "SECTION 1/3 — PLATFORM REPORT (ContractGuard)",
        BAR,
        platform_text(run_id, chain, address, meta, findings),
        delim,
        "SECTION 2/3 — " + slither_text.strip(),
        delim,
        "SECTION 3/3 — " + mythril_text.strip(),
        delim,
        "END OF 3-IN-1 REPORT",
    ]
    return "\n".join(out)


def json_report(run_id: str, chain: str, address: str, meta: dict, findings: list[dict],
                tests: list[dict], tools: list[dict], ai_summary: dict | None,
                agents: list[dict] | None = None, attack_paths: list[dict] | None = None) -> dict:
    return {
        "schema": "contractguard.report/v1",
        "run_id": run_id,
        "written": _utc(),
        "chain": chain,
        "address": address,
        "contract": {
            "name": meta.get("name"), "symbol": meta.get("token", {}).get("symbol"),
            "decimals": meta.get("token", {}).get("decimals"),
            "total_supply_raw": meta.get("token", {}).get("total_supply"),
            "is_verified": meta.get("is_verified"), "is_proxy": meta.get("proxy", {}).get("is_proxy"),
            "proxy_type": meta.get("proxy", {}).get("proxy_type"),
            "implementation": meta.get("proxy", {}).get("implementation"),
            "source_provider": meta.get("source_provider"),
            "compiler_version": meta.get("compiler_version"),
            "liquidity_usd": meta.get("liquidity_usd"),
            "pairs": [{k: p.get(k) for k in ("pool", "dex", "kind", "reserve_in_usd", "reserve_token_raw",
                                              "token_balance_raw")} for p in (meta.get("pairs") or [])],
        },
        "summary": {s: sum(1 for f in findings if f["severity"] == s) for s in ("P0", "P1", "P2", "P3", "P4")} | {
            "total": len(findings),
            "confirmed": sum(1 for f in findings if f["status"] == "confirmed"),
            "hypotheses": sum(1 for f in findings if f["status"] == "hypothesis"),
            "potential": sum(1 for f in findings if f["status"] == "potential"),
            "informational": sum(1 for f in findings if f["status"] == "info"),
        },
        "findings": findings,
        "tests": tests,
        "tools": tools,
        "ai": ai_summary or {},
        "agents": agents or [],
        "attack_paths": attack_paths or [],
        "sections": ["confirmed", "hypothesis", "potential", "info"],
    }


def pdf_report(path: Path, combined: str, report: dict) -> None:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.lib import colors
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Preformatted, Table, TableStyle

    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=styles["Heading1"], fontSize=16, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontSize=12, spaceBefore=10, spaceAfter=4)
    small = ParagraphStyle("small", parent=styles["BodyText"], fontSize=8, leading=10)
    mono = ParagraphStyle("mono", parent=styles["Code"], fontSize=6.6, leading=8)

    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm,
                            topMargin=14 * mm, bottomMargin=14 * mm, title=f"ContractGuard {report['run_id']}")
    story = [
        Paragraph("ContractGuard — Security Report", h1),
        Paragraph(f"Run {report['run_id']} · {report['written']} · {report['chain']} · {report['address']}", small),
        Spacer(1, 5 * mm),
    ]
    s = report["summary"]
    rows = [["Severity", "Count"]] + [[k, str(s[k])] for k in ("P0", "P1", "P2", "P3", "P4")] + \
           [["Confirmed", str(s["confirmed"])], ["Hypotheses", str(s["hypotheses"])], ["Total", str(s["total"])]]
    t = Table(rows, colWidths=[50 * mm, 30 * mm])
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                           ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                           ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                           ("FONTSIZE", (0, 0), (-1, -1), 8)]))
    story += [t, Spacer(1, 5 * mm), Paragraph("Executive summary", h2),
              Paragraph(combined_summary_sentence(report), small), Spacer(1, 4 * mm)]
    story.append(Paragraph("Findings", h2))
    for f in report["findings"]:
        story.append(Paragraph(f"[{f['severity']}] {f['title']} — {f['code']} ({f['status']}, confidence {f['confidence']})", styles["Heading3"]))
        meta_txt = f"Function: {f.get('function_name') or 'n/a'} · Lines: {f.get('lines') or 'n/a'} · Module: {f.get('module')}"
        story.append(Paragraph(meta_txt, small))
        for lbl, key in [("Root cause", "description"), ("Why it matters", "why_matters"),
                         ("Preconditions", "preconditions"), ("Transaction sequence", "tx_sequence"),
                         ("Economic impact", "economic_impact"), ("Remediation", "remediation")]:
            val = f.get(key)
            if val:
                story.append(Paragraph(f"<b>{lbl}:</b> {escape(str(val))}", small))
        if f.get("expected") or f.get("observed"):
            story.append(Paragraph(f"<b>Expected:</b> {escape(str(f.get('expected') or 'n/a'))} · "
                                   f"<b>Observed:</b> {escape(str(f.get('observed') or 'n/a'))}", small))
        ev = f.get("evidence") or {}
        if ev:
            ev_txt = "\n".join(_fmt_ev(k, v) for k, v in ev.items())
            story.append(Preformatted(ev_txt[:3500], mono))
        story.append(Spacer(1, 2 * mm))
    if report.get("tests"):
        story.append(Paragraph("Test Laboratory", h2))
        for tr in report["tests"]:
            story.append(Paragraph(f"{tr.get('kind')} · {tr.get('finding_code')} · {tr.get('status')} · {tr.get('name') or tr.get('file_path')}", small))
            if tr.get("output"):
                story.append(Preformatted(str(tr["output"])[:1200], mono))
    story.append(Spacer(1, 4 * mm))
    story.append(Paragraph("Appendix — combined tool output", h2))
    story.append(Preformatted(combined[:9000], mono))
    doc.build(story)


def escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def combined_summary_sentence(report: dict) -> str:
    s = report["summary"]
    c = report["contract"]
    sym = c.get("symbol") or c.get("name") or "contract"
    return (f"{sym} at {report['address']} on {report['chain']} was analyzed "
            f"{'(verified source)' if c.get('is_verified') else '(unverified bytecode)'}. "
            f"Confirmed findings: {s['confirmed']}; strongly supported hypotheses: {s['hypotheses']}; "
            f"potential risks: {s['potential']}; informational: {s['informational']}. "
            f"Severity mix: P0={s['P0']}, P1={s['P1']}, P2={s['P2']}, P3={s['P3']}, P4={s['P4']}. "
            "See the findings for source references, evidence and reproduction tests.")
