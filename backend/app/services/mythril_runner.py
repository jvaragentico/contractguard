"""Mythril symbolic execution integration (operates on deployed runtime bytecode)."""
from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from .. import config

SWC_TO_CODE = {
    101: ("GEN-11", "P2"), 102: ("GEN-11", "P2"), 103: ("GEN-11", "P2"),
    104: ("GEN-03", "P2"), 105: ("GEN-04", "P2"), 106: ("GEN-02", "P1"),
    107: ("GEN-01", "P1"), 110: ("GEN-13", "P2"), 112: ("GEN-11", "P2"),
    114: ("GEN-02", "P2"), 115: ("GEN-10", "P3"),
}


def run(workdir: Path, bytecode_hex: str, timeout: int = 60) -> dict:
    from ..rules import make_finding
    workdir.mkdir(parents=True, exist_ok=True)
    bc = bytecode_hex[2:] if bytecode_hex.startswith("0x") else bytecode_hex
    bc_file = workdir / "runtime.bin"
    bc_file.write_text(bc)
    cmd = [config.MYTH_BIN, "analyze", "-f", str(bc_file), "--bin-runtime", "-o", "text",
           "--execution-timeout", str(timeout)]
    t0 = time.time()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 30, cwd=str(workdir))
        dur = int((time.time() - t0) * 1000)
        text = (proc.stdout or "") + (proc.stderr or "")
        (workdir / "mythril.log").write_text(text)
        # strip pkg_resources warnings for the report section
        clean = "\n".join(l for l in text.splitlines() if "UserWarning" not in l and "import pkg_resources" not in l)
        (workdir / "mythril_report.txt").write_text(clean)
        issues = parse_issues(clean)
        status = "ok" if proc.returncode in (0, 1) and "SWC ID" in clean or "No issues found" in clean.lower() else (
            "ok" if proc.returncode == 0 else "failed")
        return {"status": status, "command": " ".join(cmd), "duration_ms": dur, "text": clean,
                "issues": issues, "error": None if status == "ok" else clean[-500:]}
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "command": " ".join(cmd), "duration_ms": int((time.time() - t0) * 1000),
                "text": "", "issues": [], "error": f"mythril timeout after {timeout}s"}
    except Exception as e:
        return {"status": "failed", "command": " ".join(cmd), "duration_ms": int((time.time() - t0) * 1000),
                "text": "", "issues": [], "error": str(e)}


def parse_issues(text: str) -> list[dict]:
    issues: list[dict] = []
    # each issue starts with "SWC ID: N"
    blocks = re.split(r"(?=SWC ID:)", text)
    for b in blocks:
        m = re.search(r"SWC ID:\s*(\d+)", b)
        if not m:
            continue
        swc = int(m.group(1))
        sev = re.search(r"Severity:\s*(\w+)", b)
        contract = re.search(r"Contract:\s*(.*)", b)
        func = re.search(r"Function name:\s*(.*)", b)
        pc = re.search(r"PC address:\s*(\d+)", b)
        desc_lines = []
        for line in b.splitlines():
            if line.startswith(("SWC ID", "Severity", "Contract:", "Function name", "PC address", "Estimated Gas")):
                continue
            if line.startswith("----") or line.startswith("Initial State") or line.startswith("Transaction Sequence"):
                break
            if line.strip():
                desc_lines.append(line.strip())
        issues.append({
            "swc": swc, "severity": sev.group(1) if sev else "Medium",
            "contract": contract.group(1).strip() if contract else "", "function": func.group(1).strip() if func else "",
            "pc": pc.group(1) if pc else "", "description": " ".join(desc_lines)[:600],
        })
    return issues


def to_findings(issues: list[dict], address: str) -> list[dict]:
    from ..rules import make_finding
    out = []
    seen = set()
    for it in issues:
        code, sev = SWC_TO_CODE.get(it["swc"], ("GEN-13", "P2"))
        key = (code, it.get("function"))
        if key in seen:
            continue
        seen.add(key)
        out.append(make_finding(
            code, title=f"Mythril SWC-{it['swc']}: {it['description'][:90]}",
            severity=sev, confidence="low", status="hypothesis",
            contract_address=address, function_name=it.get("function") or None,
            description=(f"Symbolic execution (Mythril) reports SWC-{it['swc']} at PC {it['pc']} "
                         f"in {it.get('function')}: {it['description']}"),
            evidence={"tool": "mythril", "swc_id": it["swc"], "severity": it["severity"],
                      "function": it.get("function"), "pc": it.get("pc")},
            references=["tool:mythril", f"swc:{it['swc']}"],
        ))
    return out


def render_text(result: dict, address: str, chain: str) -> str:
    lines = [
        "MYTHRIL — SYMBOLIC EXECUTION REPORT",
        "=" * 96,
        f"contract : {address}",
        f"chain    : {chain}",
        f"target   : deployed runtime bytecode (--bin-runtime)",
        f"status   : {result.get('status')}   ({((result.get('duration_ms') or 0) / 1000):.1f}s)",
        f"issues   : {len(result.get('issues') or [])}",
        "-" * 96,
        "",
    ]
    if result.get("status") == "skipped":
        lines.append(result.get("error") or "Mythril skipped.")
    elif result.get("text"):
        lines.append(result["text"].strip())
    elif result.get("error"):
        lines.append("Mythril did not complete: " + result["error"])
    lines += ["", "=" * 96, "End of mythril report"]
    return "\n".join(lines)
