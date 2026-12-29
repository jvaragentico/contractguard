"""Slither integration: writes retrieved sources into an isolated worker dir and runs Slither."""
from __future__ import annotations

import json
import logging
import os
import re
import subprocess
from pathlib import Path

from .. import config
from . import sandbox

log = logging.getLogger("cg.slither")


def _safe_rel(path: str) -> str:
    p = (path or "contract.sol").replace("\\", "/").lstrip("/")
    p = re.sub(r"^\./", "", p)
    if ".." in p.split("/"):
        p = p.replace("..", "_")
    return p or "contract.sol"


def _select_solc(files: list[dict]) -> tuple[str | None, str | None]:
    """Return (solc_path, note). Native 0.8.33 for any 0.8.x source; qemu wrapper for legacy."""
    pragmas = []
    for f in files:
        for m in re.finditer(r"pragma\s+solidity\s+([^;]+);", f.get("content", "")):
            pragmas.append(m.group(1))
    text = " ".join(pragmas)
    if "0.8" in text or "0.7" in text or not text:
        # 0.8.33 compiles ^0.8.x and >=0.8.x sources; for 0.7 it may fail and we retry below.
        if "0.7" not in text and "0.6" not in text and "0.5" not in text:
            return config.NATIVE_SOLC, "native solc 0.8.33"
        if "0.8" in text:
            return config.NATIVE_SOLC, "native solc 0.8.33"
    # legacy: create qemu wrapper around solc-select artifact (x86_64 binary on aarch64 host)
    for ver in ("0.7.6", "0.6.12", "0.5.16"):
        art = config.SOLC_SELECT_ARTIFACTS / f"solc-{ver}" / f"solc-{ver}"
        if art.exists() and (ver.split(".")[1] in text or ver == "0.5.16"):
            wrapper = config.TOOLS_DIR / "solc" / f"wrap-{ver}.sh"
            wrapper.parent.mkdir(parents=True, exist_ok=True)
            wrapper.write_text(
                f"#!/bin/sh\nexec {config.QEMU_X86} -L /home/max/x86lab/rootfs {art} \"$@\"\n")
            wrapper.chmod(0o755)
            return str(wrapper), f"qemu wrapper solc {ver}"
    return config.NATIVE_SOLC, "native solc 0.8.33 (fallback)"


def write_sources(workdir: Path, files: list[dict]) -> tuple[Path, str]:
    main_rel = "contract.sol"
    for i, f in enumerate(files):
        rel = _safe_rel(f.get("path") or f"file{i}.sol")
        target = workdir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f.get("content") or "")
        if i == 0:
            main_rel = rel
    # convenience copy for simple imports
    return workdir / main_rel, main_rel


def run(workdir: Path, files: list[dict], timeout: int = 120) -> dict:
    """Run Slither. Returns {status, command, duration_ms, json, text, solc, error}."""
    import time
    workdir.mkdir(parents=True, exist_ok=True)
    main_path, main_rel = write_sources(workdir, files)
    solc, solc_note = _select_solc(files)
    out_json = workdir / "slither.json"
    if out_json.exists():
        out_json.unlink()
    cmd = [config.SLITHER_BIN, main_rel, "--solc", solc, "--json", str(out_json)]
    t0 = time.time()
    env = os.environ.copy()
    try:
        proc = sandbox.run(cmd, cwd=str(workdir), timeout=timeout, env=env)
        dur = int((time.time() - t0) * 1000)
        text = (proc.stdout or "") + (proc.stderr or "")
        (workdir / "slither.log").write_text(text)
        data = None
        if out_json.exists():
            try:
                data = json.loads(out_json.read_text())
            except Exception:
                data = None
        status = "ok" if data and data.get("success") else "failed"
        return {"status": status, "command": " ".join(cmd), "duration_ms": dur, "json": data,
                "text": text, "solc": solc, "solc_note": solc_note,
                "error": None if status == "ok" else (text[-800:] or "slither failed"),
                "main_rel": main_rel}
    except subprocess.TimeoutExpired:
        dur = int((time.time() - t0) * 1000)
        return {"status": "timeout", "command": " ".join(cmd), "duration_ms": dur, "json": None,
                "text": "", "solc": solc, "solc_note": solc_note, "error": f"slither timeout after {timeout}s",
                "main_rel": main_rel}
    except Exception as e:
        dur = int((time.time() - t0) * 1000)
        return {"status": "failed", "command": " ".join(cmd), "duration_ms": dur, "json": None,
                "text": "", "solc": solc, "solc_note": solc_note, "error": str(e), "main_rel": main_rel}


def render_text(result: dict, name: str | None, address: str, chain: str) -> str:
    """Slither-style report text (matches the ContractGuard slither report format)."""
    import datetime
    dt = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    secs = (result.get("duration_ms") or 0) / 1000
    counts = {"P0": 0, "P1": 0, "P2": 0, "P3": 0, "P4": 0}
    dets = []
    if result.get("json"):
        dets = result["json"].get("results", {}).get("detectors", [])
        imp = {"High": "P1", "Medium": "P2", "Low": "P3", "Informational": "P4"}
        for d in dets:
            sev = imp.get(d.get("impact"), "P4")
            if d.get("check") in ("pragma", "solc-version"):
                sev = "P4"
            counts[sev] += 1
    lines = [
        "SLITHER — STATIC ANALYSIS REPORT",
        "=" * 96,
        f"contract : {name or '?'}  {address}",
        f"chain    : {chain}",
        f"ran      : {dt}   ({secs:.1f}s)",
        "SEVERITY SUMMARY",
        "-" * 96,
        f"   P0  CRITICAL     {counts['P0']}",
        f"   P1  HIGH         {counts['P1']}",
        f"   P2  MEDIUM       {counts['P2']}",
        f"   P3  LOW          {counts['P3']}",
        f"   P4  INFO         {counts['P4']}",
        "   " + "-" * 40,
        f"   total              {sum(counts.values())}",
        "",
    ]
    if result.get("status") == "skipped":
        lines.append(result.get("error") or "Slither skipped: source code unavailable.")
    elif result.get("status") != "ok":
        lines.append("Slither did not complete: " + (result.get("error") or "unknown error"))
    elif not dets:
        lines.append("No detector fired on this contract (within slither's static scope).")
    else:
        for i, d in enumerate(dets, 1):
            elems = d.get("elements") or []
            loc = ""
            for e in elems:
                sm = e.get("source_mapping") or {}
                if sm.get("filename_relative"):
                    loc = f"{sm['filename_relative']}:{','.join(str(x) for x in (sm.get('lines') or [])[:2])}"
                    break
            lines.append(f"{i}) {d.get('check')}  [{d.get('impact')}/{d.get('confidence')}]  {loc}")
            for dl in (d.get("description") or "").strip().splitlines()[:6]:
                lines.append("   " + dl)
            lines.append("")
    lines.append("")
    lines.append("=" * 96)
    lines.append("End of slither report")
    return "\n".join(lines)
