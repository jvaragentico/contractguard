"""Complementary static tools: Semgrep (installed), optional Aderyn/Medusa."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

from .. import config

RULE_TO_CODE = {
    "cg-tx-origin": "GEN-10",
    "cg-delegatecall": "GEN-04",
    "cg-ecrecover": "GEN-05",
    "cg-unchecked-call": "GEN-03",
    "cg-timestamp": "GEN-12",
}


def _safe_rel(path: str) -> str:
    """Strip absolute paths / traversal so Sourcify source paths stay inside the run dir."""
    p = (path or "Contract.sol").replace("\\", "/").lstrip("/")
    p = p.replace("../", "").replace("..", "_")
    return p or "Contract.sol"


def _write_sources(run_dir: Path, files: list[dict]) -> Path:
    src = run_dir / "src"
    if src.exists():
        shutil.rmtree(src)
    src.mkdir(parents=True, exist_ok=True)
    for f in files:
        rel = _safe_rel(f.get("path") or "Contract.sol")
        p = src / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f.get("content") or "")
    return src


def run_semgrep(run_dir: Path, files: list[dict], timeout: int = 60) -> dict:
    out_dir = run_dir / "semgrep"
    out_dir.mkdir(parents=True, exist_ok=True)
    semgrep = config.SEMGREP_BIN
    if not Path(semgrep).exists():
        return {"tool": "semgrep", "status": "unavailable", "error": f"semgrep binary not found: {semgrep}",
                "findings": [], "duration_ms": 0, "command": ""}
    src = _write_sources(out_dir, files)
    rules = Path(__file__).resolve().parents[1] / "semgrep_rules.yml"
    cmd = [semgrep, "--json", "--quiet", "--config", str(rules), str(src)]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    raw = p.stdout.strip()
    try:
        obj = json.loads(raw) if raw else {}
    except Exception:
        obj = {"results": [], "errors": [raw[:500]]}
    findings = []
    for r in obj.get("results") or []:
        cid = str(r.get("check_id") or "")
        suffix = cid.split(".")[-1]
        code = RULE_TO_CODE.get(suffix)
        if not code:
            continue
        line = ((r.get("start") or {}).get("line"))
        findings.append({
            "code": code, "line": line, "path": r.get("path"),
            "message": ((r.get("extra") or {}).get("message") or ""),
            "severity": (r.get("extra") or {}).get("severity", "INFO"),
            "check_id": cid,
        })
    (out_dir / "semgrep.json").write_text(json.dumps(obj, indent=2))
    return {"tool": "semgrep", "status": "ok" if p.returncode in (0, 1) else "failed",
            "error": None if p.returncode in (0, 1) else (p.stderr or raw)[:500],
            "findings": findings, "duration_ms": 0, "command": " ".join(cmd), "count": len(findings)}


def run_optional_aderyn(run_dir: Path, files: list[dict], timeout: int = 60) -> dict:
    """Best-effort Aderyn adapter; reports unavailable if binary is not installed."""
    out_dir = run_dir / "aderyn"
    out_dir.mkdir(parents=True, exist_ok=True)
    aderyn = getattr(config, "ADERYN_BIN", "")
    if not aderyn or not Path(aderyn).exists():
        return {"tool": "aderyn", "status": "unavailable", "findings": [], "duration_ms": 0, "command": ""}
    src = _write_sources(out_dir, files)
    cmd = [aderyn, str(src), "--output", str(out_dir / "report.json")]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"tool": "aderyn", "status": "ok" if p.returncode == 0 else "failed",
                "error": None if p.returncode == 0 else (p.stderr or p.stdout)[:400],
                "findings": [], "duration_ms": 0, "command": " ".join(cmd)}
    except Exception as e:
        return {"tool": "aderyn", "status": "failed", "error": str(e)[:400], "findings": [], "duration_ms": 0, "command": " ".join(cmd)}


def run_optional_medusa(run_dir: Path, files: list[dict], timeout: int = 60) -> dict:
    """Best-effort Medusa adapter; reports unavailable if binary is not installed."""
    out_dir = run_dir / "medusa"
    out_dir.mkdir(parents=True, exist_ok=True)
    medusa = getattr(config, "MEDUSA_BIN", "")
    if not medusa or not Path(medusa).exists():
        return {"tool": "medusa", "status": "unavailable", "findings": [], "duration_ms": 0, "command": ""}
    _write_sources(out_dir, files)
    cmd = [medusa, "fuzz", "--compilation-target", str(out_dir / "src"), "--timeout", "5", "--test-limit", "200"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {"tool": "medusa", "status": "ok" if p.returncode == 0 else "failed",
                "error": None if p.returncode == 0 else (p.stderr or p.stdout)[:400],
                "findings": [], "duration_ms": 0, "command": " ".join(cmd)}
    except Exception as e:
        return {"tool": "medusa", "status": "failed", "error": str(e)[:400], "findings": [], "duration_ms": 0, "command": " ".join(cmd)}
