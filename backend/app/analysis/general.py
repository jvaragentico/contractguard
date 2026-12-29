"""MODULE E — General smart-contract security (own checks + Slither integration)."""
from __future__ import annotations

import re

from ..discovery import all_lines, find_line
from ..rules import make_finding, SEVERITY_LABELS


SLITHER_CODE_MAP = [
    ("reentrancy", "GEN-01"),
    ("tx-origin", "GEN-10"),
    ("delegatecall", "GEN-04"),
    ("unprotected-upgrade", "GEN-08"),
    ("arbitrary-send", "GEN-02"),
    ("missing-zero-check", "GEN-02"),
    ("suicidal", "GEN-09"),
    ("locked-ether", "GEN-03"),
    ("unchecked-transfer", "GEN-03"),
    ("unchecked-lowlevel", "GEN-03"),
    ("unchecked-return", "GEN-03"),
    ("unchecked-send", "GEN-03"),
    ("divide-before-multiply", "GEN-11"),
    ("incorrect-equality", "GEN-11"),
    ("weak-prng", "GEN-11"),
    ("timestamp", "GEN-12"),
    ("uninitialized", "GEN-06"),
    ("shadowing", "GEN-14"),
]

IMPACT_TO_SEV = {"High": "P1", "Medium": "P2", "Low": "P3", "Informational": "P4"}
CONF_TO_CONF = {"High": "high", "Medium": "medium", "Low": "low"}


def _slither_code(check: str) -> str:
    for prefix, code in SLITHER_CODE_MAP:
        if check.startswith(prefix) or prefix in check:
            return code
    if check in ("pragma", "solc-version", "dead-code", "const-name-snakecase", "naming-convention",
                 "external-function", "too-many-digits", "documentation", "events-access", "events-emitting",
                 "calls-loop", "costly-loop", "reentrancy-no-eth", "boolean-equal", "var-in-huge-nested-loops"):
        return "GEN-14"
    return "GEN-14"


def slither_findings(ctx: dict) -> list[dict]:
    out: list[dict] = []
    sl = ctx.get("slither") or {}
    dets = (sl.get("json") or {}).get("results", {}).get("detectors", [])
    for d in dets:
        check = d.get("check", "")
        impact = d.get("impact", "Informational")
        sep = IMPACT_TO_SEV.get(impact, "P4")
        if check in ("pragma", "solc-version"):
            sep = "P4"
        code = _slither_code(check)
        if code == "GEN-14" and sep != "P4":
            sep = "P4"
        elems = d.get("elements") or []
        lines: list[int] = []
        func_name = None
        for e in elems:
            sm = e.get("source_mapping") or {}
            for ln in (sm.get("lines") or [])[:12]:
                lines.append(ln)
            if e.get("type") == "function" and not func_name:
                func_name = e.get("name")
        desc = (d.get("description") or "").strip()
        out.append(make_finding(
            code,
            title=f"Slither {check}: {desc.splitlines()[0][:110] if desc else code}",
            severity=sep,
            confidence=CONF_TO_CONF.get(d.get("confidence", "Medium"), "medium"),
            status="info" if sep == "P4" else "hypothesis",
            contract_address=ctx["address"], function_name=func_name, lines=sorted(set(lines))[:15],
            description=desc,
            evidence={"tool": "slither", "check": check, "impact": impact, "confidence": d.get("confidence"),
                      "element_names": [e.get("name") for e in elems][:6],
                      "element_types": [e.get("type") for e in elems][:6]},
            references=["tool:slither", f"slither:{check}"],
        ))
    return out


def analyze(ctx: dict) -> list[dict]:
    out: list[dict] = []
    src = ctx.get("source") or ""
    addr = ctx["address"]

    # Slither findings are always converted into the unified format
    sl = slither_findings(ctx)
    out.extend(sl)
    codes = {f["code"] for f in out}

    if not src:
        return out

    # --- GEN-05 ecrecover without replay protection -------------------------
    if "ecrecover" in src and "GEN-05" not in codes:
        low = src.lower()
        guarded = ("chainid" in low or "block.chainid" in low) and ("nonce" in low)
        if not guarded:
            lines = all_lines(src, "ecrecover", 4)
            out.append(make_finding(
                "GEN-05", confidence="medium", status="hypothesis", contract_address=addr,
                lines=lines, description="ecrecover used without visible chainid/nonce replay domain (EIP-712).",
                evidence={"source_lines": lines, "chainid": "chainid" in low, "nonce": "nonce" in low},
            ))

    # --- GEN-03 low-level call result ignored -------------------------------
    if (".call(" in src or ".call{" in src) and "GEN-03" not in codes:
        snippet_ok = bool(re.search(r"\(bool\s+\w+\s*,?\s*\)\s*=\s*[^;]*\.call", src)) or "success" in src
        if not snippet_ok:
            lines = sorted(set(all_lines(src, ".call(", 4) + all_lines(src, ".call{", 4)))
            out.append(make_finding(
                "GEN-03", confidence="low", status="potential", contract_address=addr,
                lines=lines[:8], description="Low-level .call( ) found without a checked return value nearby.",
                evidence={"source_lines": lines[:8]},
            ))

    # --- GEN-06 public initialize without guard ------------------------------
    if re.search(r"function\s+initialize\s*\(", src) and "initializer" not in src and "GEN-06" not in codes:
        ln = find_line(src, "function initialize")
        out.append(make_finding(
            "GEN-06", confidence="medium", status="hypothesis", contract_address=addr,
            function_name="initialize", lines=[ln] if ln else [],
            description="initialize() exists without an initializer modifier/flag; callable by anyone on a fresh proxy.",
            evidence={"line": ln},
        ))

    # --- GEN-04 delegatecall ------------------------------------------------
    if "delegatecall" in src and "GEN-04" not in codes:
        lines = all_lines(src, "delegatecall", 4)
        out.append(make_finding(
            "GEN-04", confidence="low", status="potential", contract_address=addr,
            lines=lines[:6], description="delegatecall present; validate target authorization and storage layout.",
            evidence={"source_lines": lines[:6]},
        ))

    # --- GEN-10 tx.origin ----------------------------------------------------
    if "tx.origin" in src:
        lines = all_lines(src, "tx.origin", 4)
        out.append(make_finding(
            "GEN-10", confidence="medium", status="potential", contract_address=addr,
            lines=lines[:6], description="tx.origin used in logic (authorization is phishable via intermediate contracts).",
            evidence={"source_lines": lines[:6]},
        ))

    # --- GEN-12 timestamp dependence ----------------------------------------
    if re.search(r"block\.timestamp\s*(==|<=|>=|<|>)", src) and "GEN-12" not in codes:
        lines = all_lines(src, "block.timestamp", 4)
        out.append(make_finding(
            "GEN-12", confidence="low", status="info", contract_address=addr,
            lines=lines[:6], description="Logic compares block.timestamp directly; block producers can nudge it.",
            evidence={"source_lines": lines[:6]},
        ))
    return out
