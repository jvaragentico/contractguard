"""Unit tests for ContractGuard core (no network)."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import rules
from app.rpc import normalize_address, scan_selectors, selector
from app.services import reports, slither_runner, mythril_runner


def test_selector_known():
    assert selector("balanceOf(address)") == "0x70a08231"
    assert selector("totalSupply()") == "0x18160ddd"
    assert selector("getReserves()") == "0x0902f1ac"


def test_scan_selectors_finds_push4():
    # PUSH4 0x70a08231 (balanceOf) ; PUSH4 0x18160ddd (totalSupply)
    code = "0x" + "63" + "70a08231" + "63" + "18160ddd" + "00"
    sel = scan_selectors(code)
    assert "balanceOf" in sel.values()
    assert "totalSupply" in sel.values()


def test_normalize_address():
    assert normalize_address("0xF4D55360AA80EE4982E91C7B015FBD37DCCEFF35").startswith("0xf4d5")
    assert normalize_address("f4d55360aa80ee4982e91c7b015fbd37dcceff35").startswith("0xf4d5")


def test_rule_catalog_defaults():
    f = rules.make_finding("TOK-01", confidence="confirmed", status="confirmed")
    assert f["severity"] == "P0"
    assert f["category"] == "token"
    assert "tokenFromReflection" in f["remediation"]
    assert rules.make_finding("ORA-02")["severity"] == "P1"


def test_platform_report_matches_format():
    meta = {"token": {"symbol": "SKUUB", "decimals": 8, "total_supply": 10**18},
            "pairs": [{"pool": "0xabc"}], "liquidity_usd": 1.16,
            "name": "SKUUB", "written": "2026-12-17 15:30 UTC"}
    findings = [rules.make_finding(
        "TOK-01", title="Pair balance exceeds total supply (reflection rate broken)",
        severity="P0", confidence="confirmed", status="confirmed",
        contract_address="0xf4d55360aa80ee4982e91c7b015fbd37dcceff35",
        description="balanceOf(pair) = 2,882,553,512,260.7427 is larger than totalSupply = 10,000,000,000.0000.",
        evidence={"pool": "0x28f0c7b42740f7534cf984d027bfce7207d5e1bf", "total_supply_raw": 10**18})]
    txt = reports.platform_text("20261217-222821-c1", "polygon",
                                "0xf4d55360aa80ee4982e91c7b015fbd37dcceff35", meta, findings)
    assert "P0 — CRITICAL" in txt
    assert "run      : 20261217-222821-c1" in txt
    assert "liquidity    : $1   |   tier: 2" in txt
    assert "1) [P0] CRITICAL — Pair balance exceeds total supply (reflection rate broken)" in txt
    assert "rule         : TOK-01" in txt
    assert "confidence   : confirmed" in txt
    assert "token_balance_raw" not in txt  # not fabricated when absent


def test_combined_has_three_sections():
    meta = {"token": {"symbol": "T"}, "pairs": [], "depth": "standard"}
    txt = reports.combined_text("r1", "polygon", "0xabc", meta, [],
                                "SLITHER — STATIC ANALYSIS REPORT\nno findings",
                                "MYTHRIL — SYMBOLIC EXECUTION REPORT\nno issues")
    assert "CONTRACTGUARD — 3-IN-1 SECURITY REPORT" in txt
    assert "SECTION 1/3 — PLATFORM REPORT" in txt
    assert "SECTION 2/3 — SLITHER" in txt
    assert "SECTION 3/3 — MYTHRIL" in txt


def test_slither_text_render_summary():
    res = {"status": "ok", "duration_ms": 1800, "json": {"results": {"detectors": [
        {"check": "reentrancy-eth", "impact": "High", "confidence": "Medium",
         "description": "Reentrancy in Vault.withdraw", "elements": []}]}}}
    txt = slither_runner.render_text(res, "Vault", "0xabc", "eth")
    assert "SLITHER — STATIC ANALYSIS REPORT" in txt
    assert "P1  HIGH         1" in txt
    assert "reentrancy-eth" in txt
    assert "End of slither report" in txt


def test_slither_no_findings_text():
    res = {"status": "ok", "duration_ms": 100, "json": {"results": {"detectors": []}}}
    txt = slither_runner.render_text(res, "Token", "0xabc", "eth")
    assert "No detector fired on this contract" in txt


def test_mythril_parser_and_render():
    raw = """==== Exception State ====
SWC ID: 110
Severity: Medium
Contract: BeaconProxy
Function name: fallback
PC address: 0
An assertion violation was triggered.
--------------------
Initial State:
Account: [CREATOR], balance: 0x1, nonce:0, storage:{}
Transaction Sequence:
Caller: [CREATOR], calldata: 0000
"""
    issues = mythril_runner.parse_issues(raw)
    assert len(issues) == 1 and issues[0]["swc"] == 110
    f = mythril_runner.to_findings(issues, "0xabc")
    assert f[0]["code"] == "GEN-13" and f[0]["severity"] == "P2"
    txt = mythril_runner.render_text({"status": "ok", "text": raw, "issues": issues, "duration_ms": 50}, "0xabc", "eth")
    assert "MYTHRIL — SYMBOLIC EXECUTION REPORT" in txt
    assert "SWC ID: 110" in txt
