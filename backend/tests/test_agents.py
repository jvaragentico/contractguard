"""Mission n2 agent logic tests (deterministic; no network)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


def _finding(**kw):
    base = {
        "code": "TOK-01", "title": "Reflection accounting", "severity": "P0",
        "status": "confirmed", "confidence": "confirmed", "category": "token",
        "function_name": "balanceOf", "lines": [1], "description": "d", "why_matters": "w",
        "preconditions": "p", "tx_sequence": "1. call; 2. sync", "economic_impact": "i",
        "expected": "e", "observed": "o", "remediation": "fix", "evidence": {"pool": "0x1"},
        "references": [], "ai_notes": None,
    }
    base.update(kw)
    return base


def test_independent_verification_rejects_confirmed_without_evidence():
    from app.services import agents
    v, life, note = agents._independent_check(_finding(evidence={}), [])
    assert v is False and life == "False positive"
    assert "no evidence" in note.lower()


def test_independent_verification_accepts_evidence_backed_confirmed():
    from app.services import agents
    v, life, _ = agents._independent_check(_finding(status="confirmed", evidence={"pool": "0x1"}), [])
    assert v is True and life == "Independently verified"


def test_hypothesis_with_passing_test_is_reproduced_not_promoted():
    from app.services import agents
    v, life, _ = agents._independent_check(_finding(status="hypothesis"), [{"status": "passed"}])
    assert v is False and life == "Reproduced"


def test_run_agents_produces_seven_agents_and_attack_paths():
    from app.services import agents
    ctx = {"address": "0x" + "11" * 20, "chain": "ethereum", "proxy": {}, "pairs": [],
           "functions": [], "selectors": {}, "source_files": [], "meta": {}}
    findings = [_finding(evidence={"pool": "0x1"}), _finding(code="GEN-14", severity="P4", status="info", title="info", evidence={})]
    runs, paths = agents.run_agents(ctx, findings, [{"finding_code": "TOK-01", "status": "passed"}], [])
    assert [r["agent"] for r in runs] == ["researcher", "hunter", "attack_path", "repro", "verifier", "remediation", "intelligence"]
    assert all(r["status"] == "completed" for r in runs)
    assert len(paths) == 1 and paths[0]["code"] == "TOK-01"
    assert paths[0]["exploitability"] == "demonstrated"
    assert findings[0]["lifecycle_status"] == "Independently verified"
    assert findings[0]["verified_independent"] is True
    assert findings[0]["patch"] and findings[0]["regression_test"]
