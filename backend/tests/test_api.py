"""API smoke tests with an isolated temp database (no worker, no network)."""
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
_tmp = tempfile.mkdtemp(prefix="cg_test_")
os.environ["CG_DATA_DIR"] = _tmp
os.environ["CG_DATABASE_URL"] = f"sqlite:///{_tmp}/test.db"
os.environ["CG_INLINE_WORKER"] = "0"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402


def test_health_and_metadata():
    with TestClient(app) as c:
        r = c.get("/api/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
        assert "slither" in r.json()["tools"]
        nets = c.get("/api/networks").json()["networks"]
        assert {n["key"] for n in nets} >= {"ethereum", "polygon", "bsc", "base", "arbitrum", "optimism", "avalanche"}
        rules = c.get("/api/rules").json()["rules"]
        assert any(r["code"] == "TOK-01" for r in rules)


def test_create_scan_validation_and_queue():
    with TestClient(app) as c:
        r = c.post("/api/scans", json={"chain": "polygon", "address": "0x" + "11" * 20, "depth": "quick"})
        assert r.status_code == 201
        data = r.json()
        assert data["run_id"].startswith("20") and "-c" in data["run_id"]
        assert data["status"] == "queued"
        got = c.get(f"/api/scans/{data['run_id']}")
        assert got.status_code == 200
        assert got.json()["scan"]["address"] == "0x" + "11" * 20
        bad = c.post("/api/scans", json={"chain": "nope", "address": "0x" + "11" * 20})
        assert bad.status_code == 422
        stats = c.get("/api/stats").json()
        assert stats["total_scans"] == 1


def test_unknown_scan_404():
    with TestClient(app) as c:
        assert c.get("/api/scans/nope").status_code == 404
        assert c.get("/api/scans/nope/findings").status_code == 404


def test_watchlist_crud_and_scheduler():
    from app import config
    from app.models import SessionLocal, Watch
    from app.services import continuous

    with TestClient(app) as c:
        addr = "0x" + "22" * 20
        r = c.post("/api/watches", json={"chain": "ethereum", "address": addr, "depth": "quick", "interval_seconds": 60})
        assert r.status_code == 201
        w = r.json()
        assert w["address"] == addr and w["enabled"] is True
        lst = c.get("/api/watches").json()
        assert any(x["id"] == w["id"] for x in lst["watches"])
        p = c.patch(f"/api/watches/{w['id']}?enabled=false")
        assert p.status_code == 200 and p.json()["enabled"] is False
        # enable, then scheduler should enqueue a scan for a never-run watch
        c.patch(f"/api/watches/{w['id']}?enabled=true")
        with SessionLocal() as s:
            row = s.get(Watch, w["id"])
            row.last_scan_at = None
            s.commit()
            due = continuous.enqueue_due_watches(s)
            s.commit()
        assert due
        d = c.delete(f"/api/watches/{w['id']}")
        assert d.status_code == 200


def test_execution_config_and_empty_history():
    with TestClient(app) as c:
        cfg = c.get("/api/executions/config").json()
        assert cfg["executor_compiled"] is True or cfg["executor_contract"].endswith("AtomicFlashExecutor.sol")
        assert "ethereum" in cfg["aave_v3_pools"]
        assert c.get("/api/executions").json()["count"] >= 0
        assert c.get("/api/deployments").status_code == 200


def test_auth_open_mode_and_audit():
    with TestClient(app) as c:
        me = c.get("/api/auth/me").json()
        assert me["auth_configured"] is False and me["role"] == "open"
        assert c.get("/api/audit").status_code == 200


def test_repo_watch_crud_and_signed_manifest(tmp_path):
    from app.services import signing
    with TestClient(app) as c:
        r = c.post("/api/github/watches", json={"repo": "ethereum/solidity", "branch": "develop", "interval_seconds": 3600})
        assert r.status_code == 201
        wid = r.json()["id"]
        assert any(x["id"] == wid for x in c.get("/api/github/watches").json()["watches"])
        assert c.delete(f"/api/github/watches/{wid}").status_code == 200
    f = tmp_path / "a.txt"
    f.write_text("evidence")
    manifest = signing.sign_scan_reports(1, "run-test", {"combined": f})
    assert manifest["artifacts"]["combined"]["sha256"]
    assert signing.verify_manifest(manifest, tmp_path)["combined"]["ok"] is True
