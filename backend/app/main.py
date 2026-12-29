"""FastAPI application: REST API for scans, findings, tests, reports."""
from __future__ import annotations

import datetime
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import __version__, cache, config, discovery, executor as execution, rules
from .models import AgentRun, AttackPath, AuditLog, Contract, Deployment, Execution, Finding, LogEvent, Report, RepoWatch, Scan, SessionLocal, TestRun, ToolRun, Watch, init_db
from .rpc import normalize_address
from .services import continuous, github_monitor, intelligence, pipeline, signing

app = FastAPI(title="ContractGuard API", version=__version__,
              description="Autonomous Web3 security & economic vulnerability intelligence platform (MVP)")

app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
)

# ---- rate limiting (in-memory, per client IP) ------------------------------
_RL_LOCK = threading.Lock()
_RL_HITS: dict[str, list[float]] = {}


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api"):
        ip = request.client.host if request.client else "unknown"
        now = time.time()
        with _RL_LOCK:
            hits = [t for t in _RL_HITS.get(ip, []) if now - t < 60]
            if len(hits) >= config.RATE_LIMIT_PER_MINUTE:
                return JSONResponse({"detail": "rate limit exceeded"}, status_code=429)
            hits.append(now)
            _RL_HITS[ip] = hits
    return await call_next(request)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ---- background worker (inline for local dev; production uses app.worker) ----
_worker_stop = threading.Event()
_scan_paused = threading.Event()


def _inline_loop():
    while not _worker_stop.is_set():
        if _scan_paused.is_set():
            _worker_stop.wait(1.0)
            continue
        s = SessionLocal()
        try:
            try:
                due = continuous.enqueue_due_watches(s)
                if due:
                    s.commit()
            except Exception:
                s.rollback()
            try:
                if s.execute(select(RepoWatch).where(RepoWatch.enabled.is_(True)).limit(1)).scalar_one_or_none():
                    github_monitor.check_due(s)
            except Exception:
                s.rollback()
            scan = s.execute(select(Scan).where(Scan.status == "queued").order_by(Scan.id).limit(1)).scalar_one_or_none()
            if scan:
                sid = scan.id
                s.close()
                pipeline.run_scan(sid)
                continue
            s.close()
        except Exception:
            s.close()
        _worker_stop.wait(1.0)


@app.on_event("startup")
def startup():
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    if config.INLINE_WORKER:
        t = threading.Thread(target=_inline_loop, daemon=True, name="cg-inline-worker")
        t.start()


@app.on_event("shutdown")
def shutdown():
    _worker_stop.set()


@app.post("/api/scan/stop")
def scan_stop():
    _scan_paused.set()
    return {"scanning": False}


@app.post("/api/scan/start")
def scan_start():
    _scan_paused.clear()
    return {"scanning": True}


# ---- schemas ----------------------------------------------------------------
class ScanCreate(BaseModel):
    chain: str
    address: str
    rpc_url: str | None = None
    depth: str = Field(default="standard", pattern="^(quick|standard|deep)$")

    @field_validator("chain")
    @classmethod
    def _chain(cls, v: str) -> str:
        return config.resolve_network(v)

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        return normalize_address(v)


class ScanCreated(BaseModel):
    scan_id: int
    run_id: str
    status: str


class WatchCreate(BaseModel):
    chain: str
    address: str
    depth: str = Field(default="quick", pattern="^(quick|standard|deep)$")
    interval_seconds: int = Field(default=300, ge=30, le=86400)

    @field_validator("chain")
    @classmethod
    def _chain(cls, v: str) -> str:
        return config.resolve_network(v)

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str) -> str:
        return normalize_address(v)


class ExecutionCreate(BaseModel):
    chain: str
    private_key: str | None = None
    mode: str = Field(default="direct", pattern="^(direct|atomic|batch|flash)$")
    target: str | None = None
    value_wei: int = 0
    data: str = "0x"
    finding_id: int | None = None
    executor_address: str | None = None
    rpc_url: str | None = None
    gas_limit: int | None = None
    # flash mode
    pool: str | None = None
    asset: str | None = None
    amount: int = 0
    targets: list[str] = []
    values: list[int] = []
    datas: list[str] = []
    profit_wei: int | None = None

    @field_validator("chain")
    @classmethod
    def _chain(cls, v: str) -> str:
        return config.resolve_network(v)

    @field_validator("target", "executor_address", "pool", "asset")
    @classmethod
    def _opt_addr(cls, v: str | None) -> str | None:
        return normalize_address(v) if v else v


class RepoWatchCreate(BaseModel):
    repo: str
    branch: str = "main"
    chain: str | None = None
    address: str | None = None
    interval_seconds: int = Field(default=300, ge=30, le=86400)

    @field_validator("chain")
    @classmethod
    def _chain(cls, v: str | None) -> str | None:
        return config.resolve_network(v) if v else v

    @field_validator("address")
    @classmethod
    def _addr(cls, v: str | None) -> str | None:
        return normalize_address(v) if v else v


class DeployCreate(BaseModel):
    chain: str
    private_key: str | None = None
    rpc_url: str | None = None

    @field_validator("chain")
    @classmethod
    def _chain(cls, v: str) -> str:
        return config.resolve_network(v)


def _scan_row(s: Scan, token: str | None = None) -> dict:
    return {
        "id": s.id, "run_id": s.run_id, "chain": s.chain, "address": s.address, "depth": s.depth,
        "token": token,
        "status": s.status, "stage": s.stage, "error": s.error, "summary": s.summary,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "finished_at": s.finished_at.isoformat() if s.finished_at else None,
        "duration_ms": s.duration_ms,
    }


def _finding_row(f: Finding, run_id: str | None = None, chain: str | None = None, token: str | None = None) -> dict:
    return {
        "id": f.id, "scan_id": f.scan_id, "run_id": run_id, "chain": chain, "token": token,
        "code": f.code, "severity": f.severity, "severity_label": rules.SEVERITY_LABELS.get(f.severity, f.severity),
        "confidence": f.confidence, "status": f.status,
        "status_label": rules.STATUS_LABELS.get(f.status, f.status), "category": f.category,
        "title": f.title, "module": f.module, "contract_address": f.contract_address,
        "target_address": f.target_address,
        "function_name": f.function_name, "lines": f.lines or [], "description": f.description,
        "why_matters": f.why_matters, "preconditions": f.preconditions, "tx_sequence": f.tx_sequence,
        "economic_impact": f.economic_impact, "expected": f.expected, "observed": f.observed,
        "remediation": f.remediation, "evidence": f.evidence or {}, "references": f.references or [],
        "ai_notes": f.ai_notes,
        "lifecycle_status": getattr(f, "lifecycle_status", None),
        "verification_result": getattr(f, "verification_result", None),
        "verified_independent": bool(getattr(f, "verified_independent", False)),
        "patch": getattr(f, "patch", None), "regression_test": getattr(f, "regression_test", None),
    }


def _token_map(db: Session, scan_ids: list[int]) -> dict[int, str | None]:
    ids = {i for i in scan_ids if i is not None}
    if not ids:
        return {}
    rows = db.execute(select(Contract.scan_id, Contract.symbol, Contract.name)
                      .where(Contract.scan_id.in_(ids))).all()
    return {sid: (sym or name) for sid, sym, name in rows}


def _test_row(t: TestRun) -> dict:
    return {"id": t.id, "scan_id": t.scan_id, "name": f"{t.kind}:{t.finding_code or 'invariant'}",
            "finding_code": t.finding_code, "kind": t.kind,
            "file_path": t.file_path, "source": t.source, "status": t.status, "passed": t.passed,
            "output": t.output, "duration_ms": t.duration_ms,
            "created_at": t.created_at.isoformat() if t.created_at else None}


def _watch_row(w: Watch) -> dict:
    return {
        "id": w.id, "chain": w.chain, "address": w.address, "depth": w.depth,
        "interval_seconds": w.interval_seconds, "enabled": w.enabled,
        "last_scan_at": w.last_scan_at.isoformat() if w.last_scan_at else None,
        "last_run_id": w.last_run_id,
        "created_at": w.created_at.isoformat() if w.created_at else None,
    }


def _execution_row(e: Execution) -> dict:
    return {
        "id": e.id, "chain": e.chain, "mode": e.mode, "sender": e.sender,
        "target": e.target, "value_wei": e.value_wei, "data": e.data,
        "finding_id": e.finding_id, "executor_address": e.executor_address,
        "tx_hash": e.tx_hash, "status": e.status, "block_number": e.block_number,
        "gas_used": e.gas_used, "profit_wei": e.profit_wei,
        "result": e.result_json or {}, "error": e.error,
        "created_at": e.created_at.isoformat() if e.created_at else None,
        "explorer_url": (config.CHAINS.get(e.chain, {}).get("explorer", "") + "/tx/" + e.tx_hash) if e.tx_hash else None,
    }


def _deployment_row(d: Deployment) -> dict:
    return {
        "id": d.id, "chain": d.chain, "name": d.name, "address": d.address,
        "tx_hash": d.tx_hash, "sender": d.sender,
        "created_at": d.created_at.isoformat() if d.created_at else None,
        "explorer_url": (config.CHAINS.get(d.chain, {}).get("explorer", "") + "/address/" + d.address),
    }


def _request_key(body) -> str:
    key = body.private_key or os.environ.get("CG_PRIVATE_KEY", "")
    return execution.normalize_key(key)


def _agent_row(a: AgentRun) -> dict:
    return {"id": a.id, "scan_id": a.scan_id, "agent": a.agent, "role": a.role, "status": a.status,
            "task": a.task, "summary": a.summary, "result": a.result_json or {},
            "started_at": a.started_at.isoformat() if a.started_at else None,
            "finished_at": a.finished_at.isoformat() if a.finished_at else None}


def _attack_row(a: AttackPath, run_id: str | None = None, chain: str | None = None) -> dict:
    return {"id": a.id, "scan_id": a.scan_id, "run_id": run_id, "chain": chain, "finding_id": a.finding_id,
            "code": a.code, "entrypoint": a.entrypoint, "permissions": a.permissions,
            "preconditions": a.preconditions, "functions": a.functions or [],
            "state_transitions": a.state_transitions or [], "dependencies": a.dependencies or [],
            "impact": a.impact, "exploitability": a.exploitability, "steps": a.steps or [],
            "status": a.status, "created_at": a.created_at.isoformat() if a.created_at else None}


def _require_scan(db: Session, run_id: str) -> Scan:
    scan = db.execute(select(Scan).where(Scan.run_id == run_id)).scalar_one_or_none()
    if not scan:
        raise HTTPException(404, f"scan {run_id} not found")
    return scan


def _check_api_key(x_api_key: str | None):
    if config.API_KEY and x_api_key != config.API_KEY:
        raise HTTPException(401, "invalid API key")


_ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def _auth_configured() -> bool:
    return bool(config.ADMIN_KEY or config.ANALYST_KEY or config.VIEWER_KEY or config.API_KEY)


def _role_from_key(key: str | None) -> tuple[str | None, str]:
    if not key:
        return None, "open"
    if config.ADMIN_KEY and key == config.ADMIN_KEY:
        return key[-6:], "admin"
    if config.API_KEY and key == config.API_KEY:
        return key[-6:], "admin"
    if config.ANALYST_KEY and key == config.ANALYST_KEY:
        return key[-6:], "analyst"
    if config.VIEWER_KEY and key == config.VIEWER_KEY:
        return key[-6:], "viewer"
    return None, "open"


def _required_role(method: str, path: str) -> str:
    if method in ("GET", "HEAD", "OPTIONS"):
        return "viewer"
    if path.startswith("/api/executions") or path.startswith("/api/watches"):
        return "analyst" if path.startswith("/api/watches") else "admin"
    if path.startswith("/api/scans"):
        return "analyst"
    return "admin"


@app.middleware("http")
async def rbac_and_audit(request: Request, call_next):
    role = "open"
    actor = None
    if request.url.path.startswith("/api") and request.url.path not in ("/api/health", "/api/auth/me"):
        key = request.headers.get("x-api-key")
        if _auth_configured():
            actor, role = _role_from_key(key)
            if role == "open":
                return JSONResponse({"detail": "invalid or missing API key"}, status_code=401)
            need = _required_role(request.method, request.url.path)
            if _ROLE_RANK[role] < _ROLE_RANK[need]:
                return JSONResponse({"detail": f"role {role} cannot {request.method} {request.url.path} (need {need})"}, status_code=403)
        else:
            actor, role = "anonymous", "open"
    response = await call_next(request)
    if request.url.path.startswith("/api") and request.method in ("POST", "PUT", "PATCH", "DELETE") and request.url.path not in ("/api/health",):
        try:
            s = SessionLocal()
            s.add(AuditLog(actor=actor, role=role, method=request.method, path=request.url.path,
                           status_code=response.status_code,
                           detail={"query": str(request.url.query)[:500]}))
            s.commit()
            s.close()
        except Exception:
            pass
    return response


@app.get("/api/auth/me")
def auth_me(request: Request):
    if not _auth_configured():
        return {"role": "open", "auth_configured": False}
    actor, role = _role_from_key(request.headers.get("x-api-key"))
    if role == "open":
        raise HTTPException(401, "invalid or missing API key")
    return {"role": role, "actor": actor, "auth_configured": True}


# ---- GitHub repository monitoring ------------------------------------------
def _repo_row(w: RepoWatch) -> dict:
    return {"id": w.id, "repo": w.repo, "branch": w.branch, "chain": w.chain, "address": w.address,
            "interval_seconds": w.interval_seconds, "enabled": w.enabled, "last_sha": w.last_sha,
            "last_checked_at": w.last_checked_at.isoformat() if w.last_checked_at else None,
            "last_scan_run_id": w.last_scan_run_id, "last_error": w.last_error,
            "created_at": w.created_at.isoformat() if w.created_at else None}


@app.get("/api/github/watches")
def list_repo_watches(db: Session = Depends(get_db)):
    rows = db.execute(select(RepoWatch).order_by(RepoWatch.id.desc())).scalars().all()
    return {"watches": [_repo_row(w) for w in rows], "count": len(rows)}


@app.post("/api/github/watches", status_code=201)
def create_repo_watch(body: RepoWatchCreate, db: Session = Depends(get_db)):
    w = RepoWatch(repo=body.repo.strip(), branch=body.branch.strip() or "main", chain=body.chain,
                  address=body.address, interval_seconds=body.interval_seconds, enabled=True)
    db.add(w); db.commit(); db.refresh(w)
    return _repo_row(w)


@app.delete("/api/github/watches/{watch_id}")
def delete_repo_watch(watch_id: int, db: Session = Depends(get_db)):
    w = db.get(RepoWatch, watch_id)
    if not w:
        raise HTTPException(404, "repo watch not found")
    db.delete(w); db.commit()
    return {"deleted": watch_id}


@app.post("/api/github/watches/{watch_id}/check")
def check_repo_watch(watch_id: int, db: Session = Depends(get_db)):
    w = db.get(RepoWatch, watch_id)
    if not w:
        raise HTTPException(404, "repo watch not found")
    return github_monitor.check_watch(db, w)


@app.post("/api/github/check-all")
def check_repo_watches(db: Session = Depends(get_db)):
    rows = db.execute(select(RepoWatch).where(RepoWatch.enabled.is_(True))).scalars().all()
    return {"results": [github_monitor.check_watch(db, w) for w in rows]}


@app.get("/api/intelligence")
def get_intelligence():
    return intelligence.load_kb()


@app.post("/api/intelligence/refresh")
def refresh_intelligence(limit: int = Query(5, ge=1, le=20)):
    return intelligence.refresh_kb(limit=limit)


@app.get("/api/audit")
def audit_logs(limit: int = Query(100, ge=1, le=1000), db: Session = Depends(get_db)):
    rows = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).scalars().all()
    return {"audit": [{"id": a.id, "ts": a.ts.isoformat() if a.ts else None, "actor": a.actor,
                       "role": a.role, "method": a.method, "path": a.path, "status": a.status_code,
                       "detail": a.detail or {}} for a in rows], "count": len(rows)}


# ---- endpoints ---------------------------------------------------------------
@app.get("/api/cache/health")
def cache_health():
    return cache.health()


@app.get("/api/health")
def health():
    tools = {
        "slither": Path(config.SLITHER_BIN).exists(),
        "mythril": Path(config.MYTH_BIN).exists(),
        "echidna": Path(config.ECHIDNA_BIN).exists(),
        "forge": Path(config.FORGE_BIN).exists(),
        "solc": Path(config.NATIVE_SOLC).exists(),
        "cast": Path(config.CAST_BIN).exists(),
        "executor_contract": (config.ROOT / "contracts" / "AtomicFlashExecutor.sol").exists(),
        "semgrep": Path(config.SEMGREP_BIN).exists(),
        "aderyn": bool(config.ADERYN_BIN and Path(config.ADERYN_BIN).exists()),
        "medusa": bool(config.MEDUSA_BIN and Path(config.MEDUSA_BIN).exists()),
    }
    return {"status": "ok", "version": __version__, "tools": tools, "ai": os.environ.get("CG_AI_MODEL") or "heuristic", "scanning": not _scan_paused.is_set()}


@app.get("/api/networks")
def networks():
    return {"networks": [{"key": k, "chain_id": v["chain_id"], "explorer": v["explorer"],
                          "rpc_configured": bool(config.rpc_url(k))} for k, v in config.CHAINS.items()]}


@app.post("/api/scans", response_model=ScanCreated, status_code=201)
def create_scan(body: ScanCreate, db: Session = Depends(get_db), x_api_key: str | None = Header(default=None)):
    _check_api_key(x_api_key)
    recent = db.execute(select(func.count(Scan.id)).where(
        Scan.created_at >= datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=1))).scalar() or 0
    if recent >= config.MAX_SCANS_PER_MINUTE:
        raise HTTPException(429, f"scan rate limit: {config.MAX_SCANS_PER_MINUTE}/min")
    scan = Scan(chain=body.chain, address=body.address, depth=body.depth, rpc_url=body.rpc_url,
                status="queued", run_id="pending")
    db.add(scan)
    db.flush()
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    scan.run_id = f"{ts}-c{scan.id}"
    db.commit()
    db.refresh(scan)
    return ScanCreated(scan_id=scan.id, run_id=scan.run_id, status=scan.status)


@app.get("/api/scans")
def list_scans(limit: int = Query(50, ge=1, le=500), status: str | None = None, db: Session = Depends(get_db)):
    q = select(Scan)
    if status:
        q = q.where(Scan.status == status)
    rows = db.execute(q.order_by(Scan.id.desc()).limit(limit)).scalars().all()
    tok = _token_map(db, [s.id for s in rows])
    return {"scans": [_scan_row(s, tok.get(s.id)) for s in rows], "count": len(rows)}


@app.get("/api/scans/{run_id}")
def get_scan(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    c = db.execute(select(Contract).where(Contract.scan_id == scan.id).order_by(Contract.id.desc()).limit(1)).scalar_one_or_none()
    return {"scan": _scan_row(scan, (c.symbol or c.name) if c else None), "contract": {
        "name": c.name if c else None, "symbol": c.symbol if c else None,
        "decimals": c.decimals if c else None, "is_verified": c.is_verified if c else False,
        "is_proxy": c.is_proxy if c else False, "proxy_type": c.proxy_type if c else None,
        "implementation": c.implementation if c else None,
        "source_available": c.source_available if c else False,
    } if c else None}


@app.get("/api/scans/{run_id}/contract")
def get_contract(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    c = db.execute(select(Contract).where(Contract.scan_id == scan.id).order_by(Contract.id.desc()).limit(1)).scalar_one_or_none()
    if not c:
        raise HTTPException(404, "contract not indexed yet")
    meta = c.metadata_json or {}
    return {
        "address": c.address, "chain": c.chain, "name": c.name, "symbol": c.symbol,
        "decimals": c.decimals, "total_supply_raw": c.total_supply,
        "is_verified": c.is_verified, "source_available": c.source_available,
        "source_provider": meta.get("source_provider"), "compiler_version": meta.get("compiler_version"),
        "is_proxy": c.is_proxy, "proxy_type": c.proxy_type, "implementation": c.implementation,
        "proxy": meta.get("proxy"), "functions": c.functions or [], "dependencies": c.dependencies or {},
        "pairs": meta.get("pairs") or [], "liquidity_usd": meta.get("liquidity_usd"),
        "selectors": meta.get("selectors") or {}, "source_files": c.source_files or [],
        "ai_invariants": meta.get("ai_invariants") or [], "block_number": meta.get("block_number"),
        "bytecode_size": meta.get("code_size"),
    }


@app.get("/api/scans/{run_id}/findings")
def get_findings(run_id: str, severity: str | None = None, status: str | None = None,
                 db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    q = select(Finding).where(Finding.scan_id == scan.id)
    if severity:
        q = q.where(Finding.severity == severity)
    if status:
        q = q.where(Finding.status == status)
    rows = db.execute(q).scalars().all()
    rows.sort(key=lambda f: (rules.SEVERITY_ORDER.get(f.severity, 9), 0 if f.status == "confirmed" else 1, f.id))
    tok = _token_map(db, [f.scan_id for f in rows])
    return {"findings": [_finding_row(f, scan.run_id, scan.chain, tok.get(f.scan_id)) for f in rows], "count": len(rows)}


@app.get("/api/scans/{run_id}/tests")
def get_tests(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    rows = db.execute(select(TestRun).where(TestRun.scan_id == scan.id).order_by(TestRun.id)).scalars().all()
    return {"tests": [_test_row(t) for t in rows], "count": len(rows)}


@app.get("/api/scans/{run_id}/tools")
def get_scans_tools(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    rows = db.execute(select(ToolRun).where(ToolRun.scan_id == scan.id).order_by(ToolRun.id)).scalars().all()
    return {"tools": [{"tool": t.tool, "status": t.status, "duration_ms": t.duration_ms,
                       "command": t.command, "summary": t.summary} for t in rows]}


@app.get("/api/scans/{run_id}/logs")
def get_logs(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    rows = db.execute(select(LogEvent).where(LogEvent.scan_id == scan.id).order_by(LogEvent.id)).scalars().all()
    return {"logs": [{"ts": l.ts.isoformat() if l.ts else None, "level": l.level, "stage": l.stage,
                      "message": l.message, "data": l.data} for l in rows]}


@app.get("/api/scans/{run_id}/reports")
def get_reports(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    rows = db.execute(select(Report).where(Report.scan_id == scan.id).order_by(Report.id)).scalars().all()
    return {"reports": [{"format": r.format, "url": f"/api/scans/{run_id}/report?format={r.format}",
                         "exists": Path(r.path).exists(), "created_at": r.created_at.isoformat() if r.created_at else None}
                        for r in rows]}


@app.get("/api/scans/{run_id}/report")
def download_report(run_id: str, format: str = Query("pdf"), db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    rows = db.execute(select(Report).where(Report.scan_id == scan.id)).scalars().all()
    match = [r for r in rows if r.format == format]
    if not match:
        if format == "txt" or format == "combined":
            match = [r for r in rows if r.format == "combined"]
        if not match:
            raise HTTPException(404, f"report format {format} not available")
    r = match[0]
    p = Path(r.path)
    if not p.exists():
        raise HTTPException(404, "report file missing")
    media = {"pdf": "application/pdf", "json": "application/json"}.get(format, "text/plain; charset=utf-8")
    return FileResponse(str(p), media_type=media, filename=f"contractguard_{run_id}_{format}{p.suffix}")


@app.get("/api/findings")
def all_findings(severity: str | None = None, status: str | None = None, chain: str | None = None,
                 limit: int = Query(100, ge=1, le=1000), db: Session = Depends(get_db)):
    q = select(Finding, Scan).join(Scan, Finding.scan_id == Scan.id)
    if severity:
        q = q.where(Finding.severity == severity)
    if status:
        q = q.where(Finding.status == status)
    if chain:
        q = q.where(Scan.chain == chain)
    rows = db.execute(q.order_by(Finding.id.desc()).limit(limit)).all()
    tok = _token_map(db, [f.scan_id for f, _s in rows])
    out = [_finding_row(f, s.run_id, s.chain, tok.get(f.scan_id)) for f, s in rows]
    out.sort(key=lambda f: (rules.SEVERITY_ORDER.get(f["severity"], 9), -f["id"]))
    return {"findings": out, "count": len(out)}


@app.get("/api/tests")
def all_tests(limit: int = Query(100, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.execute(select(TestRun, Scan).join(Scan, TestRun.scan_id == Scan.id)
                      .order_by(TestRun.id.desc()).limit(limit)).all()
    return {"tests": [{**_test_row(t), "run_id": s.run_id, "chain": s.chain} for t, s in rows]}


@app.get("/api/stats")
def stats(db: Session = Depends(get_db)):
    scans = db.execute(select(Scan)).scalars().all()
    sev_rows = db.execute(select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)).all()
    sev = {s: c for s, c in sev_rows}
    chains: dict[str, int] = {}
    for s in scans:
        chains[s.chain] = chains.get(s.chain, 0) + 1
    recent = db.execute(select(Scan).where(Scan.status != "queued").order_by(Scan.id.desc()).limit(10)).scalars().all()
    rec_scan_tok = _token_map(db, [s.id for s in recent])
    rec_f = db.execute(select(Finding, Scan.run_id).join(Scan, Finding.scan_id == Scan.id).order_by(Finding.id.desc()).limit(12)).all()
    rec_tok = _token_map(db, [f.scan_id for f, _ in rec_f])
    activity: dict[str, int] = {}
    for s in scans:
        d = s.created_at.strftime("%Y-%m-%d") if s.created_at else "?"
        activity[d] = activity.get(d, 0) + 1
    tests = db.execute(select(TestRun)).scalars().all()
    return {
        "total_scans": len(scans),
        "done_scans": sum(1 for s in scans if s.status == "done"),
        "scanning": not _scan_paused.is_set(),
        "queued": sum(1 for s in scans if s.status == "queued"),
        "live_feeds": len({f for c in config.CHAINS.values() for f, _ in c.get("feeds", {}).values()}),
        "total_findings": sum(sev.values()),
        "confirmed": db.execute(select(func.count(Finding.id)).where(Finding.status == "confirmed")).scalar() or 0,
        "verified_independent": db.execute(select(func.count(Finding.id)).where(Finding.verified_independent.is_(True))).scalar() or 0,
        "false_positive": db.execute(select(func.count(Finding.id)).where(Finding.lifecycle_status == "False positive")).scalar() or 0,
        "agent_runs": db.execute(select(func.count(AgentRun.id))).scalar() or 0,
        "attack_paths": db.execute(select(func.count(AttackPath.id))).scalar() or 0,
        "watches": db.execute(select(func.count(Watch.id))).scalar() or 0,
        "executions": db.execute(select(func.count(Execution.id))).scalar() or 0,
        "deployments": db.execute(select(func.count(Deployment.id))).scalar() or 0,
        "severity": {k: sev.get(k, 0) for k in ("P0", "P1", "P2", "P3", "P4")},
        "chains": chains,
        "recent_scans": [_scan_row(s, rec_scan_tok.get(s.id)) for s in recent],
        "recent_findings": [_finding_row(f, run_id, None, rec_tok.get(f.scan_id)) for f, run_id in rec_f],
        "activity": [{"date": d, "count": c} for d, c in sorted(activity.items())],
        "tests": {"total": len(tests), "passed": sum(1 for t in tests if t.status == "passed"),
                  "failed": sum(1 for t in tests if t.status == "failed")},
    }


# ---- Mission n2: agents, attack graph, evidence lab -------------------------
@app.get("/api/scans/{run_id}/agents")
def scan_agents(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    rows = db.execute(select(AgentRun).where(AgentRun.scan_id == scan.id).order_by(AgentRun.id)).scalars().all()
    return {"agents": [_agent_row(a) for a in rows], "count": len(rows)}


@app.get("/api/agents")
def all_agents(limit: int = Query(100, ge=1, le=1000), db: Session = Depends(get_db)):
    rows = db.execute(select(AgentRun, Scan).join(Scan, AgentRun.scan_id == Scan.id)
                      .order_by(AgentRun.id.desc()).limit(limit)).all()
    return {"agents": [{**_agent_row(a), "run_id": s.run_id, "chain": s.chain, "address": s.address} for a, s in rows],
            "count": len(rows)}


@app.get("/api/scans/{run_id}/attack-paths")
def scan_attack_paths(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    rows = db.execute(select(AttackPath).where(AttackPath.scan_id == scan.id).order_by(AttackPath.id)).scalars().all()
    return {"paths": [_attack_row(a, scan.run_id, scan.chain) for a in rows], "count": len(rows)}


@app.get("/api/attack-paths")
def all_attack_paths(limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)):
    rows = db.execute(select(AttackPath, Scan).join(Scan, AttackPath.scan_id == Scan.id)
                      .order_by(AttackPath.id.desc()).limit(limit)).all()
    return {"paths": [_attack_row(a, s.run_id, s.chain) for a, s in rows], "count": len(rows)}


@app.get("/api/findings/{finding_id}")
def finding_detail(finding_id: int, db: Session = Depends(get_db)):
    f = db.get(Finding, finding_id)
    if not f:
        raise HTTPException(404, "finding not found")
    scan = db.get(Scan, f.scan_id)
    tok = _token_map(db, [f.scan_id])
    aps = db.execute(select(AttackPath).where(AttackPath.finding_id == finding_id)).scalars().all()
    runs = db.execute(select(AgentRun).where(AgentRun.scan_id == f.scan_id)).scalars().all()
    return {"finding": _finding_row(f, scan.run_id if scan else None, scan.chain if scan else None, tok.get(f.scan_id)),
            "attack_paths": [_attack_row(a, scan.run_id if scan else None, scan.chain if scan else None) for a in aps],
            "agents": [_agent_row(a) for a in runs]}


@app.get("/api/scans/{run_id}/verify")
def verify_scan_artifacts(run_id: str):
    s = SessionLocal()
    try:
        scan = s.execute(select(Scan).where(Scan.run_id == run_id)).scalar_one_or_none()
        if not scan:
            raise HTTPException(404, f"scan {run_id} not found")
        r = s.execute(select(Report).where(Report.scan_id == scan.id, Report.format == "signatures").order_by(Report.id.desc()).limit(1)).scalar_one_or_none()
        if not r or not Path(r.path).exists():
            raise HTTPException(404, "signature manifest not available")
        manifest = json.loads(Path(r.path).read_text())
        res = signing.verify_manifest(manifest, Path(r.path).parent)
        return {"run_id": run_id, "ok": all(v["ok"] for v in res.values()), "manifest": manifest, "artifacts": res}
    finally:
        s.close()


@app.get("/api/scans/{run_id}/evidence")
def scan_evidence(run_id: str, db: Session = Depends(get_db)):
    scan = _require_scan(db, run_id)
    findings = db.execute(select(Finding).where(Finding.scan_id == scan.id).order_by(Finding.id)).scalars().all()
    tests = db.execute(select(TestRun).where(TestRun.scan_id == scan.id).order_by(TestRun.id)).scalars().all()
    logs = db.execute(select(LogEvent).where(LogEvent.scan_id == scan.id).order_by(LogEvent.id)).scalars().all()
    tok = _token_map(db, [f.scan_id for f in findings])
    return {"run_id": run_id, "chain": scan.chain, "address": scan.address,
            "findings": [_finding_row(f, scan.run_id, scan.chain, tok.get(f.scan_id)) for f in findings],
            "tests": [_test_row(t) for t in tests],
            "logs": [{"ts": l.ts.isoformat() if l.ts else None, "level": l.level, "stage": l.stage,
                      "message": l.message, "data": l.data} for l in logs]}


@app.get("/api/rules")
def get_rules():
    return {"rules": [{"code": k, **v} for k, v in rules.RULES.items()]}


# ---- continuous scan watchlist ---------------------------------------------
@app.get("/api/watches")
def list_watches(db: Session = Depends(get_db)):
    rows = db.execute(select(Watch).order_by(Watch.id.desc())).scalars().all()
    return {"watches": [_watch_row(w) for w in rows], "count": len(rows)}


@app.post("/api/watches", status_code=201)
def create_watch(body: WatchCreate, db: Session = Depends(get_db)):
    existing = db.execute(select(Watch).where(Watch.chain == body.chain, Watch.address == body.address)).scalar_one_or_none()
    if existing:
        existing.depth = body.depth
        existing.interval_seconds = body.interval_seconds
        existing.enabled = True
        db.commit(); db.refresh(existing)
        return _watch_row(existing)
    w = Watch(chain=body.chain, address=body.address, depth=body.depth,
              interval_seconds=body.interval_seconds, enabled=True)
    db.add(w); db.commit(); db.refresh(w)
    return _watch_row(w)


@app.patch("/api/watches/{watch_id}")
def toggle_watch(watch_id: int, enabled: bool, db: Session = Depends(get_db)):
    w = db.get(Watch, watch_id)
    if not w:
        raise HTTPException(404, "watch not found")
    w.enabled = enabled
    db.commit(); db.refresh(w)
    return _watch_row(w)


@app.delete("/api/watches/{watch_id}")
def delete_watch(watch_id: int, db: Session = Depends(get_db)):
    w = db.get(Watch, watch_id)
    if not w:
        raise HTTPException(404, "watch not found")
    db.delete(w); db.commit()
    return {"deleted": watch_id}


# ---- execution dashboard (private key supplied per request) ----------------
@app.get("/api/executions/config")
def execution_config():
    env_key = os.environ.get("CG_PRIVATE_KEY", "")
    sender = None
    err = None
    if env_key:
        try:
            sender = execution.derive_address(env_key)
        except Exception as e:
            err = str(e)
    return {
        "env_key_configured": bool(env_key),
        "env_sender": sender,
        "env_key_error": err,
        "executor_contract": str(config.ROOT / "contracts" / "AtomicFlashExecutor.sol"),
        "executor_compiled": (config.DATA_DIR / "build" / "atomic" / "AtomicFlashExecutor.bin").exists(),
        "aave_v3_pools": {
            "ethereum": "0x87870Bca3F3fD6335C3F4ce8392D69350B4fa4E2",
            "polygon": "0x8145c5b7bd56d12e61fe755c635ba6c4b0b0f83b",
            "arbitrum": "0xa97684ead0e402dC232d5A977953DF7ECBaB3CDb",
            "optimism": "0xa97684ead0e402dC232d5A977953DF7ECBaB3CDb",
            "base": "0xA238Dd80C259a72e81d7e4664a9801593F98d1c5",
            "avalanche": "0x8145c5b7bd56d12e61fe755c635ba6c4b0b0f83b",
            "bsc": "0x6807dc923806fE8Fd134338EABCA509979a7e0cB",
        },
    }


@app.get("/api/executions")
def list_executions(limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.execute(select(Execution).order_by(Execution.id.desc()).limit(limit)).scalars().all()
    return {"executions": [_execution_row(e) for e in rows], "count": len(rows)}


@app.get("/api/deployments")
def list_deployments(limit: int = Query(50, ge=1, le=500), db: Session = Depends(get_db)):
    rows = db.execute(select(Deployment).order_by(Deployment.id.desc()).limit(limit)).scalars().all()
    return {"deployments": [_deployment_row(d) for d in rows], "count": len(rows)}


def _latest_executor(db: Session, chain: str) -> str | None:
    d = db.execute(select(Deployment).where(Deployment.chain == chain, Deployment.name == "AtomicFlashExecutor")
                   .order_by(Deployment.id.desc()).limit(1)).scalar_one_or_none()
    return d.address if d else None


@app.post("/api/executions/deploy", status_code=201)
def deploy_atomic_executor(body: DeployCreate, db: Session = Depends(get_db)):
    try:
        key = _request_key(body)
        receipt = execution.deploy_executor(key, body.chain, body.rpc_url)
    except execution.ExecutionError as e:
        raise HTTPException(502, str(e))
    dep = Deployment(chain=body.chain, name="AtomicFlashExecutor", address=receipt["contract_address"],
                     tx_hash=receipt.get("tx_hash"), sender=receipt.get("sender"))
    db.add(dep)
    ex = Execution(chain=body.chain, mode="deploy", sender=receipt.get("sender"),
                   target=receipt["contract_address"], executor_address=receipt["contract_address"],
                   tx_hash=receipt.get("tx_hash"), status=receipt.get("status", "confirmed"),
                   block_number=receipt.get("block_number"), gas_used=str(receipt.get("gas_used") or ""),
                   result_json=receipt)
    db.add(ex)
    db.commit()
    return {"deployment": _deployment_row(dep), "execution": _execution_row(ex)}


@app.post("/api/executions", status_code=201)
def execute_transaction(body: ExecutionCreate, db: Session = Depends(get_db)):
    try:
        key = _request_key(body)
    except execution.ExecutionError as e:
        raise HTTPException(400, str(e))
    if body.finding_id is not None and not db.get(Finding, body.finding_id):
        raise HTTPException(404, "finding not found")
    if body.target:
        body.target = normalize_address(body.target)
    executor_address = body.executor_address or _latest_executor(db, body.chain)
    try:
        if body.mode == "direct":
            if not body.target:
                raise execution.ExecutionError("target required for direct mode")
            receipt = execution.send_transaction(key, body.chain, body.target, body.value_wei,
                                                  body.data or "0x", body.rpc_url, body.gas_limit)
            to, data, val = body.target, body.data, body.value_wei
        elif body.mode == "atomic":
            if not body.target:
                raise execution.ExecutionError("target required for atomic mode")
            if not executor_address:
                dep_rec = execution.deploy_executor(key, body.chain, body.rpc_url)
                dep = Deployment(chain=body.chain, name="AtomicFlashExecutor",
                                 address=dep_rec["contract_address"], tx_hash=dep_rec.get("tx_hash"),
                                 sender=dep_rec.get("sender"))
                db.add(dep); db.commit(); db.refresh(dep)
                executor_address = dep.address
            data = execution.encode_execute(body.target, body.value_wei, body.data or "0x")
            receipt = execution.send_transaction(key, body.chain, executor_address, body.value_wei,
                                                  data, body.rpc_url, body.gas_limit)
            to, val = executor_address, body.value_wei
        elif body.mode == "batch":
            if not executor_address:
                dep_rec = execution.deploy_executor(key, body.chain, body.rpc_url)
                dep = Deployment(chain=body.chain, name="AtomicFlashExecutor",
                                 address=dep_rec["contract_address"], tx_hash=dep_rec.get("tx_hash"),
                                 sender=dep_rec.get("sender"))
                db.add(dep); db.commit(); db.refresh(dep)
                executor_address = dep.address
            targets = [normalize_address(t) for t in body.targets]
            if not targets or not (len(targets) == len(body.values) == len(body.datas)):
                raise execution.ExecutionError("batch mode requires targets/values/datas of equal length")
            data = execution.encode_execute_batch(targets, body.values, body.datas)
            total_value = sum(int(v) for v in body.values)
            receipt = execution.send_transaction(key, body.chain, executor_address, total_value,
                                                  data, body.rpc_url, body.gas_limit)
            body.target = executor_address
            val = total_value
        else:  # flash
            if not executor_address:
                dep_rec = execution.deploy_executor(key, body.chain, body.rpc_url)
                dep = Deployment(chain=body.chain, name="AtomicFlashExecutor",
                                 address=dep_rec["contract_address"], tx_hash=dep_rec.get("tx_hash"),
                                 sender=dep_rec.get("sender"))
                db.add(dep); db.commit(); db.refresh(dep)
                executor_address = dep.address
            if not (body.pool and body.asset and body.amount):
                raise execution.ExecutionError("flash mode requires pool, asset, amount")
            targets = [normalize_address(t) for t in body.targets]
            if not targets or not (len(targets) == len(body.values) == len(body.datas)):
                raise execution.ExecutionError("flash mode requires targets/values/datas of equal length")
            data = execution.encode_flash_execute(body.pool, body.asset, body.amount,
                                                  targets, body.values, body.datas)
            receipt = execution.send_transaction(key, body.chain, executor_address, 0, data,
                                                  body.rpc_url, body.gas_limit)
            to, target = executor_address, executor_address
            body.target, val = executor_address, body.value_wei
        ex = Execution(chain=body.chain, mode=body.mode, sender=receipt.get("sender"),
                       target=body.target, value_wei=str(val or 0), data=(body.data or "0x")[:2000],
                       finding_id=body.finding_id, executor_address=executor_address,
                       tx_hash=receipt.get("tx_hash"), status=receipt.get("status", "confirmed"),
                       block_number=receipt.get("block_number"), gas_used=str(receipt.get("gas_used") or ""),
                       profit_wei=str(body.profit_wei) if body.profit_wei is not None else None,
                       result_json=receipt)
        db.add(ex); db.commit(); db.refresh(ex)
        return _execution_row(ex)
    except execution.ExecutionError as e:
        ex = Execution(chain=body.chain, mode=body.mode, target=body.target, finding_id=body.finding_id,
                       executor_address=executor_address, status="error", error=str(e),
                       value_wei=str(body.value_wei), data=(body.data or "0x")[:2000])
        db.add(ex); db.commit(); db.refresh(ex)
        raise HTTPException(502, str(e))
