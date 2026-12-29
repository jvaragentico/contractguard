"""Tiny versioned migration runner (portable across SQLite and PostgreSQL)."""
from __future__ import annotations

from sqlalchemy import text

from . import models

def _m003(engine):
    """Mission n2: finding lifecycle/verification columns + agent/attack-path tables."""
    from sqlalchemy import inspect, text
    models.Base.metadata.create_all(engine)
    existing = {c["name"] for c in inspect(engine).get_columns("findings")}
    cols = [
        ("lifecycle_status", "VARCHAR(32)"),
        ("verification_result", "TEXT"),
        ("verified_independent", "BOOLEAN DEFAULT FALSE"),
        ("patch", "TEXT"),
        ("regression_test", "TEXT"),
    ]
    with engine.begin() as conn:
        for name, ddl in cols:
            if name not in existing:
                conn.execute(text(f"ALTER TABLE findings ADD COLUMN {name} {ddl}"))


def _m004(engine):
    models.Base.metadata.create_all(engine)


def _m006(engine):
    """Add finding.target_address: the contract where the vulnerability/exploit manifests."""
    from sqlalchemy import inspect, text
    models.Base.metadata.create_all(engine)
    existing = {c["name"] for c in inspect(engine).get_columns("findings")}
    if "target_address" not in existing:
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE findings ADD COLUMN target_address VARCHAR(64)"))


MIGRATIONS = [
    ("001_initial", "create core tables", lambda engine: models.Base.metadata.create_all(engine)),
    ("002_continuous_execution", "create watches, executions, deployments", lambda engine: models.Base.metadata.create_all(engine)),
    ("003_mission_n2_agents", "add agent runs, attack paths and finding lifecycle fields", _m003),
    ("004_rbac_audit", "create audit_logs and remediation tables", _m004),
    ("005_github_monitor", "create repo_watches", lambda engine: models.Base.metadata.create_all(engine)),
    ("006_finding_target", "add finding target_address column", _m006),
]


def run_migrations(engine) -> list[str]:
    applied: list[str] = []
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "id VARCHAR(64) PRIMARY KEY, applied_at VARCHAR(64))"
        ))
        rows = conn.execute(text("SELECT id FROM schema_migrations")).fetchall()
        done = {r[0] for r in rows}
    for name, _desc, fn in MIGRATIONS:
        if name in done:
            continue
        fn(engine)
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO schema_migrations (id, applied_at) VALUES (:id, CURRENT_TIMESTAMP)"),
                         {"id": name})
        applied.append(name)
    return applied
