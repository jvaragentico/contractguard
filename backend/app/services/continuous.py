"""Continuous-scan scheduler: periodically enqueue scans for watchlist entries."""
from __future__ import annotations

import datetime

from sqlalchemy import select

from ..models import Scan, SessionLocal, Watch, utcnow


def _aware(dt: datetime.datetime | None) -> datetime.datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def create_scan(db, chain: str, address: str, depth: str = "quick", rpc_url: str | None = None) -> Scan:
    scan = Scan(chain=chain, address=address, depth=depth, rpc_url=rpc_url, status="queued", run_id="pending")
    db.add(scan)
    db.flush()
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    scan.run_id = f"{ts}-c{scan.id}"
    return scan


def enqueue_due_watches(db=None) -> list[str]:
    """Create queued scans for watches whose interval elapsed. Returns run_ids."""
    own = db is None
    if own:
        db = SessionLocal()
    out: list[str] = []
    try:
        now = utcnow()
        watches = db.execute(select(Watch).where(Watch.enabled.is_(True))).scalars().all()
        for w in watches:
            last = _aware(w.last_scan_at)
            if last is not None and (now - last).total_seconds() < w.interval_seconds:
                continue
            scan = create_scan(db, w.chain, w.address, w.depth or "quick")
            w.last_scan_at = now
            w.last_run_id = scan.run_id
            out.append(scan.run_id)
        if out:
            db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        if own:
            db.close()
    return out
