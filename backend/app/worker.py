"""Standalone worker process: polls queued scans and executes the pipeline."""
from __future__ import annotations

import logging
import signal
import time

from sqlalchemy import select

from . import config
from .models import Scan, SessionLocal, init_db
from .services import continuous, pipeline

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cg.worker")
_running = True


def _stop(*_a):
    global _running
    _running = False


def main():
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log.info("worker started (db=%s)", config.DB_URL)
    while _running:
        s = SessionLocal()
        try:
            try:
                due = continuous.enqueue_due_watches(s)
                if due:
                    s.commit()
            except Exception:
                s.rollback()
            scan = s.execute(select(Scan).where(Scan.status == "queued").order_by(Scan.id).limit(1)).scalar_one_or_none()
            sid = scan.id if scan else None
        finally:
            s.close()
        if sid:
            log.info("running scan %s", sid)
            pipeline.run_scan(sid)
        else:
            time.sleep(1.0)


if __name__ == "__main__":
    main()
