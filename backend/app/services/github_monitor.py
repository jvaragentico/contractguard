"""GitHub repository change monitoring -> optionally trigger contract rescan."""
from __future__ import annotations

import datetime
import os

import httpx
from sqlalchemy import select

from ..models import RepoWatch, utcnow
from . import continuous


def _aware(dt):
    if dt is None:
        return None
    return dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None else dt


def check_watch(db, w: RepoWatch) -> dict:
    headers = {"accept": "application/vnd.github+json", "user-agent": "ContractGuard/1.3"}
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["authorization"] = f"Bearer {token}"
    branch = w.branch or "main"
    try:
        r = httpx.get(f"https://api.github.com/repos/{w.repo}/commits",
                      params={"sha": branch, "per_page": 1}, headers=headers, timeout=15, follow_redirects=True)
        if r.status_code != 200:
            raise RuntimeError(f"GitHub API {r.status_code}: {r.text[:200]}")
        items = r.json()
        if not items:
            raise RuntimeError("no commits returned")
        sha = items[0].get("sha")
        changed = bool(sha and sha != w.last_sha)
        run_id = None
        if changed and w.chain and w.address:
            scan = continuous.create_scan(db, w.chain, w.address, "quick")
            run_id = scan.run_id
            w.last_scan_run_id = run_id
        w.last_sha = sha
        w.last_checked_at = utcnow()
        w.last_error = None
        db.commit()
        return {"repo": w.repo, "branch": branch, "sha": sha, "changed": changed, "run_id": run_id,
                "commit_message": (items[0].get("commit") or {}).get("message", "")[:200]}
    except Exception as e:
        w.last_checked_at = utcnow()
        w.last_error = str(e)[:400]
        db.commit()
        return {"repo": w.repo, "branch": branch, "error": str(e)[:400]}


def check_due(db) -> list[dict]:
    now = utcnow()
    out = []
    rows = db.execute(select(RepoWatch).where(RepoWatch.enabled.is_(True))).scalars().all()
    for w in rows:
        last = _aware(w.last_checked_at)
        if last is not None and (now - last).total_seconds() < (w.interval_seconds or 300):
            continue
        out.append(check_watch(db, w))
    return out
