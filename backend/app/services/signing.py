"""Signed test/report artifacts (HMAC-SHA256 manifest)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path

from .. import config


def _key() -> bytes:
    env = os.environ.get("CG_SIGNING_KEY", "")
    if env:
        return env.encode()
    path = config.DATA_DIR / ".signing_key"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(os.urandom(32).hex())
        try:
            path.chmod(0o600)
        except Exception:
            pass
    return path.read_text().strip().encode()


def sign_scan_reports(scan_id: int, run_id: str, paths: dict[str, Path]) -> dict:
    """Create reports/signatures.json with sha256 + HMAC for every report artifact."""
    key = _key()
    entries = {}
    for fmt, p in paths.items():
        p = Path(p)
        if not p.exists():
            continue
        raw = p.read_bytes()
        entries[fmt] = {
            "file": p.name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "hmac_sha256": hmac.new(key, raw, hashlib.sha256).hexdigest(),
            "bytes": len(raw),
        }
    manifest = {"scan_id": scan_id, "run_id": run_id, "algorithm": "HMAC-SHA256", "artifacts": entries}
    out = paths.get("combined", Path(".")).parent / "signatures.json"
    out.write_text(json.dumps(manifest, indent=2))
    return manifest


def verify_manifest(manifest: dict, base_dir: Path) -> dict:
    key = _key()
    result = {}
    for fmt, e in (manifest.get("artifacts") or {}).items():
        p = base_dir / e.get("file", "")
        ok = False
        if p.exists():
            raw = p.read_bytes()
            ok = (hashlib.sha256(raw).hexdigest() == e.get("sha256") and
                  hmac.new(key, raw, hashlib.sha256).hexdigest() == e.get("hmac_sha256"))
        result[fmt] = {"ok": ok, "file": str(p)}
    return result
