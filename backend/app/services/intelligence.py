"""Security intelligence: versioned local KB + optional NVD refresh (no fabricated CVEs)."""
from __future__ import annotations

import datetime
import json

import httpx

from .. import config
from ..rules import RULES

KB_PATH = config.DATA_DIR / "intelligence" / "knowledge_base.json"


def load_kb() -> dict:
    if KB_PATH.exists():
        try:
            return json.loads(KB_PATH.read_text())
        except Exception:
            pass
    return {"version": "1.0", "updated": datetime.date.today().isoformat(),
            "rule_codes": sorted(RULES),
            "categories": sorted({r.get("category") for r in RULES.values()}),
            "references": ["rule:<code>", "SWC registry", "Slither detectors", "Mythril SWC mapping"],
            "cves": []}


def refresh_kb(limit: int = 5, timeout: float = 12.0) -> dict:
    """Fetch recent NVD entries for 'solidity' and merge into the local KB.

    Network failures are reported as `ok=false` with the error; no entries are invented.
    """
    kb = load_kb()
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    try:
        r = httpx.get(url, params={"keywordSearch": "solidity", "resultsPerPage": limit}, timeout=timeout)
        r.raise_for_status()
        data = r.json()
        entries = []
        for v in (data.get("vulnerabilities") or [])[:limit]:
            c = v.get("cve") or {}
            desc = next((d.get("value") for d in c.get("descriptions") or [] if d.get("lang") == "en"), "")
            entries.append({"id": c.get("id"), "published": c.get("published"), "description": (desc or "")[:300]})
        kb["cves"] = entries
        kb["last_refresh"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        kb["refresh_source"] = "NVD API keyword=solidity"
        kb["ok"] = True
        kb["error"] = None
    except Exception as e:
        kb["last_refresh"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        kb["ok"] = False
        kb["error"] = str(e)[:400]
    KB_PATH.parent.mkdir(parents=True, exist_ok=True)
    KB_PATH.write_text(json.dumps(kb, indent=2))
    return kb
