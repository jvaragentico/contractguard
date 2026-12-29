"""Model-agnostic AI reasoning layer with a deterministic heuristic fallback.

Rules: AI may explain, connect and hypothesise, but never promote a finding to
"confirmed" — confirmation requires executed evidence (on-chain proof or a
passing/reproducing Foundry test).
"""
from __future__ import annotations

import json
import os
from typing import Callable

import httpx


class AIProvider:
    name = "base"

    def complete(self, system: str, user: str) -> str | None:
        raise NotImplementedError


class OpenAICompatibleProvider(AIProvider):
    def __init__(self, base_url: str, api_key: str, model: str, timeout: float = 40.0):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.name = f"openai-compatible:{model}"

    def complete(self, system: str, user: str) -> str | None:
        try:
            r = httpx.post(
                f"{self.base_url}/chat/completions",
                headers={"authorization": f"Bearer {self.api_key}", "content-type": "application/json"},
                json={"model": self.model, "temperature": 0.2,
                      "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]},
                timeout=self.timeout)
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]
        except Exception:
            return None


class HeuristicProvider(AIProvider):
    name = "heuristic (deterministic, no external model)"


def get_provider() -> AIProvider:
    base = os.environ.get("CG_AI_BASE_URL")
    key = os.environ.get("CG_AI_API_KEY", "")
    model = os.environ.get("CG_AI_MODEL", "")
    if base and model:
        return OpenAICompatibleProvider(base, key, model)
    return HeuristicProvider()


INVARIANT_TEMPLATES = {
    "TOK-01": "pair_balance_of(token) <= totalSupply(token); after sync(), reserve(token) == balanceOf(pair) without exceeding supply",
    "TOK-02": "recipient balance delta on transfer equals amount - fee; protocol credits only the delta",
    "TOK-03": "sum of user shares * index == total assets; no free value on rebase",
    "ORA-01": "price used for liquidation is within a bounded TWAP deviation of spot over the window",
    "ORA-02": "oracle answer is fresh: updatedAt <= MAX_DELAY and round is complete",
    "AMM-01": "getReserves() == balanceOf(pair) after sync(); skim() leaves reserves unchanged",
    "ECO-01": "depositing assets into an empty vault issues non-zero shares; sum of redeems <= totalAssets",
    "GEN-01": "reentrant call cannot observe inconsistent state; balance invariants hold across callbacks",
    "GEN-05": "signature valid only for (signer, nonce, chainid, target contract)",
}


def reason(ctx: dict, findings: list[dict]) -> tuple[str | None, dict]:
    """Annotate findings with AI notes (without touching status) and return (provider_name, ai_summary)."""
    provider = get_provider()
    notes: dict[int, str] = {}
    model_summary = None

    if isinstance(provider, OpenAICompatibleProvider) and findings:
        brief = [{"code": f["code"], "severity": f["severity"], "status": f["status"],
                  "title": f["title"], "evidence": {k: v for k, v in (f.get("evidence") or {}).items()
                                                     if not isinstance(v, (list, dict))}} for f in findings[:25]]
        prompt = (
            "You are a smart-contract auditor. For each finding below, explain in at most 3 sentences how functions "
            "could interact in a multi-step exploit, what preconditions an attacker needs, and which invariant test "
            "would falsify it. Do not change severities or claim confirmation. Output JSON: "
            '{"notes": {"<code>": "<text>"}, "invariants": ["..."], "summary": "<text>"}.\n'
            f"Contract: {ctx.get('address')} on {ctx.get('chain')}. Findings: {json.dumps(brief)[:6000]}"
        )
        resp = provider.complete(
            "You are a precise Web3 security reasoning engine. Answer with JSON only.", prompt)
        if resp:
            try:
                obj = json.loads(resp[resp.find("{"): resp.rfind("}") + 1])
                for k, v in (obj.get("notes") or {}).items():
                    for i, f in enumerate(findings):
                        if f["code"] == k and str(v).strip():
                            notes[i] = str(v).strip()[:700]
                model_summary = obj.get("summary")
                ctx.setdefault("ai_invariants", obj.get("invariants") or [])
            except Exception:
                model_summary = resp[:1200]

    # heuristic notes for findings not covered by a model
    for i, f in enumerate(findings):
        if i in notes:
            continue
        if f["status"] in ("hypothesis", "potential"):
            parts = []
            if f.get("preconditions"):
                parts.append("Preconditions: " + f["preconditions"].strip())
            if f.get("tx_sequence"):
                parts.append("Sequence: " + f["tx_sequence"].strip())
            inv = INVARIANT_TEMPLATES.get(f["code"])
            if inv:
                parts.append("Invariant: " + inv)
            if f["status"] == "hypothesis":
                parts.append("Status stays hypothesis until the generated test reproduces it on a fork.")
            notes[i] = " ".join(parts)
        elif f["status"] == "confirmed":
            notes[i] = "Confirmed by direct on-chain evidence; AI note adds no new claims."

    for i, note in notes.items():
        findings[i]["ai_notes"] = note

    summary = {
        "provider": provider.name,
        "summary": model_summary or (
            f"{len(findings)} findings: "
            f"{sum(1 for f in findings if f['status'] == 'confirmed')} confirmed, "
            f"{sum(1 for f in findings if f['status'] == 'hypothesis')} hypotheses, "
            f"{sum(1 for f in findings if f['status'] == 'potential')} potential risks. "
            "Confidence was not promoted by AI."),
        "invariants": list(ctx.get("ai_invariants") or
                           sorted({INVARIANT_TEMPLATES[f["code"]] for f in findings if f["code"] in INVARIANT_TEMPLATES})),
    }
    return provider.name, summary
