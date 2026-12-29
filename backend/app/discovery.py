"""Contract discovery: bytecode, verified source (Blockscout/Sourcify/Etherscan), proxy chain."""
from __future__ import annotations

import json
import logging
import os
import re
from typing import Any

import httpx

from . import config
from .rpc import RpcClient, normalize_address

log = logging.getLogger("cg.discovery")


def _blockscout_contract(chain: str, address: str) -> dict | None:
    base = config.CHAINS[chain].get("blockscout")
    if not base:
        return None
    url = f"{base.rstrip('/')}/api/v2/smart-contracts/{address}"
    try:
        r = httpx.get(url, timeout=12, headers={"accept": "application/json", "user-agent": "ContractGuard/1.0"})
        if r.status_code != 200:
            return None
        data = r.json()
        if not isinstance(data, dict) or "source_code" not in data:
            return None
        return data
    except Exception as e:
        log.info("blockscout failed for %s: %s", chain, e)
        return None


def _sourcify(chain: str, address: str) -> dict | None:
    """Sourcify v2: returns match info; sources fetched via /v2/contract/{chain}/{addr}?fields=all."""
    cid = config.CHAINS[chain]["chain_id"]
    try:
        r = httpx.get(f"https://sourcify.dev/server/v2/contract/{cid}/{address}", timeout=12,
                      headers={"accept": "application/json"})
        if r.status_code != 200:
            return None
        info = r.json()
        if not info.get("match") and not info.get("creationMatch") and not info.get("runtimeMatch"):
            return None
        r2 = httpx.get(f"https://sourcify.dev/server/v2/contract/{cid}/{address}?fields=sources,compilation,abi",
                       timeout=15, headers={"accept": "application/json"})
        if r2.status_code != 200:
            return None
        return r2.json()
    except Exception as e:
        log.info("sourcify failed: %s", e)
        return None


def _etherscan(chain: str, address: str) -> dict | None:
    key = os.environ.get("ETHERSCAN_API_KEY")
    if not key:
        return None
    cid = config.CHAINS[chain]["chain_id"]
    try:
        r = httpx.get("https://api.etherscan.io/v2/api", params={
            "chainid": cid, "module": "contract", "action": "getsourcecode",
            "address": address, "apikey": key}, timeout=15)
        data = r.json()
        if data.get("status") != "1":
            return None
        res = data["result"][0]
        if not res.get("SourceCode"):
            return {"verified": False}
        src = res["SourceCode"]
        # Etherscan wraps standard-json input in double braces
        if src.startswith("{{"):
            obj = json.loads(src[1:-1])
            files = []
            for path, content in obj.get("sources", {}).items():
                files.append({"path": path, "content": content.get("content", "")})
            main_path = res.get("ContractName", "Main") + ".sol"
            return {"verified": True, "files": files, "main_path": main_path,
                    "abi": json.loads(res["ABI"]) if res.get("ABI", "").startswith("[") else None,
                    "compiler_version": res.get("CompilerVersion"), "name": res.get("ContractName")}
        return {"verified": True, "files": [{"path": f"{res.get('ContractName', 'Main')}.sol", "content": src}],
                "main_path": f"{res.get('ContractName', 'Main')}.sol",
                "abi": json.loads(res["ABI"]) if res.get("ABI", "").startswith("[") else None,
                "compiler_version": res.get("CompilerVersion"), "name": res.get("ContractName")}
    except Exception as e:
        log.info("etherscan failed: %s", e)
        return None


def parse_blockscout(chain: str, address: str, data: dict) -> dict:
    meta = {
        "verified": bool(data.get("is_verified")),
        "name": data.get("name"),
        "compiler_version": data.get("compiler_version"),
        "language": data.get("language"),
        "abi": data.get("abi"),
        "files": [],
        "main_path": data.get("file_path") or "contract.sol",
        "proxy_hint": {
            "proxy_type": data.get("proxy_type"),
            "implementations": data.get("implementations") or [],
        },
        "deployed_bytecode": data.get("deployed_bytecode"),
        "license": data.get("license_type"),
    }
    if meta["verified"] and data.get("source_code"):
        files = [{"path": meta["main_path"], "content": data["source_code"]}]
        for s in data.get("additional_sources") or []:
            files.append({"path": s.get("file_path"), "content": s.get("source_code", "")})
        meta["files"] = files
    return meta


def _parse_sourcify(data: dict) -> dict:
    meta = {"verified": False, "files": [], "name": None, "compiler_version": None, "abi": data.get("abi")}
    sources = None
    if isinstance(data.get("sources"), dict):
        sources = data["sources"]
    elif isinstance(data.get("files"), dict):
        sources = data["files"]
    for path, content in (sources or {}).items():
        if isinstance(content, dict):
            content = content.get("content", "")
        if content:
            meta["files"].append({"path": path, "content": content})
    comp = data.get("compilation") or {}
    meta["compiler_version"] = comp.get("compilerVersion") or comp.get("compiler_version")
    meta["verified"] = bool(meta["files"])
    meta["main_path"] = meta["files"][0]["path"] if meta["files"] else "contract.sol"
    return meta


def resolve_source(chain: str, address: str) -> dict:
    """Try Blockscout -> Sourcify -> Etherscan. Returns metadata with files=[] if unavailable."""
    bs = _blockscout_contract(chain, address)
    if bs is not None:
        meta = parse_blockscout(chain, address, bs)
        if meta["verified"]:
            meta["provider"] = "blockscout"
            return meta
        # unverified on blockscout: still has name/abi hints
        meta["provider"] = "blockscout-unverified"
        return meta
    so = _sourcify(chain, address)
    if so is not None:
        meta = _parse_sourcify(so)
        meta["provider"] = "sourcify"
        return meta
    es = _etherscan(chain, address)
    if es is not None:
        es.setdefault("files", [])
        es.setdefault("main_path", es.get("files", [{}])[0].get("path", "contract.sol") if es.get("files") else "contract.sol")
        es["verified"] = bool(es.get("verified") and es.get("files"))
        es["provider"] = "etherscan"
        return es
    meta = {"verified": False, "files": [], "name": None, "compiler_version": None, "abi": None,
            "provider": "none"}
    return meta


def discover(rpc: RpcClient, chain: str, address: str, depth: str = "standard") -> dict:
    address = normalize_address(address)
    meta = resolve_source(chain, address)
    # Proxy resolution is handled in onchain.collect_context; here we fetch implementation source too.
    impl = (meta.get("proxy_hint") or {}).get("implementations")
    if impl and isinstance(impl, list) and impl:
        impl_addr = impl[0].get("address") if isinstance(impl[0], dict) else str(impl[0])
        if impl_addr:
            impl_meta = resolve_source(chain, impl_addr.lower())
            meta["implementation_source"] = {
                "address": impl_addr.lower(), "verified": impl_meta.get("verified"),
                "files": impl_meta.get("files", []), "name": impl_meta.get("name"),
                "compiler_version": impl_meta.get("compiler_version"), "abi": impl_meta.get("abi"),
            }
    return meta


def find_line(source: str, needle: str) -> int | None:
    if not source:
        return None
    idx = source.find(needle)
    if idx < 0:
        return None
    return source[:idx].count("\n") + 1


def all_lines(source: str, needle: str, limit: int = 8) -> list[int]:
    out: list[int] = []
    if not source:
        return out
    start = 0
    while len(out) < limit:
        idx = source.find(needle, start)
        if idx < 0:
            break
        out.append(source[:idx].count("\n") + 1)
        start = idx + max(1, len(needle))
    return out


PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")


def pragma_versions(files: list[dict]) -> set[str]:
    vers: set[str] = set()
    for f in files:
        for m in PRAGMA_RE.finditer(f.get("content", "")):
            vers.add(m.group(1).strip())
    return vers
