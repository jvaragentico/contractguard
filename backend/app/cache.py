"""Optional Redis cache with in-memory fallback (used when CG_REDIS_URL is set)."""
from __future__ import annotations

import json
import time

from . import config

_MEM: dict[str, tuple[float, object]] = {}
_CLIENT = None
_INIT = False


def _client():
    global _CLIENT, _INIT
    if _INIT:
        return _CLIENT
    _INIT = True
    if config.REDIS_URL:
        try:
            import redis  # type: ignore
            c = redis.Redis.from_url(config.REDIS_URL, decode_responses=True, socket_timeout=1)
            c.ping()
            _CLIENT = c
        except Exception:
            _CLIENT = None
    return _CLIENT


def get_json(key: str):
    c = _client()
    if c is not None:
        try:
            raw = c.get(key)
            return json.loads(raw) if raw else None
        except Exception:
            pass
    v = _MEM.get(key)
    if v and v[0] > time.time():
        return v[1]
    return None


def set_json(key: str, value, ttl: int = 60) -> None:
    c = _client()
    if c is not None:
        try:
            c.set(key, json.dumps(value), ex=ttl)
            return
        except Exception:
            pass
    _MEM[key] = (time.time() + ttl, value)


def health() -> dict:
    c = _client()
    if c is not None:
        try:
            c.ping()
            return {"backend": "redis", "url_configured": True, "ok": True}
        except Exception as e:
            return {"backend": "memory-fallback", "url_configured": True, "ok": False, "error": str(e)[:200]}
    return {"backend": "memory", "url_configured": bool(config.REDIS_URL), "ok": True}
