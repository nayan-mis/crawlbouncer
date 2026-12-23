"""
crawlbouncer: ask your CrawlBouncer server what to do with each request
(POST /v1/decide) and enforce the answer, from any Python web app.

Standard library only. Two middlewares:

    # FastAPI / Starlette / any ASGI app
    from crawlbouncer import ASGIMiddleware
    app.add_middleware(ASGIMiddleware, edge_key=os.environ["CB_EDGE_KEY"], api_base="https://cb.example.com")

    # Flask / Django / any WSGI app
    from crawlbouncer import WSGIMiddleware
    app.wsgi_app = WSGIMiddleware(app.wsgi_app, edge_key=os.environ["CB_EDGE_KEY"])          # Flask
    application = WSGIMiddleware(get_wsgi_application(), edge_key=os.environ["CB_EDGE_KEY"])  # Django wsgi.py

The edge key belongs on your server only. Never send it to a browser.
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from dataclasses import dataclass, replace
from typing import Callable, Iterable, Optional

__all__ = ["Decision", "Client", "ASGIMiddleware", "WSGIMiddleware"]
__version__ = "0.1.0"

BLOCK_MESSAGE = b"Access denied by CrawlBouncer bot policy."


@dataclass(frozen=True)
class Decision:
    action: str                       # "allow" or "block"
    crawler_name: Optional[str] = None
    company: Optional[str] = None
    kind: Optional[str] = None        # training | search | assistant | agent | coding_agent
    source: str = "api"               # api | cache | skipped | fallback
    reason: Optional[str] = None

    @property
    def allowed(self) -> bool:
        return self.action == "allow"


class Client:
    """Talks to /v1/decide, with a small time-limited cache keyed by user agent + path.

    fail_open: what to do when the server can't be reached. False (default)
    refuses with 503; True lets everything in, blocked crawlers included.
    """

    def __init__(
        self,
        edge_key: str,
        api_base: str = "http://localhost:8000",
        timeout: float = 1.5,
        fail_open: bool = False,
        cache_ttl: float = 60.0,
        cache_size: int = 1000,
        skip_paths: Iterable[str] = (),
        on_error: Optional[Callable[[Exception], None]] = None,
        opener: Optional[Callable[..., object]] = None,
    ):
        if not edge_key:
            raise ValueError("crawlbouncer: edge_key is required (the key shown once when you added the domain as bolt-on)")
        self.edge_key = edge_key
        self.api_base = api_base.rstrip("/")
        self.timeout = timeout
        self.fail_open = fail_open
        self.cache_ttl = cache_ttl
        self.cache_size = cache_size
        self.skip_paths = tuple(skip_paths)
        self.on_error = on_error
        self._open = opener or urllib.request.urlopen
        self._cache: "OrderedDict[str, tuple[float, Decision]]" = OrderedDict()
        self._lock = threading.Lock()

    def _skipped(self, path: str) -> bool:
        for p in self.skip_paths:
            if path == p or path.startswith(p if p.endswith("/") else p + "/"):
                return True
        return False

    def decide(self, path: str = "/", user_agent: str = "", ip: str = "") -> Decision:
        if self._skipped(path):
            return Decision("allow", source="skipped")
        key = f"{user_agent}\0{path}"
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(key)
            if hit and hit[0] > now:
                return replace(hit[1], source="cache")
            if hit:
                self._cache.pop(key, None)

        req = urllib.request.Request(
            f"{self.api_base}/v1/decide",
            data=json.dumps({"path": path, "user_agent": user_agent, "ip": ip}).encode(),
            headers={"Content-Type": "application/json", "X-Edge-Key": self.edge_key},
            method="POST",
        )
        try:
            with self._open(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as exc:
            return self._fallback(f"decide answered HTTP {exc.code}")
        except Exception as exc:  # unreachable, timeout, bad JSON
            return self._fallback(str(exc) or exc.__class__.__name__)

        action = body.get("action")
        if action not in ("allow", "block"):
            return self._fallback(f"unrecognised action {action!r}")
        decision = Decision(action, body.get("crawler_name"), body.get("company"), body.get("kind"))
        if self.cache_ttl > 0:
            with self._lock:
                if len(self._cache) >= self.cache_size:
                    self._cache.popitem(last=False)
                self._cache[key] = (now + self.cache_ttl, decision)
        return decision

    def _fallback(self, reason: str) -> Decision:
        if self.on_error:
            try:
                self.on_error(RuntimeError(f"crawlbouncer: {reason}"))
            except Exception:
                pass  # never let a logger break a request
        return Decision("allow" if self.fail_open else "block", source="fallback", reason=reason)


def _status(decision: Decision) -> int:
    return 503 if decision.source == "fallback" else 403


class ASGIMiddleware:
    """For FastAPI, Starlette, Quart, Django (ASGI) and other ASGI apps.

    trust_forwarded: read the visitor IP from X-Forwarded-For / X-Real-IP /
    CF-Connecting-IP. Only turn on when a proxy you control sets them.
    """

    def __init__(self, app, client: Optional[Client] = None, trust_forwarded: bool = False, **client_options):
        self.app = app
        self.client = client or Client(**client_options)
        self.trust_forwarded = trust_forwarded

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        ip = ""
        if self.trust_forwarded:
            ip = headers.get("cf-connecting-ip") or headers.get("x-real-ip") or headers.get("x-forwarded-for", "").split(",")[0].strip()
        if not ip and scope.get("client"):
            ip = scope["client"][0]
        decision = await asyncio.to_thread(self.client.decide, scope.get("path", "/"), headers.get("user-agent", ""), ip)
        if decision.allowed:
            return await self.app(scope, receive, send)
        await send({"type": "http.response.start", "status": _status(decision), "headers": [
            (b"content-type", b"text/plain; charset=utf-8"), (b"cache-control", b"no-store"),
            (b"content-length", str(len(BLOCK_MESSAGE)).encode()),
        ]})
        await send({"type": "http.response.body", "body": BLOCK_MESSAGE})


class WSGIMiddleware:
    """For Flask, Django (WSGI), Bottle, Pyramid and other WSGI apps."""

    def __init__(self, app, client: Optional[Client] = None, trust_forwarded: bool = False, **client_options):
        self.app = app
        self.client = client or Client(**client_options)
        self.trust_forwarded = trust_forwarded

    def __call__(self, environ, start_response):
        ip = ""
        if self.trust_forwarded:
            ip = (environ.get("HTTP_CF_CONNECTING_IP") or environ.get("HTTP_X_REAL_IP")
                  or environ.get("HTTP_X_FORWARDED_FOR", "").split(",")[0].strip())
        ip = ip or environ.get("REMOTE_ADDR", "")
        decision = self.client.decide(environ.get("PATH_INFO") or "/", environ.get("HTTP_USER_AGENT", ""), ip)
        if decision.allowed:
            return self.app(environ, start_response)
        status = "503 Service Unavailable" if decision.source == "fallback" else "403 Forbidden"
        start_response(status, [("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store"),
                                ("Content-Length", str(len(BLOCK_MESSAGE)))])
        return [BLOCK_MESSAGE]
