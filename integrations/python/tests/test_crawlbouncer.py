"""Tests for the Python adapters against a real local fake /v1/decide server."""
import asyncio
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from wsgiref.util import setup_testing_defaults

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from crawlbouncer import ASGIMiddleware, Client, WSGIMiddleware  # noqa: E402


class FakeDecide(BaseHTTPRequestHandler):
    calls: list = []
    status = 200

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeDecide.calls.append({"body": body, "key": self.headers.get("X-Edge-Key")})
        if FakeDecide.status != 200:
            self.send_response(FakeDecide.status); self.end_headers(); return
        ua = body["user_agent"].lower()
        if "gptbot" in ua:
            answer = {"action": "block", "is_bot": True, "crawler_name": "GPTBot", "company": "OpenAI", "kind": "training"}
        elif "claude-agent" in ua:
            answer = {"action": "allow", "is_bot": True, "crawler_name": "Claude-Agent", "company": "Anthropic", "kind": "agent"}
        else:
            answer = {"action": "allow", "is_bot": False}
        data = json.dumps(answer).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    FakeDecide.calls = []
    FakeDecide.status = 200
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeDecide)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_edge_key_required():
    with pytest.raises(ValueError):
        Client(edge_key="")


def test_decide_maps_answer_and_sends_inputs(server):
    c = Client("k1", api_base=server + "/")
    d = c.decide("/pricing", "Mozilla/5.0 (compatible; Claude-Agent/1.0)", "203.0.113.4")
    assert (d.action, d.crawler_name, d.kind, d.source) == ("allow", "Claude-Agent", "agent", "api")
    assert FakeDecide.calls[0] == {"key": "k1", "body": {"path": "/pricing", "user_agent": "Mozilla/5.0 (compatible; Claude-Agent/1.0)", "ip": "203.0.113.4"}}


def test_cache_and_skip_paths(server):
    c = Client("k1", api_base=server, skip_paths=["/health"])
    assert c.decide("/a", "GPTBot").action == "block"
    assert c.decide("/a", "GPTBot").source == "cache"
    assert c.decide("/health", "GPTBot").source == "skipped"
    assert c.decide("/healthz", "GPTBot").source == "api"
    assert len(FakeDecide.calls) == 2


def test_unreachable_server_fails_closed_or_open():
    errors = []
    closed = Client("k", api_base="http://127.0.0.1:9", timeout=0.5, on_error=errors.append)
    d = closed.decide("/", "x")
    assert (d.action, d.source) == ("block", "fallback")
    assert errors
    assert Client("k", api_base="http://127.0.0.1:9", timeout=0.5, fail_open=True).decide("/", "x").action == "allow"


def test_http_error_falls_back(server):
    FakeDecide.status = 500
    assert Client("k", api_base=server).decide("/", "x").reason == "decide answered HTTP 500"


def _wsgi_call(mw, path, ua, extra=None):
    env = {}
    setup_testing_defaults(env)
    env.update({"PATH_INFO": path, "HTTP_USER_AGENT": ua, "REMOTE_ADDR": "198.51.100.1", **(extra or {})})
    out = {}
    def start_response(status, headers):
        out["status"] = status
    body = b"".join(mw(env, start_response))
    return out["status"], body


def test_wsgi_middleware(server):
    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])
        return [b"page"]
    mw = WSGIMiddleware(app, edge_key="k", api_base=server)
    assert _wsgi_call(mw, "/", "Mozilla/5.0") == ("200 OK", b"page")
    status, _ = _wsgi_call(mw, "/blog", "GPTBot/1.1")
    assert status == "403 Forbidden"
    assert FakeDecide.calls[-1]["body"]["ip"] == "198.51.100.1"


def test_wsgi_forwarded_ip_only_when_trusted(server):
    app = lambda e, s: (s("200 OK", []), [b""])[1]
    fwd = {"HTTP_X_FORWARDED_FOR": "1.2.3.4, 10.0.0.1"}
    _wsgi_call(WSGIMiddleware(app, edge_key="k", api_base=server), "/", "x", fwd)
    assert FakeDecide.calls[-1]["body"]["ip"] == "198.51.100.1"
    _wsgi_call(WSGIMiddleware(app, edge_key="k", api_base=server, trust_forwarded=True, cache_ttl=0), "/", "x", fwd)
    assert FakeDecide.calls[-1]["body"]["ip"] == "1.2.3.4"


def test_wsgi_outage_is_503():
    app = lambda e, s: (s("200 OK", []), [b""])[1]
    mw = WSGIMiddleware(app, edge_key="k", api_base="http://127.0.0.1:9", timeout=0.5)
    assert _wsgi_call(mw, "/", "x")[0] == "503 Service Unavailable"


def _asgi_call(mw, path, ua, scope_type="http"):
    sent = []
    async def receive():
        return {"type": "http.request", "body": b""}
    async def send(msg):
        sent.append(msg)
    scope = {"type": scope_type, "path": path, "headers": [(b"user-agent", ua.encode())], "client": ("192.0.2.8", 5000)}
    asyncio.run(mw(scope, receive, send))
    return sent


async def _asgi_app(scope, receive, send):
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": b"page"})


def test_asgi_middleware(server):
    mw = ASGIMiddleware(_asgi_app, edge_key="k", api_base=server)
    ok = _asgi_call(mw, "/", "Mozilla/5.0")
    assert ok[0]["status"] == 200 and ok[1]["body"] == b"page"
    no = _asgi_call(mw, "/x", "GPTBot/1.1")
    assert no[0]["status"] == 403
    assert FakeDecide.calls[-1]["body"] == {"path": "/x", "user_agent": "GPTBot/1.1", "ip": "192.0.2.8"}


def test_asgi_passes_non_http_through_untouched(server):
    seen = []
    async def app(scope, receive, send):
        seen.append(scope["type"])
    mw = ASGIMiddleware(app, edge_key="k", api_base=server)
    _asgi_call(mw, "/", "x", scope_type="lifespan")
    assert seen == ["lifespan"] and FakeDecide.calls == []
