# crawlbouncer (Python)

Add CrawlBouncer to a Python web app with one middleware. Each request is
checked against your CrawlBouncer server (`POST /v1/decide`), and blocked AI
crawlers get a 403 before your view runs.

Standard library only, one file: [`crawlbouncer.py`](crawlbouncer.py).

> Not on PyPI yet. Until it is, copy `crawlbouncer.py` into your project.

First add your site in the CrawlBouncer dashboard as **bolt-on** and keep the
**edge key** it shows in a server-side environment variable such as `CB_EDGE_KEY`.

## FastAPI / Starlette (ASGI)

```python
import os
from crawlbouncer import ASGIMiddleware

app.add_middleware(ASGIMiddleware, edge_key=os.environ["CB_EDGE_KEY"], api_base=os.environ["CB_API"])
```

## Flask (WSGI)

```python
from crawlbouncer import WSGIMiddleware

app.wsgi_app = WSGIMiddleware(app.wsgi_app, edge_key=os.environ["CB_EDGE_KEY"], api_base=os.environ["CB_API"])
```

## Django

```python
# wsgi.py
from crawlbouncer import WSGIMiddleware
application = WSGIMiddleware(get_wsgi_application(), edge_key=os.environ["CB_EDGE_KEY"])

# or asgi.py
from crawlbouncer import ASGIMiddleware
application = ASGIMiddleware(get_asgi_application(), edge_key=os.environ["CB_EDGE_KEY"])
```

## Options

`edge_key` (required), `api_base` (`http://localhost:8000`), `timeout` (1.5 s),
`fail_open` (`False`: refuse with 503 when the server can't be reached),
`cache_ttl` (60 s, `0` turns it off), `cache_size` (1000), `skip_paths`,
`on_error`, and on the middlewares `trust_forwarded` (read the visitor IP from
`X-Forwarded-For` / `X-Real-IP` / `CF-Connecting-IP`; only when a proxy you
control sets them).

Use the client directly:

```python
from crawlbouncer import Client
d = Client(edge_key=key).decide("/pricing", user_agent, ip)
d.action, d.crawler_name, d.kind     # 'block', 'GPTBot', 'training'
```

## Tests

```bash
python -m pytest tests
```
