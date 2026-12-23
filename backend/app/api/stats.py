"""
CrawlBouncer — Analytics API
All data endpoints powering the dashboard.
"""
from __future__ import annotations
from fastapi import APIRouter, Query, Depends
from app.database import get_db
from app.api.auth import require_auth
from app.middleware.bot_detection import CRAWLERS, KINDS

router = APIRouter(prefix="/api/stats", tags=["analytics"])


def _owned_domain_filter(publisher_id: str) -> tuple[str, tuple[str]]:
    """Return a reusable SQL ownership predicate for request-backed analytics."""
    return "domain_id IN (SELECT id FROM domains WHERE publisher_id=?)", (publisher_id,)


@router.get("/overview")
def overview(auth: dict = Depends(require_auth)):
    """Monthly summary: requests, bots, blocked, allowed AI crawlers."""
    from datetime import datetime
    month = datetime.now().strftime("%Y-%m")

    predicate, owner = _owned_domain_filter(auth["sub"])
    with get_db() as db:
        total   = db.execute(f"SELECT COUNT(*) FROM requests WHERE {predicate} AND timestamp LIKE ?", owner + (f"{month}%",)).fetchone()[0]
        bots    = db.execute(f"SELECT COUNT(*) FROM requests WHERE {predicate} AND is_bot=1 AND timestamp LIKE ?", owner + (f"{month}%",)).fetchone()[0]
        blocked = db.execute(f"SELECT COUNT(*) FROM requests WHERE {predicate} AND action='block' AND timestamp LIKE ?", owner + (f"{month}%",)).fetchone()[0]
        crawlers_allowed = db.execute(f"SELECT COUNT(*) FROM requests WHERE {predicate} AND crawler_name IS NOT NULL AND action='allow' AND timestamp LIKE ?", owner + (f"{month}%",)).fetchone()[0]

    return {
        "total_requests":       total,
        "bot_requests":         bots,
        "human_requests":       total - bots,
        "bot_percentage":       round((bots / total * 100) if total else 0, 1),
        "blocked":              blocked,
        "crawlers_allowed":     crawlers_allowed,
        "period":               month,
    }


@router.get("/traffic")
def traffic(days: int = Query(30, ge=7, le=90), auth: dict = Depends(require_auth)):
    """Daily traffic breakdown for chart: humans, bots, blocked."""
    with get_db() as db:
        rows = db.execute("""
            SELECT
                DATE(timestamp)                                                   AS date,
                SUM(CASE WHEN is_bot=0              THEN 1 ELSE 0 END)            AS humans,
                SUM(CASE WHEN is_bot=1 AND action!='block' THEN 1 ELSE 0 END)    AS bots,
                SUM(CASE WHEN action='block'        THEN 1 ELSE 0 END)            AS blocked
            FROM requests
            WHERE domain_id IN (SELECT id FROM domains WHERE publisher_id=?)
              AND DATE(timestamp) >= DATE('now', ?)
            GROUP BY DATE(timestamp)
            ORDER BY date ASC
        """, (auth["sub"], f"-{days} days",)).fetchall()
    return [dict(r) for r in rows]


@router.get("/crawlers")
def crawlers(auth: dict = Depends(require_auth)):
    """Per-crawler breakdown: requests, action, risk, last seen."""
    with get_db() as db:
        rows = db.execute("""
            SELECT
                crawler_name                              AS name,
                company,
                risk,
                action,
                COUNT(*)                                  AS requests,
                MAX(timestamp)                            AS last_seen
            FROM requests
            WHERE domain_id IN (SELECT id FROM domains WHERE publisher_id=?)
              AND is_bot=1 AND crawler_name IS NOT NULL
            GROUP BY crawler_name
            ORDER BY requests DESC
        """, (auth["sub"],)).fetchall()
    return [dict(r) for r in rows]


@router.get("/top-pages")
def top_pages(limit: int = Query(10, le=50), auth: dict = Depends(require_auth)):
    """Most-scraped pages with visit counts."""
    with get_db() as db:
        rows = db.execute("""
            SELECT
                path,
                COUNT(*)                                  AS total_visits,
                SUM(CASE WHEN is_bot=1 THEN 1 ELSE 0 END) AS bot_visits
            FROM requests
            WHERE domain_id IN (SELECT id FROM domains WHERE publisher_id=?)
              AND path IS NOT NULL
            GROUP BY path
            ORDER BY bot_visits DESC
            LIMIT ?
        """, (auth["sub"], limit)).fetchall()
    return [dict(r) for r in rows]


@router.get("/waf")
def waf_stats(auth: dict = Depends(require_auth)):
    """WAF event summary for the publisher's domains only."""
    with get_db() as db:
        rows = db.execute("""
            SELECT rule_name, severity, COUNT(*) AS count, MAX(timestamp) AS last_seen
            FROM waf_events
            WHERE domain_id IN (SELECT id FROM domains WHERE publisher_id=?)
            GROUP BY rule_name
            ORDER BY count DESC
        """, (auth["sub"],)).fetchall()
        total = db.execute(
            "SELECT COUNT(*) FROM waf_events WHERE domain_id IN (SELECT id FROM domains WHERE publisher_id=?)",
            (auth["sub"],),
        ).fetchone()[0]
    return {"total_blocked": total, "by_rule": [dict(r) for r in rows]}


# ─────────────────────────────────────────────────────────────────
# RAW REQUEST LOG — separate prefix, mounted alongside stats router
# ─────────────────────────────────────────────────────────────────

log_router = APIRouter(prefix="/api/requests", tags=["analytics"])


@log_router.get("/log")
def request_log(
    page: int = Query(1, ge=1),
    limit: int = Query(20, ge=1, le=100),
    auth: dict = Depends(require_auth),
):
    """Paginated raw request log powering the dashboard's live traffic view."""
    offset = (page - 1) * limit

    with get_db() as db:
        total = db.execute(
            "SELECT COUNT(*) FROM requests WHERE domain_id IN (SELECT id FROM domains WHERE publisher_id=?)",
            (auth["sub"],),
        ).fetchone()[0]
        rows = db.execute("""
            SELECT id, timestamp, domain_id, ip, path, method, user_agent,
                   is_bot, crawler_name, company, risk, action,
                   response_ms, status_code, country_code
            FROM requests
            WHERE domain_id IN (SELECT id FROM domains WHERE publisher_id=?)
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?
        """, (auth["sub"], limit, offset)).fetchall()

    return {
        "requests": [dict(r) for r in rows],
        "total":    total,
        "page":     page,
        "limit":    limit,
    }


@router.get("/live")
def live(
    after_id: int = Query(0, ge=0, description="Only return requests newer than this id"),
    limit: int = Query(50, ge=1, le=200),
    domain_id: str | None = Query(None),
    show: str = Query("ai", pattern="^(ai|agents|blocked|all)$"),
    auth: dict = Depends(require_auth),
):
    """Requests for the Live page, newest first. Poll it with after_id set to the
    last_id you got back to get only what is new; if `more` is true, poll again
    straight away.

    show: ai       named AI crawlers and agents (default)
          agents   only bots that act for a person: assistants, browser agents, coding agents
          blocked  anything the bouncer refused
          all      every request, humans included
    """
    predicate, params = _owned_domain_filter(auth["sub"])
    where = [predicate, "id > ?"]
    args: list = list(params) + [after_id]
    if domain_id:
        where.append("domain_id = ?")
        args.append(domain_id)
    if show == "ai":
        where.append("crawler_name IS NOT NULL")
    elif show == "agents":
        names = [n for n, i in CRAWLERS.items() if i.get("kind") in ("assistant", "agent", "coding_agent")]
        where.append(f"crawler_name IN ({','.join('?' * len(names))})")
        args.extend(names)
    elif show == "blocked":
        where.append("action = 'block'")

    # First load (after_id=0): the newest `limit` rows. Later polls: the oldest
    # rows after after_id first, so a burst bigger than `limit` is picked up over
    # the next polls instead of being skipped. `more` says another poll would
    # return rows right away.
    order = "DESC" if after_id == 0 else "ASC"
    with get_db() as db:
        rows = db.execute(
            "SELECT id, timestamp, domain_id, path, method, user_agent, is_bot, crawler_name, "
            "company, action, status_code, response_ms FROM requests "
            f"WHERE {' AND '.join(where)} ORDER BY id {order} LIMIT ?",
            tuple(args) + (limit,),
        ).fetchall()
    if order == "ASC":
        rows = list(reversed(rows))

    items = []
    for r in rows:
        item = dict(r)
        kind = CRAWLERS.get(item["crawler_name"] or "", {}).get("kind")
        item["kind"] = kind
        item["kind_label"] = KINDS.get(kind) if kind else ("Unknown bot" if item["is_bot"] else "Human")
        items.append(item)
    return {
        "items": items,                      # newest first
        "last_id": items[0]["id"] if items else after_id,
        "more": after_id > 0 and len(items) == limit,
    }
