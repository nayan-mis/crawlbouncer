# Changelog

## Unreleased

- **One-line adapters**, one file each with no dependencies:
  `integrations/js` for Next.js middleware, Express, Cloudflare Workers, Vercel, Bun, Deno and Hono;
  `integrations/python` for FastAPI/Starlette (ASGI) and Flask/Django (WSGI).
  Both cache decisions, time out fast and let you choose fail-open or fail-closed.
- **Live page** in the dashboard: every AI crawler and agent as it arrives, with filters for all AI,
  agents only and blocked. Backed by `GET /api/stats/live?after_id=...`.
- **Agents, not only scrapers.** Every known bot now has a `kind`: training scraper, AI search,
  assistant fetch, browser agent or coding agent. Shown on the Crawlers and Live pages and returned
  by `POST /v1/decide`.
- **21 new signatures**, including ChatGPT Agent, Claude Agent, Claude Code, Codex, Cursor, Devin,
  Gemini CLI, Google Agent, Manus, Kimi Agent, DeepSeekBot, DuckAssistBot and MistralAI-User.
  Names and purposes checked against operators' docs and the MIT-licensed ai.robots.txt list.
- New issue template for asking to add a crawler or agent; CONTRIBUTING explains how.

## 0.1.0: first open-source release

- Self-hosted gateway for AI crawlers: `allow` or `block`, per crawler and per path
- Reverse-proxy mode and bolt-on mode (`POST /v1/decide`)
- Web firewall, rate limiting, flood detection, IP reputation, optional anomaly detection
- Dashboard, robots.txt generator, optional Agent Mirror
- Two-factor login, team members, audit log
- Safer defaults: closed signups after the first account, random secret if none set,
  reset tokens never returned by the API
