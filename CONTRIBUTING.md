# Contributing

Thanks for helping! The short version:

1. Fork, create a branch, make your change.
2. Add or update a test if you changed behaviour.
3. Run the tests (see the README) and make sure they pass.
4. Open a pull request and say what you changed and why.

## Dev setup

```bash
# backend
cd backend && python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest tests/

# frontend
cd frontend && npm ci && npm test && npm run dev
```

More detail on how the code fits together: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Adding a crawler or agent

1. Add one line to `CRAWLERS` in `backend/app/middleware/bot_detection.py`: company, `kind`
   (`training`, `search`, `assistant`, `agent` or `coding_agent`), risk, default action and a
   lower-case regex for its User-Agent. Put specific names before broad ones; the first match wins.
2. Add its User-Agent to `KNOWN_BOT_AGENTS` in `backend/tests/test_bot_detection.py`.
3. In the pull request, link the operator's own page about the bot, or its entry in
   [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt). No source, no merge: a wrong
   pattern can block real visitors.

## Adapters

`integrations/js` and `integrations/python` are single files with no dependencies; keep them that
way. Tests: `node --test integrations/js/test/*.test.js` and `python -m pytest integrations/python/tests`.

Good first contributions: new crawler signatures, real crawler verification (IP ranges / Web Bot Auth),
Postgres support, dashboard polish, translations, and anything in `docs/KNOWN_LIMITATIONS.md`.

Be kind. We are all just trying to keep the robots out of the pantry.
