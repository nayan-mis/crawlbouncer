# crawlbouncer (JavaScript)

Add CrawlBouncer to a JavaScript app in one line. Each request is checked
against your CrawlBouncer server (`POST /v1/decide`), and blocked AI crawlers
get a 403 before your page code runs.

No dependencies. Works anywhere with a global `fetch`: Node 18+, Bun, Deno,
Cloudflare Workers, Vercel Edge and Next.js middleware.

> Not on npm yet. Until it is published, copy [`src/index.js`](src/index.js)
> (one file, no dependencies) into your project and import from that path.

First add your site in the CrawlBouncer dashboard as **bolt-on**. It shows an
**edge key** once. Keep it in a server-side environment variable such as
`CB_EDGE_KEY`. Never put it in browser code.

## Next.js

```js
// middleware.js (or middleware.ts)
import { nextMiddleware } from 'crawlbouncer'

export const middleware = nextMiddleware({
  edgeKey: process.env.CB_EDGE_KEY,
  apiBase: process.env.CB_API,   // e.g. https://cb.yoursite.com
})

export const config = { matcher: ['/((?!_next/|favicon.ico).*)'] }
```

## Cloudflare Workers, Hono, Bun, Deno

```js
import { withCrawlBouncer } from 'crawlbouncer'

export default {
  fetch: withCrawlBouncer(
    (request, env, ctx) => fetch(request),               // your handler, or app.fetch for Hono
    (env) => ({ edgeKey: env.CB_EDGE_KEY, apiBase: env.CB_API }),
  ),
}
```

`Bun.serve({ fetch: withCrawlBouncer(handler, opts) })` and
`Deno.serve(withCrawlBouncer(handler, opts))` work the same way.

## Vercel functions (Fetch API style)

```js
import { withCrawlBouncer } from 'crawlbouncer'

const handler = async (request) => new Response('hello')
export const GET = withCrawlBouncer(handler, { edgeKey: process.env.CB_EDGE_KEY, apiBase: process.env.CB_API })
```

## Express

```js
import express from 'express'
import { express as crawlbouncer } from 'crawlbouncer'

const app = express()
app.set('trust proxy', 1)        // only if you sit behind a proxy, so req.ip is the visitor
app.use(crawlbouncer({ edgeKey: process.env.CB_EDGE_KEY, apiBase: process.env.CB_API }))
```

## Anything else

```js
import { createClient } from 'crawlbouncer'

const cb = createClient({ edgeKey: process.env.CB_EDGE_KEY })
const d = await cb.decide({ path: '/pricing', userAgent: ua, ip })
// d.action: 'allow' | 'block'
// d.crawlerName: 'GPTBot', d.company: 'OpenAI'
// d.kind: 'training' | 'search' | 'assistant' | 'agent' | 'coding_agent'
```

## Options

| Option | Default | What it does |
|---|---|---|
| `edgeKey` | required | The bolt-on key from the dashboard |
| `apiBase` | `http://localhost:8000` | Where your CrawlBouncer server runs |
| `timeoutMs` | `1500` | Give up on the server after this long |
| `failOpen` | `false` | If the server can't be reached: `false` refuses with 503, `true` lets everyone in (blocked crawlers too) |
| `cacheTtlMs` | `60000` | Reuse a decision for the same user agent and path. `0` turns it off |
| `cacheSize` | `1000` | Most decisions kept |
| `skipPaths` | `[]` | Paths never checked, e.g. `['/health', '/_next/']` |
| `onError(err)` | none | Called when the server can't be reached or answers oddly |
| `onBlock(decision, ...)` | none | Build your own refusal (a `Response` for fetch adapters; `(decision, req, res)` for Express) |
| `fetch` | `globalThis.fetch` | Your own fetch, for tests |

A wrong edge key looks like an outage: every request falls back (503 when
fail-closed), and `onError` reports `decide answered HTTP 401`.

Fail-open or fail-closed is a real choice. Closed blocks real crawlers during an
outage; open lets every crawler in. Pick it on purpose.

## Tests

```bash
node --test test/*.test.js
```
