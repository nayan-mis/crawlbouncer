/**
 * crawlbouncer: tiny adapters that ask your CrawlBouncer server what to do
 * with each request (POST /v1/decide) and enforce the answer.
 *
 * No dependencies. Works anywhere there is a global fetch: Node 18+, Bun,
 * Deno, Cloudflare Workers, Vercel Edge, Next.js middleware.
 *
 *   import { nextMiddleware } from 'crawlbouncer'
 *   export const middleware = nextMiddleware({ edgeKey: process.env.CB_EDGE_KEY, apiBase: 'https://cb.example.com' })
 *
 * The edge key belongs on your server only. Never ship it to a browser.
 */

const DEFAULTS = {
  apiBase: 'http://localhost:8000',
  timeoutMs: 1500,
  failOpen: false,
  cacheTtlMs: 60_000,
  cacheSize: 1000,
  skipPaths: [],
}

const BLOCK_MESSAGE = 'Access denied by CrawlBouncer bot policy.'

function resolveOptions(opts) {
  const o = { ...DEFAULTS, ...(opts || {}) }
  if (!o.edgeKey) {
    throw new Error('crawlbouncer: edgeKey is required (the key shown once when you added the domain as bolt-on)')
  }
  o.apiBase = String(o.apiBase).replace(/\/+$/, '')
  return o
}

/** A small time-limited cache, so a crawler hitting the same page twice in a
 * minute costs one lookup. Keyed by user agent + path (the only inputs the
 * crawler rules use). Humans are cached too, which is most of your traffic. */
class DecisionCache {
  constructor(ttlMs, size) {
    this.ttlMs = ttlMs
    this.size = size
    this.map = new Map()
  }
  get(key) {
    const hit = this.map.get(key)
    if (!hit) return undefined
    if (hit.expires < Date.now()) { this.map.delete(key); return undefined }
    return hit.value
  }
  set(key, value) {
    if (this.ttlMs <= 0) return
    if (this.map.size >= this.size) this.map.delete(this.map.keys().next().value)
    this.map.set(key, { value, expires: Date.now() + this.ttlMs })
  }
}

/**
 * Create a client. `client.decide({ path, userAgent, ip })` resolves to
 * `{ action: 'allow' | 'block', crawlerName, company, kind, source }`.
 *
 * source is 'api', 'cache', 'skipped' (path in skipPaths) or 'fallback'
 * (the server could not be reached; action follows failOpen).
 */
export function createClient(opts) {
  const o = resolveOptions(opts)
  const doFetch = o.fetch || globalThis.fetch
  if (typeof doFetch !== 'function') {
    throw new Error('crawlbouncer: no fetch available; pass one as options.fetch')
  }
  const cache = new DecisionCache(o.cacheTtlMs, o.cacheSize)

  async function decide({ path = '/', userAgent = '', ip = '' } = {}) {
    if (o.skipPaths.some((p) => path === p || path.startsWith(p.endsWith('/') ? p : `${p}/`))) {
      return { action: 'allow', crawlerName: null, company: null, kind: null, source: 'skipped' }
    }
    const key = `${userAgent}\u0000${path}`
    const cached = cache.get(key)
    if (cached) return { ...cached, source: 'cache' }

    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), o.timeoutMs)
    try {
      const res = await doFetch(`${o.apiBase}/v1/decide`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Edge-Key': o.edgeKey },
        body: JSON.stringify({ path, user_agent: userAgent, ip }),
        signal: controller.signal,
      })
      if (!res.ok) return fallback(`decide answered HTTP ${res.status}`)
      const body = await res.json()
      if (body.action !== 'allow' && body.action !== 'block') {
        return fallback(`unrecognised action ${JSON.stringify(body.action)}`)
      }
      const decision = {
        action: body.action,
        crawlerName: body.crawler_name ?? null,
        company: body.company ?? null,
        kind: body.kind ?? null,
      }
      cache.set(key, decision)
      return { ...decision, source: 'api' }
    } catch (err) {
      return fallback(err && err.name === 'AbortError' ? 'timed out' : String(err && err.message || err))
    } finally {
      clearTimeout(timer)
    }
  }

  function fallback(reason) {
    if (typeof o.onError === 'function') {
      try { o.onError(new Error(`crawlbouncer: ${reason}`)) } catch { /* never let a logger break a request */ }
    }
    return { action: o.failOpen ? 'allow' : 'block', crawlerName: null, company: null, kind: null, source: 'fallback', reason }
  }

  return { decide, options: o }
}

/** Best guess at the visitor's IP from a Fetch API Request. Only trust these
 * headers when your platform sets them (Cloudflare, Vercel and most proxies do). */
export function clientIp(request) {
  const h = request.headers
  const cf = h.get('cf-connecting-ip')
  if (cf) return cf
  const real = h.get('x-real-ip')
  if (real) return real
  const fwd = h.get('x-forwarded-for')
  return fwd ? fwd.split(',')[0].trim() : ''
}

function blockedResponse(decision, o) {
  if (typeof o.onBlock === 'function') return o.onBlock(decision)
  return new Response(BLOCK_MESSAGE, {
    status: decision.source === 'fallback' ? 503 : 403,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
  })
}

/** Decide for a Fetch API Request. Resolves to a Response when the request
 * should be refused, or undefined when it may go on. */
export async function check(client, request) {
  const url = new URL(request.url)
  const decision = await client.decide({
    path: url.pathname,
    userAgent: request.headers.get('user-agent') || '',
    ip: clientIp(request),
  })
  if (decision.action === 'allow') return undefined
  return blockedResponse(decision, client.options)
}

/**
 * Next.js middleware (works in the Edge and Node runtimes, no `next` import needed).
 *
 *   // middleware.js
 *   import { nextMiddleware } from 'crawlbouncer'
 *   export const middleware = nextMiddleware({ edgeKey: process.env.CB_EDGE_KEY, apiBase: process.env.CB_API })
 *   export const config = { matcher: ['/((?!_next/|favicon.ico).*)'] }
 *
 * Returning undefined lets Next.js carry on to your page.
 */
export function nextMiddleware(opts) {
  const client = createClient(opts)
  return (request) => check(client, request)
}

/**
 * Wrap any Fetch API handler: Cloudflare Workers, Vercel functions, Bun.serve,
 * Deno.serve, Hono's app.fetch.
 *
 *   export default { fetch: withCrawlBouncer(app.fetch, (env) => ({ edgeKey: env.CB_EDGE_KEY, apiBase: env.CB_API })) }
 *
 * opts may be an object or a function of the Workers `env`, called once.
 */
export function withCrawlBouncer(handler, opts) {
  let client = typeof opts === 'function' ? null : createClient(opts)
  return async function crawlbouncerFetch(request, env, ctx) {
    if (!client) client = createClient(opts(env))
    const refused = await check(client, request)
    return refused || handler(request, env, ctx)
  }
}

/**
 * Express / Connect middleware.
 *
 *   import { express as crawlbouncer } from 'crawlbouncer'
 *   app.use(crawlbouncer({ edgeKey: process.env.CB_EDGE_KEY }))
 *
 * Set `app.set('trust proxy', ...)` if you are behind a proxy, so req.ip is the visitor.
 */
export function express(opts) {
  const client = createClient(opts)
  return async function crawlbouncerExpress(req, res, next) {
    let decision
    try {
      decision = await client.decide({
        path: req.path || (req.url || '/').split('?')[0],
        userAgent: (req.get ? req.get('user-agent') : req.headers['user-agent']) || '',
        ip: req.ip || '',
      })
    } catch (err) {
      return next(err)
    }
    if (decision.action === 'allow') return next()
    if (typeof client.options.onBlock === 'function') return client.options.onBlock(decision, req, res)
    res.statusCode = decision.source === 'fallback' ? 503 : 403
    res.setHeader('content-type', 'text/plain; charset=utf-8')
    res.setHeader('cache-control', 'no-store')
    res.end(BLOCK_MESSAGE)
  }
}
