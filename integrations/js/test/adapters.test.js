import { test } from 'node:test'
import assert from 'node:assert/strict'
import http from 'node:http'
import { createClient, nextMiddleware, withCrawlBouncer, express, clientIp } from '../src/index.js'

/** A fake /v1/decide that blocks GPTBot, records what it was sent, and
 * counts calls. */
function fakeDecide({ status = 200, body } = {}) {
  const calls = []
  const fetch = async (url, init) => {
    const sent = JSON.parse(init.body)
    calls.push({ url, headers: init.headers, sent })
    if (status !== 200) return new Response('nope', { status })
    const answer = body ?? (/gptbot/i.test(sent.user_agent)
      ? { action: 'block', is_bot: true, crawler_name: 'GPTBot', company: 'OpenAI', kind: 'training' }
      : /claude-code/i.test(sent.user_agent)
        ? { action: 'allow', is_bot: true, crawler_name: 'Claude-Code', company: 'Anthropic', kind: 'coding_agent' }
        : { action: 'allow', is_bot: false })
    return Response.json(answer)
  }
  return { fetch, calls }
}

const base = { edgeKey: 'k_test', apiBase: 'https://cb.example.com/' }

test('requires an edge key', () => {
  assert.throws(() => createClient({}), /edgeKey is required/)
})

test('sends path, user agent and ip with the edge key, and maps the answer', async () => {
  const f = fakeDecide()
  const client = createClient({ ...base, fetch: f.fetch })
  const d = await client.decide({ path: '/docs', userAgent: 'claude-code/2.1', ip: '203.0.113.5' })
  assert.equal(d.action, 'allow')
  assert.equal(d.crawlerName, 'Claude-Code')
  assert.equal(d.kind, 'coding_agent')
  assert.equal(d.source, 'api')
  assert.equal(f.calls[0].url, 'https://cb.example.com/v1/decide')
  assert.equal(f.calls[0].headers['X-Edge-Key'], 'k_test')
  assert.deepEqual(f.calls[0].sent, { path: '/docs', user_agent: 'claude-code/2.1', ip: '203.0.113.5' })
})

test('caches the same user agent and path, not other paths', async () => {
  const f = fakeDecide()
  const client = createClient({ ...base, fetch: f.fetch })
  await client.decide({ path: '/a', userAgent: 'GPTBot/1.1' })
  const again = await client.decide({ path: '/a', userAgent: 'GPTBot/1.1' })
  await client.decide({ path: '/b', userAgent: 'GPTBot/1.1' })
  assert.equal(again.source, 'cache')
  assert.equal(again.action, 'block')
  assert.equal(f.calls.length, 2)
})

test('cacheTtlMs: 0 turns the cache off', async () => {
  const f = fakeDecide()
  const client = createClient({ ...base, fetch: f.fetch, cacheTtlMs: 0 })
  await client.decide({ path: '/a', userAgent: 'x' })
  await client.decide({ path: '/a', userAgent: 'x' })
  assert.equal(f.calls.length, 2)
})

test('skipPaths never calls the server', async () => {
  const f = fakeDecide()
  const client = createClient({ ...base, fetch: f.fetch, skipPaths: ['/health', '/_next/'] })
  assert.equal((await client.decide({ path: '/health', userAgent: 'GPTBot' })).source, 'skipped')
  assert.equal((await client.decide({ path: '/_next/static/a.js', userAgent: 'GPTBot' })).source, 'skipped')
  assert.equal((await client.decide({ path: '/healthy', userAgent: 'GPTBot' })).action, 'block')
  assert.equal(f.calls.length, 1)
})

test('server down: refuses by default, lets in with failOpen, and reports the error', async () => {
  const errors = []
  const down = async () => { throw new Error('ECONNREFUSED') }
  const closed = createClient({ ...base, fetch: down, onError: (e) => errors.push(e.message) })
  const open = createClient({ ...base, fetch: down, failOpen: true })
  const d = await closed.decide({ path: '/', userAgent: 'x' })
  assert.equal(d.action, 'block')
  assert.equal(d.source, 'fallback')
  assert.match(errors[0], /ECONNREFUSED/)
  assert.equal((await open.decide({ path: '/', userAgent: 'x' })).action, 'allow')
})

test('fallback decisions are not cached', async () => {
  let up = false
  const f = fakeDecide()
  const flaky = async (url, init) => { if (!up) throw new Error('down'); return f.fetch(url, init) }
  const client = createClient({ ...base, fetch: flaky })
  assert.equal((await client.decide({ path: '/', userAgent: 'x' })).source, 'fallback')
  up = true
  assert.equal((await client.decide({ path: '/', userAgent: 'x' })).source, 'api')
})

test('an HTTP error or an unknown action falls back instead of guessing', async () => {
  const bad = createClient({ ...base, fetch: fakeDecide({ status: 500 }).fetch })
  assert.equal((await bad.decide({ path: '/' })).source, 'fallback')
  const weird = createClient({ ...base, fetch: fakeDecide({ body: { action: 'maybe' } }).fetch })
  assert.equal((await weird.decide({ path: '/' })).source, 'fallback')
})

test('times out a slow server', async () => {
  const slow = (url, init) => new Promise((_, reject) => {
    init.signal.addEventListener('abort', () => reject(Object.assign(new Error('aborted'), { name: 'AbortError' })))
  })
  const client = createClient({ ...base, fetch: slow, timeoutMs: 20, failOpen: true })
  const d = await client.decide({ path: '/' })
  assert.equal(d.reason, 'timed out')
  assert.equal(d.action, 'allow')
})

test('clientIp prefers Cloudflare, then x-real-ip, then the first x-forwarded-for', () => {
  const r = (h) => new Request('https://s.test/', { headers: h })
  assert.equal(clientIp(r({ 'cf-connecting-ip': '1.1.1.1', 'x-real-ip': '2.2.2.2' })), '1.1.1.1')
  assert.equal(clientIp(r({ 'x-real-ip': '2.2.2.2' })), '2.2.2.2')
  assert.equal(clientIp(r({ 'x-forwarded-for': '3.3.3.3, 10.0.0.1' })), '3.3.3.3')
  assert.equal(clientIp(r({})), '')
})

test('Next.js middleware: 403 for a blocked crawler, undefined (carry on) otherwise', async () => {
  const f = fakeDecide()
  const mw = nextMiddleware({ ...base, fetch: f.fetch })
  const blocked = await mw(new Request('https://s.test/blog/post?x=1', { headers: { 'user-agent': 'GPTBot/1.1', 'x-forwarded-for': '9.9.9.9' } }))
  assert.equal(blocked.status, 403)
  assert.equal(f.calls[0].sent.path, '/blog/post')
  assert.equal(f.calls[0].sent.ip, '9.9.9.9')
  const human = await mw(new Request('https://s.test/', { headers: { 'user-agent': 'Mozilla/5.0 Chrome/124' } }))
  assert.equal(human, undefined)
})

test('withCrawlBouncer wraps a Workers-style handler and reads options from env once', async () => {
  const f = fakeDecide()
  let built = 0
  const handler = withCrawlBouncer(async () => new Response('page'), (env) => { built++; return { edgeKey: env.KEY, fetch: f.fetch } })
  const env = { KEY: 'k_env' }
  const ok = await handler(new Request('https://s.test/', { headers: { 'user-agent': 'claude-code/2' } }), env, {})
  assert.equal(await ok.text(), 'page')
  const no = await handler(new Request('https://s.test/x', { headers: { 'user-agent': 'GPTBot' } }), env, {})
  assert.equal(no.status, 403)
  assert.equal(built, 1)
  assert.equal(f.calls[0].headers['X-Edge-Key'], 'k_env')
})

test('a custom onBlock response is used', async () => {
  const f = fakeDecide()
  const mw = nextMiddleware({ ...base, fetch: f.fetch, onBlock: (d) => new Response(`no ${d.crawlerName}`, { status: 451 }) })
  const res = await mw(new Request('https://s.test/', { headers: { 'user-agent': 'GPTBot' } }))
  assert.equal(res.status, 451)
  assert.equal(await res.text(), 'no GPTBot')
})

test('server unreachable gives 503, not 403, so it reads as an outage', async () => {
  const mw = nextMiddleware({ ...base, fetch: async () => { throw new Error('down') } })
  const res = await mw(new Request('https://s.test/', { headers: { 'user-agent': 'x' } }))
  assert.equal(res.status, 503)
})

test('express middleware works on a real Node HTTP server', async () => {
  const f = fakeDecide()
  const mw = express({ ...base, fetch: f.fetch })
  const server = http.createServer((req, res) => {
    req.ip = '198.51.100.7'
    mw(req, res, () => { res.end('page') })
  })
  await new Promise((r) => server.listen(0, r))
  const { port } = server.address()
  try {
    const human = await fetch(`http://127.0.0.1:${port}/home?q=1`, { headers: { 'user-agent': 'Mozilla/5.0' } })
    assert.equal(await human.text(), 'page')
    const bot = await fetch(`http://127.0.0.1:${port}/home`, { headers: { 'user-agent': 'GPTBot/1.1' } })
    assert.equal(bot.status, 403)
    assert.equal(f.calls[0].sent.path, '/home')
    assert.equal(f.calls[0].sent.ip, '198.51.100.7')
  } finally {
    server.close()
  }
})
