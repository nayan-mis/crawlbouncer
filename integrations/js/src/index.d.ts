export type Kind = 'training' | 'search' | 'assistant' | 'agent' | 'coding_agent'

export interface Decision {
  action: 'allow' | 'block'
  crawlerName: string | null
  company: string | null
  kind: Kind | null
  /** api: fresh answer; cache: reused; skipped: path in skipPaths; fallback: server unreachable */
  source: 'api' | 'cache' | 'skipped' | 'fallback'
  reason?: string
}

export interface Options {
  /** The edge key shown once when you add the domain in bolt-on mode. Server-side only. */
  edgeKey: string
  /** Where your CrawlBouncer server runs. Default http://localhost:8000 */
  apiBase?: string
  /** Give up on the server after this long. Default 1500 */
  timeoutMs?: number
  /** If the server can't be reached: true lets everything in, false (default) refuses with 503. */
  failOpen?: boolean
  /** Reuse a decision for the same user agent + path for this long. 0 turns caching off. Default 60000 */
  cacheTtlMs?: number
  /** Most decisions kept in the cache. Default 1000 */
  cacheSize?: number
  /** Paths never sent to the server (health checks, static files). */
  skipPaths?: string[]
  /** Called when the server can't be reached or answers something unexpected. */
  onError?: (err: Error) => void
  /** Build your own refusal. Fetch adapters expect a Response; Express gets (decision, req, res). */
  onBlock?: (decision: Decision, ...rest: any[]) => any
  /** Custom fetch, e.g. for tests. Defaults to globalThis.fetch. */
  fetch?: typeof fetch
}

export interface Client {
  decide(input: { path?: string; userAgent?: string; ip?: string }): Promise<Decision>
  options: Required<Pick<Options, 'apiBase' | 'timeoutMs' | 'failOpen' | 'cacheTtlMs' | 'cacheSize' | 'skipPaths'>> & Options
}

export function createClient(opts: Options): Client
export function clientIp(request: Request): string
export function check(client: Client, request: Request): Promise<Response | undefined>
export function nextMiddleware(opts: Options): (request: Request) => Promise<Response | undefined>
export function withCrawlBouncer<E = unknown, C = unknown>(
  handler: (request: Request, env: E, ctx: C) => Response | Promise<Response>,
  opts: Options | ((env: E) => Options),
): (request: Request, env: E, ctx: C) => Promise<Response>
export function express(opts: Options): (req: any, res: any, next: (err?: unknown) => void) => Promise<void>
