import { useEffect, useRef, useState } from 'react'
import { api } from '../api/client'
import { useDomain } from '../hooks/useDomain'
import { ActionBadge, KindBadge } from '../components/Badge'

// How often to ask for new visits. The endpoint only returns rows newer than
// the last id we have, so each poll is a small query.
export const POLL_MS = 3000
const MAX_ROWS = 200

const FILTERS = [
  { id: 'ai', label: 'All AI' },
  { id: 'agents', label: 'Agents' },
  { id: 'blocked', label: 'Blocked' },
  { id: 'all', label: 'Everything' },
]

function timeOf(ts) {
  if (!ts) return ''
  // SQLite CURRENT_TIMESTAMP is UTC without a zone marker.
  const d = new Date(ts.replace(' ', 'T') + 'Z')
  return Number.isNaN(d.getTime()) ? ts : d.toLocaleTimeString()
}

export default function Live({ refreshKey }) {
  const { currentDomain } = useDomain()
  const [show, setShow] = useState('ai')
  const [rows, setRows] = useState(null)
  const [paused, setPaused] = useState(false)
  const lastId = useRef(0)

  // Start over when the site, the filter or the refresh button changes.
  useEffect(() => {
    lastId.current = 0
    setRows(null)
  }, [currentDomain, show, refreshKey])

  useEffect(() => {
    if (!currentDomain || paused) return undefined
    let cancelled = false
    let timer = null

    // One poll at a time: the next one is scheduled only after this one ends,
    // so a slow server never gets two requests with the same after_id.
    async function poll() {
      let more = false
      try {
        const params = new URLSearchParams({
          domain_id: currentDomain.id,
          show,
          after_id: String(lastId.current),
          limit: '50',
        })
        const data = await api.get(`/api/stats/live?${params}`)
        if (cancelled) return
        if (data) {
          lastId.current = data.last_id || lastId.current
          more = Boolean(data.more)
          setRows((prev) => {
            const known = new Set((prev || []).map((r) => r.id))
            const fresh = (data.items || []).filter((r) => !known.has(r.id))
            return [...fresh, ...(prev || [])].slice(0, MAX_ROWS)
          })
        }
      } catch {
        // Network hiccup: keep what we have and try again on the next tick.
      }
      if (!cancelled) timer = setTimeout(poll, more ? 0 : POLL_MS)
    }

    poll()
    return () => { cancelled = true; clearTimeout(timer) }
  }, [currentDomain, show, paused, refreshKey])

  return (
    <>
      <div className="page-header">
        <div className="page-title">Live</div>
        <div className="page-sub">Every AI crawler and agent that reaches your site, as it happens, and what the bouncer did.</div>
      </div>

      <div className="filter-bar">
        <div className="pill-tabs" role="tablist" aria-label="Which visits to show">
          {FILTERS.map((f) => (
            <button
              key={f.id}
              role="tab"
              aria-selected={show === f.id}
              className={`pill-tab${show === f.id ? ' on' : ''}`}
              onClick={() => setShow(f.id)}
            >
              {f.label}
            </button>
          ))}
        </div>
        <button className="btn btn-default" onClick={() => setPaused((p) => !p)}>
          {paused ? 'Resume' : 'Pause'}
        </button>
        {!paused && currentDomain && (
          <span className="live-pill"><span className="live-pulse" /> Watching</span>
        )}
      </div>

      <div className="panel">
        {!currentDomain ? (
          <div className="empty" style={{ padding: 30 }}>
            <div className="empty-title">Add a domain first</div>
            <div className="empty-sub">The live view shows visits to one site at a time.</div>
          </div>
        ) : rows === null ? (
          <div className="empty" style={{ padding: 30 }}>Loading…</div>
        ) : rows.length === 0 ? (
          <div className="empty" style={{ padding: 30 }}>
            <div className="empty-title">Nothing yet</div>
            <div className="empty-sub">New visits show up here within a few seconds. Try the curl test in the README to see one.</div>
          </div>
        ) : (
          <div className="tbl-wrap">
            <table>
              <thead><tr><th>Time</th><th>Who</th><th>What it is</th><th>Path</th><th>Bouncer</th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id}>
                    <td className="mono" style={{ color: 'var(--t2)' }}>{timeOf(r.timestamp)}</td>
                    <td className="t1">
                      {r.crawler_name || (r.is_bot ? 'Unknown bot' : 'Human')}
                      {r.company && <span style={{ color: 'var(--t3)', marginLeft: 6 }}>{r.company}</span>}
                    </td>
                    <td><KindBadge kind={r.kind} label={r.kind_label} /></td>
                    <td className="mono" title={r.path}>{r.path}</td>
                    <td><ActionBadge action={r.action} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  )
}
