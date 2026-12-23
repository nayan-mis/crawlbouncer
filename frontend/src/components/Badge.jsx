import { actionBadgeClass, actionBadgeLabel } from '../lib/format'

export function ActionBadge({ action }) {
  return <span className={`badge ${actionBadgeClass(action)}`}>{actionBadgeLabel(action)}</span>
}

export function StatusBadge({ ok, yes = 'Verified', no = 'Pending' }) {
  return <span className={`badge ${ok ? 'b-green' : 'b-neutral'}`}>{ok ? yes : no}</span>
}

export function ModeBadge({ mode }) {
  return mode === 'bolt_on'
    ? <span className="badge b-blue">Bolt-on</span>
    : <span className="badge b-neutral">Reverse proxy</span>
}

const SEVERITY = { critical: ['b-red', 'Critical'], high: ['b-amber', 'High'], medium: ['b-blue', 'Medium'], low: ['b-neutral', 'Low'] }

export function SeverityBadge({ severity }) {
  const [cls, label] = SEVERITY[severity] || ['b-neutral', severity]
  return <span className={`badge ${cls}`}>{label}</span>
}

// What a bot is for, from the crawler registry's "kind" field.
const KIND = {
  training: ['b-amber', 'Training scraper'],
  search: ['b-blue', 'AI search'],
  assistant: ['b-neutral', 'Assistant fetch'],
  agent: ['b-purple', 'Browser agent'],
  coding_agent: ['b-purple', 'Coding agent'],
}

export function KindBadge({ kind, label }) {
  const [cls, text] = KIND[kind] || ['b-neutral', label || '—']
  return <span className={`badge ${cls}`}>{text}</span>
}
