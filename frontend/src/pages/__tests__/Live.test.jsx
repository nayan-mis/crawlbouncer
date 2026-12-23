import { describe, it, expect, vi, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import Live from '../Live'
import { DomainProvider } from '../../hooks/useDomain'

const DOMAIN = { id: 'dom-1', domain: 'mysite.com', integration_mode: 'bolt_on' }

const ITEMS = [
  { id: 2, timestamp: '2026-12-23 20:00:05', path: '/docs', is_bot: 1, crawler_name: 'Claude-Code',
    company: 'Anthropic', kind: 'coding_agent', kind_label: 'Coding agent', action: 'allow' },
  { id: 1, timestamp: '2026-12-23 20:00:01', path: '/blog', is_bot: 1, crawler_name: 'GPTBot',
    company: 'OpenAI', kind: 'training', kind_label: 'Training scraper', action: 'block' },
]

function mockFetch(liveBody) {
  const calls = []
  global.fetch = vi.fn((url) => {
    calls.push(url)
    const body = url.startsWith('/api/domains/') ? [DOMAIN]
      : url.startsWith('/api/stats/live') ? liveBody(url)
      : null
    return Promise.resolve({ status: 200, ok: true, json: () => Promise.resolve(body) })
  })
  return calls
}

afterEach(() => { vi.restoreAllMocks() })

describe('Live page', () => {
  it('shows each AI visit with what it is and what the bouncer did', async () => {
    mockFetch((url) => (url.includes('after_id=0') ? { items: ITEMS, last_id: 2 } : { items: [], last_id: 2 }))
    render(<DomainProvider><Live /></DomainProvider>)

    await waitFor(() => expect(screen.getByText('Claude-Code')).toBeInTheDocument())
    expect(screen.getByText('GPTBot')).toBeInTheDocument()
    expect(screen.getByText('Coding agent')).toBeInTheDocument()
    expect(screen.getByText('Training scraper')).toBeInTheDocument()
    expect(screen.getByText('Block')).toBeInTheDocument()
    expect(screen.getByText('Allow')).toBeInTheDocument()
  })

  it('asks only for the agents filter when Agents is picked', async () => {
    const calls = mockFetch(() => ({ items: [], last_id: 0 }))
    render(<DomainProvider><Live /></DomainProvider>)

    await waitFor(() => expect(screen.getByText('Nothing yet')).toBeInTheDocument())
    fireEvent.click(screen.getByRole('tab', { name: 'Agents' }))
    await waitFor(() => expect(calls.some((u) => u.includes('show=agents'))).toBe(true))
    expect(calls.filter((u) => u.startsWith('/api/stats/live')).every((u) => u.includes('domain_id=dom-1'))).toBe(true)
  })
})
