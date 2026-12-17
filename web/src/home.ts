// SPDX-License-Identifier: AGPL-3.0-or-later

import { loadAgentSkill, loadGateway } from './desktop.ts'
import { icon } from './icons.ts'
import { loadWatchlist } from './watchlist.ts'
import { api, ApiError, type Account } from './api.ts'
import { columns, count, when, type Blocks, type FailOpen } from './dashboards.ts'
import type { AuditPage } from './decisions.ts'
import type { Token } from './developer-tokens.ts'
import { queueHref } from './exception-queue.ts'
import type { Exception } from './exceptions.ts'
import { draw, type Page } from './request-page.ts'
import { refusals } from './requests.ts'
import { banner } from './shell.ts'
import { h, type El } from './tree.ts'

function link(href: string, label: string) {
  return h('a', { href, 'data-route': '' }, label, icon('arrow'))
}

function row(href: string, name: string, detail: string, action: string, at?: string) {
  return h('a', { class: 'home-row', href, 'data-route': '' },
    h('span', {}, h('strong', {}, name), h('small', {}, detail, ...(at ? [h('time', { datetime: at }, when(at) + ' UTC')] : []))),
    h('span', {}, action, icon('arrow')))
}

function list(title: string, total: number, action: El, rows: El[], scope: string) {
  return h('section', { class: 'panel home-list' },
    h('div', { class: 'dash-head' },
      h('h2', {}, icon(title.startsWith('Exceptions') ? '/exceptions' : '/requests'), title, h('span', {}, count(total))), action, h('small', {}, scope)),
    ...rows)
}

function trend(title: string, total: number, days: { day: string; values: number[] }[], mark: string, action: El, desktop?: boolean) {
  if (!total) return null
  return h('section', { class: 'panel stack home-trend' },
    h('h2', {}, icon(mark === 'mark-enforced' ? 'blocked' : 'pulse'), title),
    h('div', { class: 'line' }, h('strong', {}, count(total)), h('small', {}, desktop ? 'Last 30 days (UTC)' : 'All accounts · Last 30 days (UTC)')),
    columns('Daily ' + title.toLowerCase(), days, [{ label: title, mark }]), action)
}

function due(iso: string | undefined, now: number) {
  const remaining = iso ? Date.parse(iso) - now : 0
  return remaining > 0 && remaining <= 7 * 86_400_000
}

export async function home(me: Account, signal: AbortSignal, now = Date.now()): Promise<El> {
  const sections: Promise<El | null>[] = []
  function read<T>(path: string, label: string, view: (data: T) => El | null) {
    sections.push(api<T>(path, 'GET', undefined, signal).then(view, error => {
      if (signal.aborted || error instanceof ApiError && error.status === 401) throw error
      return banner('Could not load ' + label + '. Choose Refresh to try again.')
    }))
  }

  const review = me.permissions.includes('decide_exception')
  const personal = !me.desktop && me.permissions.includes('explain_own') && !review
  if (review) {
    read<{ exceptions: Exception[] }>('/exceptions?state=requested', 'exception requests', ({ exceptions }) => {
      const waiting = exceptions.filter(x => x.requester !== me.name).reverse()
      if (!waiting.length) return null
      return list('Exceptions to review', waiting.length, link(queueHref('requested'), 'Queue'),
        waiting.slice(0, 3).map(x => row(queueHref('requested', x.id), x.package + '@' + x.versions.join(', '),
          x.requester + ' · ' + x.repository, 'Review', x.requested_at)), 'Oldest first · Excludes your own requests')
    })
  }
  if (personal) {
    read<AuditPage>('/audit?limit=100', 'your recent refusals', ({ events }) => {
      const hits = refusals(events)
      if (!hits.length) return null
      return list('Your recent refusals', hits.length, link('/audit', 'Audit trail'),
        hits.slice(0, 3).map(({ href, event: e }) => row(href, e.package?.name ?? 'Request',
          e.version ?? 'Metadata', 'Inspect', e.at)),
        events.length === 1 ? 'In your latest event' : 'In your last ' + events.length + ' events')
    })
    read<{ exceptions: Exception[] }>('/exceptions?state=approved', 'your exceptions', ({ exceptions }) => {
      const ending = exceptions.filter(x => x.requester === me.name && due(x.expires_at, now))
      if (!ending.length) return null
      return row('/exceptions/mine?state=approved', 'Your exceptions expiring within 7 days',
        count(ending.length) + ' approved · Plan a package update', 'View exceptions')
    })
  }
  if (me.permissions.includes('own_tokens')) {
    read<{ tokens: Token[] }>('/me/tokens', 'personal tokens', ({ tokens }) => {
      const ending = tokens.filter(t => !t.revoked_at && due(t.expires_at, now))
      if (!ending.length) return null
      return row('/tokens', 'Personal tokens expiring within 7 days',
        count(ending.length) + ' active · Replace before clients lose access', 'Manage tokens')
    })
  }
  if (!personal) {
    read<FailOpen>('/dashboards/fail-open', 'fail-open events', f =>
      trend('Fail-open events', f.events, f.days.map(d => ({ day: d.day, values: [d.events] })),
        'mark-failopen', link('/dashboards?tab=fail-open', 'Check gaps in advisory data'), me.desktop))
    read<Blocks>('/dashboards/blocks', 'enforced blocks', b =>
      trend('Enforced blocks', b.enforced, b.days.map(d => ({ day: d.day, values: [d.enforced] })),
        'mark-enforced', link('/dashboards', 'Investigate blocked downloads'), me.desktop))
  }

  const items = (await Promise.all(sections)).filter(item => item !== null)
  if (me.desktop && !items.length) return h('div')
  if (items.length) return h('div', { class: 'home-grid' }, ...items)
  return h('section', { class: 'panel stack home-clear' },
    h('h2', {}, icon('shield'), 'No items to review'),
    h('p', {}, personal ? 'No refusals in your last 100 events. No tokens or exceptions expire in the next 7 days.'
      : 'No enforced blocks or fail-open events in the last 30 days.'),
    personal ? link('/check', 'Check a file') : link('/dashboards', 'View reports'))
}

export async function homePage(page: Page) {
  const { me, signal, fail } = page
  const content = document.getElementById('content')!
  const dashboard = h('div', { id: 'actions', 'aria-live': 'polite' }, 'Loading dashboard…')
  const watchlist = h('div', { id: 'watchlist', 'aria-live': 'polite' }, h('p', { class: 'panel' }, 'Loading security watchlist…'))
  draw(content, me.desktop
    ? h('div', { class: 'home desktop', id: 'home' },
      h('div', { class: 'home-grid' }, h('div', { id: 'agent-skill' }),
        h('div', { id: 'gateway' }, 'Loading local gateway…'), dashboard), watchlist)
    : h('div', { class: 'home', id: 'home' }, watchlist, dashboard))
  const panel = content.querySelector<HTMLElement>('#home')!
  if (me.desktop) void loadAgentSkill(panel.querySelector<HTMLElement>('#agent-skill')!, signal)
  const actions = panel.querySelector<HTMLElement>('#actions')!
  const watch = panel.querySelector<HTMLElement>('#watchlist')!
  const refresh = document.querySelector<HTMLButtonElement>('#home-refresh')!
  async function load() {
    refresh.disabled = true
    panel.setAttribute('aria-busy', 'true')
    try {
      await Promise.all([
        home(me, signal).then(view => { if (!signal.aborted) draw(actions, view) }),
        loadWatchlist(watch, page),
        ...(me.desktop ? [loadGateway(panel.querySelector<HTMLElement>('#gateway')!, page)] : []),
      ])
    } finally {
      panel.setAttribute('aria-busy', 'false')
      refresh.disabled = false
    }
  }
  refresh.onclick = () => void load().catch(fail)
  await load()
}
