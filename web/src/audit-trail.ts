// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Account } from './api.ts'
import { ecosystemNames, stored, type AuditEvent } from './decisions.ts'
import { requestLink } from './navigation.ts'
import { banner } from './shell.ts'
import { h, type Child, type El } from './tree.ts'

export type TrailEvent = Omit<AuditEvent, 'consumer' | 'detail'> & {
  consumer?: { id: string; kind?: number; credential?: string; groups?: string[] }
  source?: string
  detail?: Record<string, unknown>
}
export interface TrailPage { events: TrailEvent[]; next?: string; count?: number; pruned_before?: string }
export interface TrailQuery {
  account: string; ecosystem: string; package: string; since: string; until: string
  limit: string; count: boolean; cursor: string
}

const detailKeys = ['account', 'provider', 'reason', 'error', 'exception']
const rfc = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/

export function rfc3339(value: string): boolean {
  return rfc.test(value) && !Number.isNaN(Date.parse(value))
}

export function utcTime(value: string): string {
  return rfc3339(value) ? new Date(value).toISOString().replace(/\.\d+Z$/, 'Z') : value
}

export function retentionNotice(cutoff?: string): El[] {
  if (!cutoff) return []
  return [h('p', { class: 'warning' },
    'Audit history is incomplete before ', h('time', { datetime: cutoff }, cutoff),
    '. Counts include only retained events. The first retained event for a version can be a refusal.')]
}

export function readQuery(params: URLSearchParams, me: Account): TrailQuery {
  const get = (name: string) => (params.get(name) ?? '').trim()
  return {
    account: !me.desktop && me.permissions.includes('explain_any') ? get('account') : '',
    ecosystem: get('ecosystem'), package: get('package'), since: get('since'), until: get('until'),
    limit: get('limit'), count: get('count') === 'true', cursor: get('cursor'),
  }
}

export function trailFilters(q: TrailQuery): URLSearchParams {
  const params = new URLSearchParams()
  for (const name of ['account', 'ecosystem', 'package', 'since', 'until'] as const) {
    if (q[name]) params.set(name, q[name])
  }
  return params
}

export function trailPath(q: TrailQuery): string {
  const params = trailFilters(q)
  if (q.limit) params.set('limit', q.limit)
  if (q.count) params.set('count', 'true')
  if (q.cursor) params.set('cursor', q.cursor)
  return '/audit' + (params.size ? '?' + params : '')
}

export function checkFilters(q: TrailQuery): string {
  if (!q.ecosystem !== !q.package) return 'Choose an ecosystem and a package together, or neither.'
  for (const [name, value] of [['Since', q.since], ['Until', q.until]] as const) {
    if (value && !rfc3339(value)) return `${name} must be an RFC 3339 time, such as 2026-12-10T15:04:05Z or 2026-12-10T10:04:05-05:00.`
  }
  return ''
}

export function checkQuery(q: TrailQuery, me: Account): string {
  const problem = checkFilters(q)
  if (problem) return problem
  if (q.limit && !(/^\d+$/.test(q.limit) && Number(q.limit) >= 1 && Number(q.limit) <= 1000)) {
    return 'Events per page must be a whole number from 1 to 1,000.'
  }
  if (q.count && me.permissions.includes('explain_any') && !q.account && !q.package) return me.desktop ? 'Counting needs a package filter.' : 'Counting needs an account or a package filter.'
  return ''
}

export function pageKinds(events: TrailEvent[]): string[] {
  return [...new Set(events.map(e => e.kind))].sort()
}

function input(label: string, name: string, value: string, extra: Record<string, string> = {}): El {
  return h('label', {}, label, h('input', { name, value, autocomplete: 'off', spellcheck: 'false', ...extra }))
}

function filters(me: Account, q: TrailQuery): El {
  const example = { placeholder: '2026-12-10T15:04:05Z' }
  return h('form', { id: 'trail-filter', class: 'panel filters', 'aria-label': 'Audit filters' },
    ...(!me.desktop && me.permissions.includes('explain_any') ? [input('Account', 'account', q.account, { placeholder: 'All accounts' })] : []),
    h('label', {}, 'Ecosystem', h('select', { name: 'ecosystem' }, h('option', { value: '' }, 'Any'),
      ...Object.entries(ecosystemNames).map(([value, name]) => h('option', { value, ...(value === q.ecosystem ? { selected: '' } : {}) }, name)))),
    input('Package', 'package', q.package),
    input('Since (RFC 3339)', 'since', q.since, example),
    input('Until (RFC 3339)', 'until', q.until, example),
    input('Events per page', 'limit', q.limit, { type: 'number', min: '1', max: '1000', placeholder: '100' }),
    h('label', { class: 'check' }, h('input', { type: 'checkbox', name: 'count', value: 'true', ...(q.count ? { checked: '' } : {}) }),
      'Count matching events'),
    h('div', { class: 'line' }, h('button', { class: 'primary' }, 'Apply filters'),
      ...(me.desktop ? [] : [h('button', { type: 'button', id: 'export', 'aria-describedby': 'export-help' }, 'Download snapshot')]),
      h('a', { href: '/audit', 'data-route': '' }, 'Clear filters')),
    ...(me.desktop ? [] : [h('small', { class: 'wide', id: 'export-help' },
      'The redacted JSON snapshot (up to 32 MiB) includes all pages and event kinds matching these filters. ',
      'Set Since (inclusive) and Until (exclusive) up to 31 days apart.')]),
    h('div', { role: 'status', class: 'wide' }))
}

function text(detail: Record<string, unknown> | undefined, key: string): string | undefined {
  const value = detail?.[key]
  return typeof value === 'string' && value ? value : undefined
}

function who(e: TrailEvent): Child[] {
  if (e.consumer?.id) {
    const groups = (e.consumer.groups ?? []).filter(g => typeof g === 'string')
    return [h('span', { class: 'ref' }, e.consumer.id), ...(groups.length ? [h('small', {}, 'Groups ', groups.join(', '))] : [])]
  }
  if (e.actor) return [h('span', { class: 'ref' }, e.actor)]
  return [h('small', {}, 'No account')]
}

function outcome(e: TrailEvent): Child[] {
  const out: Child[] = []
  if (e.decision) out.push(stored(e.decision))
  const withheld = e.detail?.withheld, passed = e.detail?.passed_through
  if (typeof withheld === 'number' && typeof passed === 'number') out.push(h('p', {}, `${withheld} withheld, ${passed} passed through`))
  for (const key of detailKeys) {
    const value = text(e.detail, key)
    if (value) out.push(h('p', {}, h('small', {}, key, ' '), value))
  }
  return out
}

function request(id?: string): Child {
  if (!id) return ''
  const href = requestLink(id)
  return href ? h('a', { href, 'data-route': '', class: 'ref' }, id) : h('code', {}, id)
}

function row(e: TrailEvent): El {
  const at = rfc3339(e.at) ? { datetime: new Date(e.at).toISOString() } : {}
  return h('tr', {},
    h('td', {}, h('time', at, utcTime(e.at))),
    h('td', {}, e.kind.replaceAll('_', ' ')),
    h('td', {}, ...who(e)),
    h('td', {}, ...(e.package ? [h('span', { class: 'ref' }, e.package.name, e.version ? '@' + e.version : ''),
      ...(e.repository ? [h('small', {}, e.repository)] : [])] : [])),
    h('td', {}, h('div', { class: 'stack' }, ...outcome(e))),
    h('td', {}, request(e.request_id)))
}

export function trailRows(events: TrailEvent[], kind: string): El {
  const shown = kind ? events.filter(e => e.kind === kind) : events
  return h('div', { class: 'stack' },
    h('small', {}, kind ? `${shown.length} of ${events.length} events on this page` : `${events.length} ${events.length === 1 ? 'event' : 'events'} on this page, newest first`),
    shown.length ? h('div', { class: 'table-scroll', role: 'region', tabindex: '0', 'aria-label': 'Audit events' },
      h('table', { class: 'trail' },
        h('thead', {}, h('tr', {}, ...['Time (UTC)', 'Event', 'Account', 'Package', 'Outcome', 'Request'].map(c => h('th', { scope: 'col' }, c)))),
        h('tbody', {}, ...shown.map(row))))
      : h('p', { class: 'panel' }, 'No events match these filters.'))
}

export function trailView(me: Account, q: TrailQuery, result: TrailPage | Error): El {
  const page = result instanceof Error ? undefined : result
  const kinds = page ? pageKinds(page.events) : []
  return h('section', { class: 'stack' },
    h('h1', {}, 'Audit trail'),
    me.desktop ? h('p', {}, 'Local pulls and policy changes, newest first.') : me.permissions.includes('explain_any') ? h('p', {}, 'Events for every account, newest first.') : h('p', {}, 'Your own events, newest first.'),
    ...retentionNotice(page?.pruned_before),
    filters(me, q),
    ...(page ? [
      ...(page.count !== undefined ? [h('p', {}, h('strong', {}, String(page.count)), page.count === 1 ? ' event matches these filters.' : ' events match these filters.')] : []),
      ...(kinds.length > 1 ? [h('label', { class: 'kind' }, 'Kind (this page only)', h('select', { id: 'kind' },
        h('option', { value: '' }, 'All kinds'), ...kinds.map((k, i) => h('option', { value: String(i) }, k.replaceAll('_', ' ')))))] : []),
      h('div', { id: 'trail-rows' }, trailRows(page.events, '')),
      h('nav', { class: 'line', 'aria-label': 'Audit pages' },
        ...(q.cursor ? [h('a', { href: trailPath({ ...q, cursor: '' }), 'data-route': '' }, 'First page')] : []),
        ...(page.next ? [h('a', { href: trailPath({ ...q, cursor: page.next }), 'data-route': '', rel: 'next' }, 'Next page')]
          : [h('small', {}, 'End of the trail for these filters.')])),
    ] : [banner(result instanceof Error ? result.message : '')]))
}
