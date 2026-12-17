// SPDX-License-Identifier: AGPL-3.0-or-later

import { goDurationSeconds } from './duration.ts'
import { api, ApiError, type Account } from './api.ts'
import { requestLink } from './navigation.ts'
import { draw, type Page } from './request-page.ts'
import { banner } from './shell.ts'
import { h, type Child, type El } from './tree.ts'

interface Span { since: string; until: string }

export interface Latest {
  at: string; repository: string; package: { ecosystem: string; name: string }
  version: string; reason: string; severity: string; request_id: string
}

export interface Blocks extends Span {
  enforced: number; report_only: number; latest: Latest[]
  days: { day: string; enforced: number; report_only: number
    by: { reason: string; severity: string; enforced: number; report_only: number }[] }[]
}

export interface FailOpen extends Span {
  events: number; latest: Latest[]
  days: { day: string; events: number; by: { reason: string; events: number }[] }[]
}

export interface Impact extends Span { versions: number; severities: Record<string, number>; incomplete: number }

export interface Turnaround extends Span {
  total: number; decided: number; waiting: number
  states: Record<'requested' | 'approved' | 'denied' | 'revoked' | 'expired', number>
  median_turnaround?: string; slowest_turnaround?: string; longest_wait?: string
}

export interface CacheStats {
  since: string; hits: number; misses: number; hit_rate: number | null; referenced_bytes: number
}

type Dashboard = Blocks | FailOpen | Impact | Turnaround | CacheStats

export const tabs = [
  { id: 'blocks', label: 'Blocks', api: '/dashboards/blocks' },
  { id: 'fail-open', label: 'Fail-open', api: '/dashboards/fail-open' },
  { id: 'impact', label: 'Advisory impact', api: '/dashboards/impact' },
  { id: 'exceptions', label: 'Exception turnaround', api: '/dashboards/exceptions' },
  { id: 'cache', label: 'Cache', api: '/dashboards/cache' },
] as const

export type Tab = (typeof tabs)[number]

export function tabOf(path: string): Tab {
  const id = new URL(path, 'https://decant.invalid').searchParams.get('tab')
  return tabs.find(t => t.id === id) ?? tabs[0]
}

export function tabHref(tab: Tab): string {
  return tab.id === 'blocks' ? '/dashboards' : '/dashboards?tab=' + tab.id
}

export function readDashboard(tab: Tab, signal?: AbortSignal): Promise<Dashboard> {
  return api<Dashboard>(tab.api, 'GET', undefined, signal)
}

const numbers = new Intl.NumberFormat('en-US')
const compact = new Intl.NumberFormat('en-US', { notation: 'compact' })

export function count(n: number): string {
  return numbers.format(n)
}

export function tick(n: number): string {
  return n < 10_000 ? numbers.format(n) : compact.format(n)
}

export function share(part: number, whole: number): string {
  if (!whole || !part) return '0%'
  const value = part / whole * 100
  return value < 1 ? '<1%' : Math.round(value) + '%'
}

const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const isoDay = /^(\d{4})-(\d{2})-(\d{2})/

export function dayLabel(day: string): string {
  const m = isoDay.exec(day)
  return m ? `${Number(m[3])} ${months[Number(m[2]) - 1] ?? m[2]}` : day
}

function dayBefore(until: RegExpExecArray): string {
  return new Date(Date.UTC(Number(until[1]), Number(until[2]) - 1, Number(until[3]) - 1)).toISOString()
}

export function windowLabel(span: Span): string {
  const first = isoDay.exec(span.since), until = isoDay.exec(span.until)
  if (!first || !until) return `${span.since} to ${span.until}`
  const last = dayBefore(until)
  const year = last.slice(0, 4)
  return `${dayLabel(first[0])}${first[1] === year ? '' : ' ' + first[1]} – ${dayLabel(last)} ${year} (UTC)`
}

export function when(at: string): string {
  const m = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})/.exec(at)
  return m ? `${m[1]} ${m[2]}` : at
}

const units: [number, string][] = [[86_400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']]

function plural(n: number, unit: string) {
  return `${n} ${unit}${n === 1 ? '' : 's'}`
}

export function goDuration(value: string): string {
  const total = goDurationSeconds(value)
  if (total === null) return value
  const seconds = Math.floor(total)
  const i = units.findIndex(([size]) => seconds >= size)
  if (i < 0) return 'under 1 second'
  const [size, name] = units[i]!
  const whole = Math.floor(seconds / size)
  const next = units[i + 1]
  const rest = next ? Math.floor((seconds - whole * size) / next[0]) : 0
  return plural(whole, name) + (next && rest ? ' ' + plural(rest, next[1]) : '')
}

export const severities = ['critical', 'high', 'medium', 'low', 'unrated', 'none'] as const

function severity(value: string): El {
  return h('span', { class: (severities as readonly string[]).includes(value) ? 'severity ' + value : 'severity' }, value)
}

function reason(code: string): string {
  return code.replaceAll('_', ' ')
}

export const PLOT = 200
const SLOT = 24, BAR = 16, GAP = 2, MIN_MARK = 2
const SCALE_STEPS = [1, 2, 4, 6, 8, 10]

export function niceMax(peak: number): number {
  if (peak <= 2) return 2
  const scale = 10 ** Math.floor(Math.log10(peak))
  return SCALE_STEPS.map(step => step * scale).find(top => top >= peak) ?? 10 * scale
}

export interface Segment { y: number; height: number }

export function stack(values: readonly number[], top: number): Segment[] {
  let y = PLOT, below = false
  return values.map(value => {
    if (value <= 0) return { y, height: 0 }
    const gap = below ? GAP : 0
    const height = Math.max(value / top * PLOT, MIN_MARK + gap)
    y -= height
    below = true
    return { y, height: height - gap }
  })
}

const fixed = (n: number) => String(Math.round(n * 100) / 100)

function roundTop(x: number, { y, height }: Segment): string {
  const r = Math.min(3, height)
  return `M${fixed(x)} ${fixed(y + height)}V${fixed(y + r)}Q${fixed(x)} ${fixed(y)} ${fixed(x + r)} ${fixed(y)}` +
    `H${fixed(x + BAR - r)}Q${fixed(x + BAR)} ${fixed(y)} ${fixed(x + BAR)} ${fixed(y + r)}V${fixed(y + height)}Z`
}

export interface Series { label: string; mark: string }
export interface Column { day: string; values: number[] }

const sum = (values: readonly number[]) => values.reduce((a, b) => a + b, 0)

function gridline(width: number, y: number, cls: string): El {
  return h('line', { class: cls, x1: '0', x2: String(width), y1: fixed(y), y2: fixed(y), 'vector-effect': 'non-scaling-stroke' })
}

export function columns(label: string, days: readonly Column[], series: readonly Series[]): El {
  if (!days.length) return h('p', {}, 'No daily data.')
  const top = niceMax(Math.max(0, ...days.map(d => sum(d.values))))
  const marks = days.map((d, i) => {
    const segments = stack(d.values, top)
    const last = d.values.findLastIndex(v => v > 0)
    const x = i * SLOT + (SLOT - BAR) / 2
    return h('g', { class: 'col' },
      h('title', {}, dayLabel(d.day), ': ', series.map((s, j) => count(d.values[j] ?? 0) + ' ' + s.label.toLowerCase()).join(', ')),
      h('rect', { class: 'hit', x: String(i * SLOT), y: '0', width: String(SLOT), height: String(PLOT) }),
      ...segments.flatMap((segment, j): El[] => {
        if (!segment.height) return []
        const cls = 'mark ' + (series[j]?.mark ?? '')
        return [j === last ? h('path', { class: cls, d: roundTop(x, segment) })
          : h('rect', { class: cls, x: fixed(x), y: fixed(segment.y), width: String(BAR), height: fixed(segment.height) })]
      }))
  })
  const middle = days[Math.floor((days.length - 1) / 2)]!
  const width = days.length * SLOT
  return h('figure', { class: 'dash-chart' },
    h('div', { class: 'dash-y', 'aria-hidden': 'true' },
      h('span', { class: 'top' }, tick(top)), h('span', { class: 'mid' }, tick(top / 2)), h('span', { class: 'zero' }, '0')),
    h('svg', { viewBox: `0 0 ${width} ${PLOT}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': label },
      gridline(width, 0, 'grid'), gridline(width, PLOT / 2, 'grid'), ...marks, gridline(width, PLOT, 'base')),
    h('div', { class: 'dash-x', 'aria-hidden': 'true' },
      h('span', {}, dayLabel(days[0]!.day)), h('span', {}, dayLabel(middle.day)), h('span', {}, dayLabel(days.at(-1)!.day))))
}

function legend(days: readonly Column[], series: readonly Series[]): El {
  return h('ul', { class: 'legend' }, ...series.map((s, j) => h('li', {},
    h('span', { class: 'swatch ' + s.mark, 'aria-hidden': 'true' }), s.label, ' ', h('strong', {}, count(sum(days.map(d => d.values[j] ?? 0)))))))
}

function table(head: readonly string[], rows: readonly Child[][], numeric: readonly number[] = []): El {
  const cell = (tag: 'th' | 'td', i: number, kid: Child) => h(tag, numeric.includes(i) ? { class: 'num' } : {}, kid)
  return h('div', { class: 'dash-scroll' }, h('table', { class: 'dash-table' },
    h('thead', {}, h('tr', {}, ...head.map((name, i) => cell('th', i, name)))),
    h('tbody', {}, ...rows.map(row => h('tr', {}, ...row.map((kid, i) => cell('td', i, kid)))))))
}

function dailyTable(days: readonly Column[], series: readonly Series[]): El {
  return h('details', {}, h('summary', {}, 'Daily counts as a table'),
    table(['Day (UTC)', ...series.map(s => s.label)], days.map(d => [d.day, ...series.map((_, j) => count(d.values[j] ?? 0))]),
      series.map((_, j) => j + 1)))
}

function hbars(head: string, rows: readonly { label: Child; value: number; mark: string; key: string }[], whole: number): El {
  const top = Math.max(1, ...rows.map(r => r.value))
  return table([head, 'Chart', 'Count', 'Share'], rows.map(r => [r.label,
    h('svg', { class: 'hbar', viewBox: '0 0 100 8', preserveAspectRatio: 'none', 'aria-hidden': 'true' },
      ...(r.value ? [h('rect', { class: 'mark ' + r.mark, x: '0', y: '0', height: '8', width: fixed(Math.max(r.value / top * 100, 0.5)) })] : [])),
    h('span', { 'data-count': r.key }, count(r.value)), share(r.value, whole)]), [2, 3])
}

function kpis(...items: [label: string, value: Child, key: string][]): El {
  return h('dl', { class: 'kpis' }, ...items.map(([label, value, key]) =>
    h('div', {}, h('dt', {}, label), h('dd', { 'data-kpi': key }, value))))
}

function windowLine(span: Span): El {
  return h('p', { class: 'dash-window' }, 'Last 30 days: ', windowLabel(span))
}

function requestCell(me: Account, id: string): Child {
  if (!id) return '—'
  const href = me.permissions.includes('explain_any') && requestLink(id)
  return href ? h('a', { href, 'data-route': '' }, h('code', {}, id)) : h('code', {}, id)
}

function latestSection(me: Account, title: string, latest: readonly Latest[]): El {
  return h('section', { class: 'panel stack latest' }, h('h2', {}, title),
    latest.length ? table(['Time (UTC)', 'Package', 'Version', 'Repository', 'Reason', 'Severity', 'Request ID'],
      latest.map(l => [h('time', { datetime: l.at }, when(l.at)),
        h('span', {}, h('code', {}, l.package.name), ' ', h('small', {}, l.package.ecosystem)),
        h('code', {}, l.version), l.repository, reason(l.reason), severity(l.severity), requestCell(me, l.request_id)]))
      : h('p', {}, 'None in this window.'))
}

export function byReasonAndSeverity(days: Blocks['days']) {
  const totals = new Map<string, { reason: string; severity: string; enforced: number; report_only: number }>()
  for (const c of days.flatMap(d => d.by)) {
    const key = c.reason + '\0' + c.severity
    const total = totals.get(key) ?? { reason: c.reason, severity: c.severity, enforced: 0, report_only: 0 }
    total.enforced += c.enforced
    total.report_only += c.report_only
    totals.set(key, total)
  }
  const rank = (s: string) => (severities as readonly string[]).indexOf(s)
  return [...totals.values()].sort((a, b) => b.enforced + b.report_only - a.enforced - a.report_only ||
    a.reason.localeCompare(b.reason) || rank(a.severity) - rank(b.severity))
}

export function byReason(days: FailOpen['days']) {
  const totals = new Map<string, number>()
  for (const c of days.flatMap(d => d.by)) totals.set(c.reason, (totals.get(c.reason) ?? 0) + c.events)
  return [...totals].map(([reason, events]) => ({ reason, events }))
    .sort((a, b) => b.events - a.events || a.reason.localeCompare(b.reason))
}

const blockSeries: Series[] = [{ label: 'Enforced', mark: 'mark-enforced' }, { label: 'Report only', mark: 'mark-report' }]

export function blocksView(me: Account, b: Blocks): El {
  const days = b.days.map(d => ({ day: d.day, values: [d.enforced, d.report_only] }))
  const rows = byReasonAndSeverity(b.days)
  return h('div', { class: 'stack' },
    windowLine(b),
    kpis(['Enforced blocks', count(b.enforced), 'enforced'], ['Report-only would-blocks', count(b.report_only), 'report_only']),
    h('p', { class: 'dash-note' }, 'Counts reflect requests for artifact files, not versions hidden from package metadata. ' +
      'Enforced blocks were refused. Report-only would-blocks were served.'),
    h('section', { class: 'panel stack' }, h('h2', {}, 'Daily blocks'), legend(days, blockSeries),
      columns(`Daily blocks: ${count(b.enforced)} enforced and ${count(b.report_only)} report only`, days, blockSeries),
      dailyTable(days, blockSeries)),
    h('section', { class: 'panel stack' }, h('h2', {}, 'By reason and severity'),
      rows.length ? table(['Reason', 'Severity', 'Enforced', 'Report only'],
        rows.map(r => [reason(r.reason), severity(r.severity), count(r.enforced), count(r.report_only)]), [2, 3])
        : h('p', {}, 'No blocks in this window.')),
    latestSection(me, 'Recent refusals (last 100 enforced artifact blocks in 30 days)', b.latest))
}

const failSeries: Series[] = [{ label: 'Fail-open events', mark: 'mark-failopen' }]

export function failOpenView(me: Account, f: FailOpen): El {
  const days = f.days.map(d => ({ day: d.day, values: [d.events] }))
  const rows = byReason(f.days)
  return h('div', { class: 'stack' },
    windowLine(f),
    kpis(['Fail-open events', count(f.events), 'events']),
    h('p', { class: 'dash-note' }, 'Versions let through because advisory data was stale, unparseable or unavailable. ' +
      'Versions that failed closed count under Blocks.'),
    h('section', { class: 'panel stack' }, h('h2', {}, 'Daily fail-open events'),
      columns(`Daily fail-open events: ${count(f.events)} in total`, days, failSeries), dailyTable(days, failSeries)),
    h('section', { class: 'panel stack' }, h('h2', {}, 'By reason'),
      rows.length ? table(['Reason', 'Events'], rows.map(r => [reason(r.reason), count(r.events)]), [1])
        : h('p', {}, 'No fail-open events in this window.')),
    latestSection(me, 'Recent fail-open events (last 100 in 30 days)', f.latest))
}

export function impactView(i: Impact): El {
  return h('div', { class: 'stack' },
    windowLine(i),
    kpis(['Versions in use', count(i.versions), 'versions'],
      ['Incomplete advisory data', `${count(i.incomplete)} of ${count(i.versions)}`, 'incomplete']),
    h('p', { class: 'dash-note' }, 'Distinct versions served in the window, by the highest severity of their findings now. ' +
      'Versions with incomplete advisory data may be missing findings.'),
    h('section', { class: 'panel stack' }, h('h2', {}, 'Versions in use by severity'),
      hbars('Severity', severities.map(s => ({ label: severity(s), value: i.severities[s] ?? 0, mark: 'mark-' + s, key: s })), i.versions)))
}

function duration(raw: string | undefined, none: string): Child {
  return raw ? h('data', { value: raw }, goDuration(raw)) : none
}

export const states = ['requested', 'approved', 'denied', 'revoked', 'expired'] as const

export function turnaroundView(t: Turnaround): El {
  return h('div', { class: 'stack' },
    windowLine(t),
    kpis(['Requested in window', count(t.total), 'total'], ['Decided', count(t.decided), 'decided'],
      ['Median turnaround', duration(t.median_turnaround, 'No decisions'), 'median'],
      ['Slowest turnaround', duration(t.slowest_turnaround, 'No decisions'), 'slowest'],
      ['Waiting now, any age', count(t.waiting), 'waiting'],
      ['Longest wait', duration(t.longest_wait, 'Nobody waiting'), 'longest']),
    h('p', { class: 'dash-note' }, 'Exceptions requested in the window, by their state now. Turnaround runs from request to ' +
      'approval or denial. Waiting counts every undecided request, however old.'),
    h('section', { class: 'panel stack' }, h('h2', {}, 'Requested in window by state now'),
      hbars('State', states.map(s => ({ label: s[0]!.toUpperCase() + s.slice(1), value: t.states[s] ?? 0, mark: 'mark-state', key: s })), t.total)))
}

export function cacheView(s: CacheStats): El {
  const rate = s.hit_rate === null ? 'No downloads' : Math.round(s.hit_rate * 1000) / 10 + '%'
  return h('div', { class: 'stack' },
    h('p', { class: 'dash-window' }, 'Completed artifact downloads since the gateway started on ',
      h('time', { datetime: s.since }, when(s.since) + ' UTC'), '. Counts reset on restart.'),
    kpis(['Hit rate', rate, 'hit_rate'], ['Hits', count(s.hits), 'hits'], ['Misses', count(s.misses), 'misses']),
    h('p', { class: 'dash-note' }, 'A hit means the file was already cached when the request arrived. ' +
      'Several misses can share one upstream fetch. Refused and failed downloads are excluded.'),
    kpis(['Referenced bytes', count(s.referenced_bytes), 'referenced_bytes']),
    h('p', { class: 'dash-note' }, 'The catalog counts each distinct artifact or metadata blob once, including files retained ' +
      'across restarts. Actual disk usage may include unreferenced files and filesystem overhead.'))
}

export function dashboardView(me: Account, tab: Tab, body: Dashboard): El {
  switch (tab.id) {
    case 'blocks': return blocksView(me, body as Blocks)
    case 'fail-open': return failOpenView(me, body as FailOpen)
    case 'impact': return impactView(body as Impact)
    case 'exceptions': return turnaroundView(body as Turnaround)
    case 'cache': return cacheView(body as CacheStats)
  }
}

export function failure(tab: Tab, err: unknown): El {
  const detail = err instanceof Error ? err.message : ''
  let message = detail || 'Request failed. Try again.'
  if (err instanceof ApiError) {
    if (err.status === 404) message = `This Decant server has no ${tab.label} dashboard (HTTP 404). Check that it runs the current release.`
    else if (err.status === 405) message = `This Decant server refused the ${tab.label} request (HTTP 405). Check that it runs the current release.`
    else if (err.status === 403) message = 'Your role cannot read dashboards. Ask an administrator for the Viewer role.'
  }
  return h('div', { class: 'stack' }, banner(message),
    ...(err instanceof ApiError && detail && !message.includes(detail) ? [h('small', {}, 'Server response: ', detail)] : []),
    h('p', {}, 'Choose Refresh to try again.'))
}

export function frame(tab: Tab, desktop = false): El {
  return h('section', { class: 'dashboards stack' },
    h('div', { class: 'dash-head' }, h('h1', {}, 'Dashboards'),
      h('button', { type: 'button', id: 'refresh' }, 'Refresh')),
    h('nav', { class: 'dash-tabs', 'aria-label': 'Dashboards' }, ...tabs.filter(t => !desktop || t.id !== 'exceptions').map(t =>
      h('a', { href: tabHref(t), 'data-route': '', 'aria-current': t.id === tab.id ? 'page' : 'false' }, t.label))),
    h('div', { id: 'dashboard', class: 'dash-panel', 'data-tab': tab.id, 'data-state': 'loading', 'aria-busy': 'true' },
      h('p', {}, 'Loading ', tab.label, '…')))
}

export async function dashboardsPage(page: Page, path: string) {
  const selected = tabOf(path)
  const tab = page.me.desktop && selected.id === 'exceptions' ? tabs[0] : selected
  draw(document.getElementById('content')!, frame(tab, page.me.desktop))
  const panel = document.getElementById('dashboard')!
  const refresh = document.querySelector<HTMLButtonElement>('#refresh')!
  let pending = 0
  async function load() {
    const mine = ++pending
    refresh.disabled = true
    panel.setAttribute('aria-busy', 'true')
    try {
      const body = await readDashboard(tab, page.signal)
      if (mine !== pending || page.signal.aborted) return
      draw(panel, dashboardView(page.me, tab, body))
      panel.dataset.state = 'ready'
    } catch (err) {
      if (mine !== pending || page.signal.aborted) return
      if (err instanceof ApiError && err.status === 401) throw err
      draw(panel, failure(tab, err))
      panel.dataset.state = 'error'
    } finally {
      if (mine === pending) {
        refresh.disabled = false
        panel.setAttribute('aria-busy', 'false')
      }
    }
  }
  refresh.addEventListener('click', () => void load().catch(page.fail), { signal: page.signal })
  await load()
}
