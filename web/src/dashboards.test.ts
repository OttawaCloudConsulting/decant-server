// SPDX-License-Identifier: AGPL-3.0-or-later

import { gatewayPanel } from './desktop.ts'
import { cisaView, coverageNotice, osvView, watchView, type Watchlist } from './watchlist.ts'
import { home } from './home.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Account } from './api.ts'
import type { Child, El } from './tree.ts'
import {
  type Blocks, type CacheStats, type FailOpen, type Impact, type Latest, type Turnaround,
  blocksView, byReason, byReasonAndSeverity, columns, count, dashboardView, dayLabel, failOpenView, failure, frame,
  goDuration, impactView, niceMax, PLOT, readDashboard, share, stack, tabHref, tabOf, tabs, tick, turnaroundView, when, windowLabel,
} from './dashboards.ts'

function text(child: Child): string {
  return typeof child === 'string' ? child : child.kids.map(text).join('')
}

function nodes(child: Child): El[] {
  return typeof child === 'string' ? [] : [child, ...child.kids.flatMap(nodes)]
}

function kpi(tree: El, key: string): string {
  const dd = nodes(tree).find(n => n.attrs['data-kpi'] === key)
  assert.ok(dd, 'KPI ' + key)
  return text(dd)
}

const viewer: Account = { name: 'vic', roles: ['viewer'], groups: [], permissions: ['signed_in', 'read_dashboards'] }
const developer: Account = { ...viewer, name: 'dev', roles: ['developer'],
  permissions: [...viewer.permissions, 'explain_own', 'own_tokens', 'request_exception'] }
const analyst: Account = { ...viewer, name: 'an1', roles: ['security_analyst'],
  permissions: [...developer.permissions, 'explain_any', 'decide_exception', 'read_policy'] }

const span = { since: '2026-11-12T00:00:00Z', until: '2026-12-12T00:00:00Z' }
const dayList = Array.from({ length: 30 }, (_, i) => new Date(Date.UTC(2026, 10, 12 + i)).toISOString().slice(0, 10))

function latest(over: Partial<Latest> = {}): Latest {
  return { at: '2026-12-11T14:03:05.123456789Z', repository: 'npm-public', package: { ecosystem: 'npm', name: 'left-pad' },
    version: '1.3.0', reason: 'severity_high', severity: 'high', request_id: 'req-7', ...over }
}

function blocks(over: Partial<Blocks> = {}): Blocks {
  const days = dayList.map(day => ({ day, enforced: 0, report_only: 0, by: [] as Blocks['days'][number]['by'] }))
  days[3] = { day: dayList[3]!, enforced: 5, report_only: 2, by: [
    { reason: 'malware', severity: 'critical', enforced: 4, report_only: 0 },
    { reason: 'severity_high', severity: 'high', enforced: 1, report_only: 2 }] }
  days[29] = { day: dayList[29]!, enforced: 3, report_only: 0, by: [{ reason: 'malware', severity: 'critical', enforced: 3, report_only: 0 }] }
  return { ...span, enforced: 8, report_only: 2, days, latest: [latest()], ...over }
}

function failOpen(over: Partial<FailOpen> = {}): FailOpen {
  const days = dayList.map(day => ({ day, events: 0, by: [] as FailOpen['days'][number]['by'] }))
  days[10] = { day: dayList[10]!, events: 6, by: [{ reason: 'pass_through_stale', events: 4 }, { reason: 'pass_through_unavailable', events: 2 }] }
  days[11] = { day: dayList[11]!, events: 1, by: [{ reason: 'pass_through_unavailable', events: 1 }] }
  return { ...span, events: 7, days, latest: [latest({ reason: 'pass_through_stale', severity: 'none', request_id: 'req-9' })], ...over }
}

const impact: Impact = { ...span, versions: 1200, incomplete: 31,
  severities: { critical: 3, high: 40, low: 100, medium: 57, none: 990, unrated: 10 } }

const turnaround: Turnaround = { ...span, total: 9, decided: 6, waiting: 4,
  states: { requested: 3, approved: 4, denied: 2, revoked: 0, expired: 0 },
  median_turnaround: '2h14m3.5s', slowest_turnaround: '412h13m5.123456789s', longest_wait: '49h0m0s' }

test('tabs live in the query and each reads exactly its own dashboard', async t => {
  assert.equal(tabOf('/dashboards').id, 'blocks')
  assert.equal(tabOf('/dashboards?tab=bogus').id, 'blocks')
  for (const tab of tabs) assert.equal(tabOf(tabHref(tab)), tab)
  assert.deepEqual(tabs.map(tab => tab.label), ['Blocks', 'Fail-open', 'Advisory impact', 'Exception turnaround', 'Cache'])
  const calls: string[] = []
  const mock = t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    calls.push((init.method ?? 'GET') + ' ' + url)
    assert.ok(!new Headers(init.headers).has('Authorization'))
    return Response.json({})
  })
  for (const tab of tabs) {
    calls.length = 0
    await readDashboard(tab)
    assert.deepEqual(calls, ['GET /api/v1' + tab.api])
  }
  mock.mock.restore()
  assert.deepEqual(tabs.map(tab => tab.api),
    ['/dashboards/blocks', '/dashboards/fail-open', '/dashboards/impact', '/dashboards/exceptions', '/dashboards/cache'])
  const tree = frame(tabs[2])
  const links = nodes(tree).filter(n => n.tag === 'a')
  assert.deepEqual(links.map(a => [a.attrs.href, a.attrs['aria-current']]), [
    ['/dashboards', 'false'], ['/dashboards?tab=fail-open', 'false'], ['/dashboards?tab=impact', 'page'],
      ['/dashboards?tab=exceptions', 'false'], ['/dashboards?tab=cache', 'false']])
  assert.ok(links.every(a => 'data-route' in a.attrs))
  assert.ok(nodes(tree).some(n => n.tag === 'button' && n.attrs.id === 'refresh' && text(n) === 'Refresh'))
  assert.equal(nodes(tree).find(n => n.attrs.id === 'dashboard')?.attrs['data-tab'], 'impact')
})

test('cache distinguishes a cold miss from no downloads after restart', () => {
  const render = (s: CacheStats) => dashboardView(viewer, tabOf('/dashboards?tab=cache'), s)
  const cold = { since: '2026-12-12T08:21:45Z', hits: 0, misses: 1, hit_rate: 0, referenced_bytes: 123456 }
  assert.equal(kpi(render(cold), 'hit_rate'), '0%')
  const warm = render({ ...cold, hits: 2, hit_rate: 2 / 3 })
  assert.equal(kpi(warm, 'hit_rate'), '66.7%')
  assert.equal(kpi(warm, 'hits'), '2')
  assert.equal(kpi(warm, 'misses'), '1')
  const restarted = render({ ...cold, since: '2026-12-12T09:12:00Z', misses: 0, hit_rate: null })
  assert.equal(kpi(restarted, 'hit_rate'), 'No downloads')
  assert.equal(kpi(restarted, 'referenced_bytes'), '123,456')
  assert.match(text(restarted), /2026-12-12 09:12 UTC.*reset on restart/)
  assert.doesNotMatch(text(restarted), /Last 30 days/)
})

test('Go durations read as their two largest units', () => {
  const cases: [string, string][] = [
    ['412h13m5.123456789s', '17 days 4 hours'], ['2h14m3.5s', '2 hours 14 minutes'], ['1h0m0s', '1 hour'],
    ['24h0m0s', '1 day'], ['49h0m0s', '2 days 1 hour'], ['1m30s', '1 minute 30 seconds'], ['45.5s', '45 seconds'],
    ['1s', '1 second'], ['150ms', 'under 1 second'], ['1.5µs', 'under 1 second'], ['3ns', 'under 1 second'], ['0s', 'under 1 second'],
    ['soon', 'soon'], ['-1h0m0s', '-1h0m0s'], ['', ''],
  ]
  for (const [raw, shown] of cases) assert.equal(goDuration(raw), shown, raw)
})

test('chart scales, stacked geometry and labels', () => {
  assert.deepEqual([0, 1, 2, 3, 5, 9, 10, 11, 150, 999, 1000, 4001].map(niceMax), [2, 2, 2, 4, 6, 10, 10, 20, 200, 1000, 1000, 6000])
  for (const top of [2, 4, 6, 10, 200, 6000]) assert.ok(Number.isInteger(top / 2))
  const [low, high] = stack([3, 1], 4)
  assert.deepEqual(low, { y: PLOT * 1 / 4, height: PLOT * 3 / 4 })
  assert.equal(high!.y, 0)
  assert.equal(high!.height + 2, PLOT / 4, 'a 2-unit surface gap separates touching segments')
  assert.deepEqual(stack([0, 0], 2), [{ y: PLOT, height: 0 }, { y: PLOT, height: 0 }])
  const [tiny] = stack([1], 1_000_000)
  assert.equal(tiny!.height, 2, 'a nonzero day stays visible')
  assert.equal(share(1, 3), '33%')
  assert.equal(share(1, 1000), '<1%')
  assert.equal(share(0, 0), '0%')
  assert.equal(count(1234567), '1,234,567')
  assert.deepEqual([8, 6000, 10_000, 20_000, 1_000_000].map(tick), ['8', '6,000', '10K', '20K', '1M'])
  assert.equal(dayLabel('2026-12-01'), '1 Dec')
  assert.equal(windowLabel(span), '12 Nov – 11 Dec 2026 (UTC)')
  assert.equal(windowLabel({ since: '2026-12-20T00:00:00Z', until: '2027-01-19T00:00:00Z' }), '20 Dec 2026 – 18 Jan 2027 (UTC)')
  assert.equal(when('2026-12-11T14:03:05.123Z'), '2026-12-11 14:03')
  const chart = columns('Daily', blocks().days.map(d => ({ day: d.day, values: [d.enforced, d.report_only] })),
    [{ label: 'Enforced', mark: 'mark-enforced' }, { label: 'Report only', mark: 'mark-report' }])
  const svg = nodes(chart).find(n => n.tag === 'svg')!
  assert.equal(svg.attrs.viewBox, `0 0 ${30 * 24} ${PLOT}`)
  assert.equal(svg.attrs.role, 'img')
  const days = nodes(svg).filter(n => n.tag === 'g')
  assert.equal(days.length, 30)
  assert.equal(text(days[3]!.kids[0]!), '15 Nov: 5 enforced, 2 report only')
  assert.equal(nodes(days[3]!).filter(n => n.attrs.class?.startsWith('mark ')).length, 2)
  assert.equal(nodes(days[0]!).filter(n => n.attrs.class?.startsWith('mark ')).length, 0)
  assert.equal(text(nodes(chart).find(n => n.attrs.class === 'dash-y')!), '840', 'a peak of 7 scales to 8 with a gridline at 4')
  assert.equal(text(nodes(chart).find(n => n.attrs.class === 'dash-x')!), '12 Nov26 Nov11 Dec')
  assert.equal(text(columns('Empty', [], [])), 'No daily data.')
  assert.ok(nodes(chart).every(n => !('style' in n.attrs)))
})

test('blocks: totals, daily chart, metadata note and the recent refusals list', () => {
  const tree = blocksView(viewer, blocks())
  const page = text(tree)
  assert.equal(kpi(tree, 'enforced'), '8')
  assert.equal(kpi(tree, 'report_only'), '2')
  assert.match(page, /Last 30 days: 12 Nov – 11 Dec 2026 \(UTC\)/)
  assert.match(page, /artifact files, not versions hidden from package metadata/)
  assert.match(page, /Enforced 8Report only 2/, 'the legend totals each series')
  assert.match(page, /Recent refusals \(last 100 enforced artifact blocks in 30 days\)/)
  assert.deepEqual(byReasonAndSeverity(blocks().days), [
    { reason: 'malware', severity: 'critical', enforced: 7, report_only: 0 },
    { reason: 'severity_high', severity: 'high', enforced: 1, report_only: 2 }])
  assert.match(page, /malwarecritical70severity highhigh12/)
  assert.match(page, /2026-12-11 14:03left-pad npm1\.3\.0npm-publicseverity highhighreq-7/)
  const empty = text(blocksView(viewer, blocks({ days: blocks().days.map(d => ({ ...d, enforced: 0, report_only: 0, by: [] })), enforced: 0, report_only: 0, latest: [] })))
  assert.match(empty, /No blocks in this window/)
  assert.match(empty, /None in this window/)
})

test('fail-open: totals, reasons and recent events', () => {
  const tree = failOpenView(viewer, failOpen())
  assert.equal(kpi(tree, 'events'), '7')
  assert.deepEqual(byReason(failOpen().days), [{ reason: 'pass_through_stale', events: 4 }, { reason: 'pass_through_unavailable', events: 3 }])
  const page = text(tree)
  assert.match(page, /pass through stale4pass through unavailable3/)
  assert.match(page, /Recent fail-open events \(last 100 in 30 days\)/)
  assert.match(page, /failed closed count under Blocks/)
  assert.equal(nodes(tree).filter(n => n.attrs.class === 'col').length, 30)
  assert.ok(!nodes(tree).some(n => n.attrs.class === 'legend'), 'one series needs no legend')
})

test('advisory impact: fixed severity order, shares and the incomplete count', () => {
  const tree = impactView(impact)
  assert.equal(kpi(tree, 'versions'), '1,200')
  assert.equal(kpi(tree, 'incomplete'), '31 of 1,200')
  const rows = nodes(tree).filter(n => n.tag === 'tr').slice(1)
  assert.deepEqual(rows.map(r => text(r.kids[0]!)), ['critical', 'high', 'medium', 'low', 'unrated', 'none'])
  assert.deepEqual(rows.map(r => text(r.kids[2]!)), ['3', '40', '57', '100', '10', '990'])
  assert.deepEqual(rows.map(r => text(r.kids[3]!)), ['<1%', '3%', '5%', '8%', '<1%', '83%'])
  const widths = rows.map(r => nodes(r).find(n => n.tag === 'rect')?.attrs.width)
  assert.equal(widths[5], '100', 'the largest row fills its bar')
  assert.equal(widths[0], '0.5', 'a small nonzero row stays visible')
  const missing = impactView({ ...impact, severities: { none: 4 }, versions: 4, incomplete: 0 })
  assert.deepEqual(nodes(missing).filter(n => n.attrs['data-count']).map(n => text(n)), ['0', '0', '0', '0', '0', '4'])
  assert.equal(nodes(missing).filter(n => n.tag === 'rect').length, 1, 'a zero row draws no bar')
})

test('exception turnaround: KPIs, Go durations and states', () => {
  const tree = turnaroundView(turnaround)
  assert.equal(kpi(tree, 'total'), '9')
  assert.equal(kpi(tree, 'decided'), '6')
  assert.equal(kpi(tree, 'median'), '2 hours 14 minutes')
  assert.equal(kpi(tree, 'slowest'), '17 days 4 hours')
  assert.equal(kpi(tree, 'waiting'), '4')
  assert.equal(kpi(tree, 'longest'), '2 days 1 hour')
  assert.deepEqual(nodes(tree).filter(n => n.tag === 'data').map(n => n.attrs.value),
    ['2h14m3.5s', '412h13m5.123456789s', '49h0m0s'])
  assert.deepEqual(nodes(tree).filter(n => n.attrs['data-count']).map(n => [n.attrs['data-count'], text(n)]),
    [['requested', '3'], ['approved', '4'], ['denied', '2'], ['revoked', '0'], ['expired', '0']])
  const quiet: Turnaround = { ...span, total: 0, decided: 0, waiting: 0, states: { requested: 0, approved: 0, denied: 0, revoked: 0, expired: 0 } }
  const none = turnaroundView(quiet)
  assert.equal(kpi(none, 'median'), 'No decisions')
  assert.equal(kpi(none, 'slowest'), 'No decisions')
  assert.equal(kpi(none, 'longest'), 'Nobody waiting')
  assert.equal(text(dashboardView(viewer, tabs[3], turnaround)), text(tree))
})

test('request IDs link to the request page only with explain_any', () => {
  for (const [me, linked] of [[viewer, false], [developer, false], [analyst, true]] as const) {
    for (const tree of [blocksView(me, blocks()), failOpenView(me, failOpen())]) {
      const links = nodes(tree).filter(n => n.tag === 'a')
      const ids = nodes(tree).filter(n => n.tag === 'code' && /^req-/.test(text(n))).map(text)
      assert.equal(ids.length, 1)
      assert.deepEqual(links.map(a => [a.attrs.href, 'data-route' in a.attrs]), linked ? [['/requests/' + ids[0], true]] : [])
    }
  }
  const odd = blocksView(analyst, blocks({ latest: [latest({ request_id: '' }), latest({ request_id: '..' }), latest({ request_id: 'a/b?c' })] }))
  assert.equal(nodes(odd).filter(n => n.tag === 'a').length, 0, 'IDs the request page cannot open stay text')
  assert.match(text(odd), /—/)
  const encoded = blocksView(analyst, blocks({ latest: [latest({ request_id: 'a b%' })] }))
  assert.equal(nodes(encoded).find(n => n.tag === 'a')?.attrs.href, '/requests/a%20b%25')
})

test('Go mux text/plain 404 and 405 and JSON errors become readable dashboard errors', async t => {
  const cases = [
    [404, '404 page not found\n', 'text/plain; charset=utf-8', /no Advisory impact dashboard \(HTTP 404\)[\s\S]*Server response: 404 page not found/],
    [405, 'Method Not Allowed\n', 'text/plain; charset=utf-8', /refused the Advisory impact request \(HTTP 405\)[\s\S]*Server response: Method Not Allowed/],
    [403, '{"error":"forbidden"}', 'application/json', /role cannot read dashboards/],
    [503, '{"error":"The read took too long. Try again."}', 'application/json', /^The read took too long\. Try again\.Choose Refresh/],
  ] as const
  for (const [status, body, type, message] of cases) {
    const mock = t.mock.method(globalThis, 'fetch', async (url: string) => {
      assert.equal(url, '/api/v1/dashboards/impact')
      return new Response(body, { status, headers: { 'Content-Type': type } })
    })
    const err = await readDashboard(tabs[2]).then(() => assert.fail('expected an error'), (e: unknown) => e)
    mock.mock.restore()
    const tree = failure(tabs[2], err)
    assert.match(text(tree), message)
    assert.ok(nodes(tree).some(n => n.attrs.role === 'alert'))
  }
  assert.match(text(failure(tabs[0], new TypeError('Failed to fetch'))), /Failed to fetch/)
})

test('hostile package names and versions stay text in every list', () => {
  const allowed = new Set(['div', 'p', 'section', 'h2', 'dl', 'dt', 'dd', 'span', 'strong', 'small', 'code', 'a', 'time', 'data',
    'table', 'thead', 'tbody', 'tr', 'th', 'td', 'details', 'summary', 'figure', 'svg', 'g', 'title', 'rect', 'path', 'line', 'ul', 'li'])
  for (const value of ['left-pad<img src=x onerror=alert(1)>', '...<script>window.__xss=1</script>...', '..."><svg onload=alert(1)>']) {
    const hostile = latest({ package: { ecosystem: 'npm', name: value }, version: value })
    for (const me of [viewer, analyst]) {
      for (const tree of [blocksView(me, blocks({ latest: [hostile] })), failOpenView(me, failOpen({ latest: [hostile] }))]) {
        assert.equal(text(tree).split(value).length, 3, 'name and version both appear as text')
        for (const n of nodes(tree)) {
          assert.ok(allowed.has(n.tag), n.tag)
          for (const [key, attr] of Object.entries(n.attrs)) {
            assert.doesNotMatch(key, /^(on|style$)/i)
            assert.ok(!attr.includes(value), `${n.tag} ${key}`)
          }
        }
      }
    }
  }
})

test('Home links reviewers to the three oldest requests they can decide and omits empty trends', async t => {
  const exceptions = ['new', 'third', 'mine', 'second', 'oldest'].map(id => ({
    id, requester: id === 'mine' ? analyst.name : 'dev', repository: 'npm', package: id, versions: ['1'], requested_at: span.since,
  }))
  const data: Record<string, unknown> = {
    '/exceptions?state=requested': { exceptions }, '/me/tokens': { tokens: [] },
    '/dashboards/blocks': blocks(), '/dashboards/fail-open': failOpen({ events: 0 }),
  }
  t.mock.method(globalThis, 'fetch', async (url: string) => Response.json(data[url.slice(7)]))
  const page = await home(analyst, new AbortController().signal)
  assert.match(text(page), /Exceptions to review4/)
  assert.doesNotMatch(text(page), /mine@|Fail-open|expiring/)
  assert.deepEqual(nodes(page).filter(e => e.tag === 'a').map(e => e.attrs.href), [
    '/exceptions?state=requested', '/exceptions?state=requested&id=oldest', '/exceptions?state=requested&id=second',
    '/exceptions?state=requested&id=third', '/dashboards',
  ])
})

test('developer Home scopes refusals and highlights only upcoming personal expiries', async t => {
  const soon = { expires_at: '2026-12-08T00:00:00Z' }
  const data: Record<string, unknown> = {
    '/audit?limit=100': { events: [
      { ...latest(), kind: 'artifact_refused' }, { ...latest(), kind: 'artifact_served' },
      { ...latest({ request_id: '..' }), kind: 'artifact_refused' },
    ] },
    '/exceptions?state=approved': { exceptions: [{ ...soon, requester: 'dev' }, { ...soon, requester: 'other' }] },
    '/me/tokens': { tokens: [soon, { ...soon, revoked_at: span.since }, { expires_at: span.since }, { expires_at: span.until }, {}] },
  }
  const reads: string[] = []
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    reads.push(url.slice(7))
    return Response.json(data[url.slice(7)])
  })
  const page = await home(developer, new AbortController().signal, Date.parse('2026-12-01T00:00:00Z'))
  assert.deepEqual(reads.sort(), Object.keys(data).sort())
  assert.match(text(page), /1 approved.*1 active/)
  assert.deepEqual(nodes(page).filter(e => e.tag === 'a').map(e => e.attrs.href),
    ['/audit', '/requests/req-7', '/exceptions/mine?state=approved', '/tokens'])
})

test('viewer Home distinguishes empty results, partial failure and session expiry', async t => {
  let status = 200
  const reads: string[] = []
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    reads.push(url)
    if (url.endsWith('/blocks')) return Response.json(blocks({ enforced: 0 }), { status })
    return Response.json(failOpen({ events: status === 200 ? 0 : 7 }))
  })
  const signal = new AbortController().signal
  assert.match(text(await home(viewer, signal)), /No items to review/)
  assert.deepEqual(reads.sort(), ['/api/v1/dashboards/blocks', '/api/v1/dashboards/fail-open'])
  status = 503
  const partial = await home(viewer, signal)
  assert.match(text(partial), /Could not load enforced blocks/)
  assert.doesNotMatch(text(partial), /No items to review/)
  assert.ok(nodes(partial).some(e => e.attrs.href === '/dashboards?tab=fail-open'))
  status = 401
  await assert.rejects(home(viewer, signal), { status: 401 })
})

test('watchlist puts OSV first, checks both lists against pulls and handles missing feeds', () => {
  const feed: Watchlist = {
    checked: '2026-12-12T00:00:00Z', weekly: 12, stale: true,
    entries: Array.from({ length: 10 }, (_, i) => ({
      cveID: 'CVE-2026-100' + i, vendorProject: 'Example', product: 'Tool',
      vulnerabilityName: 'Example Tool Input Validation Vulnerability', dateAdded: '2026-12-10',
    })),
  }
  const view = cisaView(feed)
  assert.doesNotMatch(text(watchView(false)), /Check my pulls/)
  assert.match(text(watchView(true)), /Check my pulls/)
  const links = nodes(view).filter(n => n.tag === 'a')
  assert.equal(links.length, 11)
  assert.equal(links[1]?.attrs.href, 'https://nvd.nist.gov/vuln/detail/CVE-2026-1000')
  assert.ok(links.every(l => l.attrs.rel === 'noopener noreferrer' && l.attrs.target === '_blank'))
  assert.match(text(view), /cached data/)
  assert.doesNotMatch(text(view), /Check my pulls/)
  const extra = nodes(view).find(n => n.tag === 'details')!
  assert.equal(nodes(extra).filter(n => n.tag === 'li').length, 5)
  assert.ok(!('open' in extra.attrs))

  const report = {
    account: 'dev', severities: {}, skipped: [], versions: [{
      repository: 'npm', package: { ecosystem: 'npm', name: 'tool' }, version: '1', severity: 'high',
      decision: { version: '1', effect: 'warn', basis: '', reason: '', data: 'pending', enforced: false, withhold: false,
        matched: [], findings: [{ id: 'CVE-2026-1000', severity: 'high', class: 'vuln' },
          { id: 'GHSA-example', aliases: ['CVE-2026-1009', 'CVE-2026-1000'], severity: 'high', class: 'vuln' }] },
    }],
  }
  const matched = cisaView(feed, report)
  assert.match(text(matched), /2 of 10 CVEs/)
  assert.match(coverageNotice(report), /Coverage is incomplete/)
  assert.ok(nodes(matched).some(n => n.tag === 'details' && 'open' in n.attrs))
  assert.deepEqual(nodes(matched).filter(n => n.attrs.href === '/pulled').map(text), Array(2).fill('In your pulls · tool@1'))
  const pysec = 'PyPA Advisory Database (https://github.com/pypa/advisory-database) via OSV, CC-BY-4.0, shown as a modified excerpt'
  const osv = osvView({ entries: [{ id: 'GHSA-example', ecosystem: 'pypi', package: 'lib-a', packages: 3,
    summary: 'Example advisory', modified: '2026-12-10T00:00:00Z', source: pysec }], stale: ['pypi'], unavailable: ['maven'] }, report)
  assert.match(text(osv), /unavailable for Maven.*stale OSV data for PyPI.*Found in your pulls.*PyPI · lib-a and 2 more.*In your pulls · tool@1/)
  const credited = text(osvView({ entries: ['PYSEC-1', 'PYSEC-2', 'MAL-1'].map(id => ({ id, ecosystem: 'pypi', package: 'lib-a', packages: 1,
    summary: 'Example', modified: '2026-12-10T00:00:00Z', source: id.startsWith('MAL') ? 'OpenSSF Malicious Packages via OSV, Apache-2.0' : pysec })) }))
  assert.ok(credited.endsWith('OSV · ' + pysec + ' · OpenSSF Malicious Packages via OSV, Apache-2.0'), credited)
  assert.ok(nodes(osv).some(n => n.attrs.href === 'https://osv.dev/vulnerability/GHSA-example'))
  assert.match(text(osvView(null)), /Could not load OSV/)
  assert.match(text(osvView({ entries: [] })), /No critical advisories/)
  assert.deepEqual(nodes(watchView(true)).filter(n => n.attrs.id?.endsWith('-list')).map(n => n.attrs.id), ['osv-list', 'cisa-list'])
  const offline = cisaView({ entries: [], stale: true, weekly: 0 })
  assert.match(text(offline), /feed unavailable/)
  assert.ok(nodes(offline).some(n => n.attrs.href?.startsWith('https://www.cisa.gov/')))
  assert.doesNotMatch(text(offline), /Check my pulls|last 7 days/)

  const empty = { account: 'dev', severities: {}, skipped: [], versions: [] }
  assert.doesNotMatch(coverageNotice(empty), /incomplete/)
  for (const skipped of [{ skipped: [{ entry: 'a', reason: 'removed' }] }, { skipped_omitted: 1 }]) {
    assert.match(coverageNotice({ ...empty, ...skipped }), /Coverage is incomplete/)
  }
})

test('desktop Home shows the actual gateway port and needs no personal endpoints', async t => {
  const me: Account = { desktop: true, name: 'desktop', roles: ['admin'], groups: [],
    permissions: ['read_dashboards', 'explain_own', 'administer'] }
  const reads: string[] = []
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    reads.push(url)
    if (url.endsWith('/blocks')) return Response.json(blocks({ enforced: 0 }))
    return Response.json({ events: 0, days: [] })
  })
  await home(me, new AbortController().signal)
  assert.deepEqual(reads.sort(), ['/api/v1/dashboards/blocks', '/api/v1/dashboards/fail-open'])
  const gateway_url = 'http://127.0.0.1:7777'
  const repositories = ['npm', 'pypi', 'maven', 'nuget'].map(id => ({ id, ecosystem: id }))
  repositories.push({ id: 'images', ecosystem: 'oci' })
  const panel = gatewayPanel({ repositories, gateway_url }, { status: 'ok', ecosystems: { npm: { state: 'complete' } } })
  assert.deepEqual(nodes(panel).filter(e => e.tag === 'code').map(text),
    [...['/npm/', '/pypi/simple/', '/maven/', '/nuget/v3/index.json'].map(p => gateway_url + p),
      'docker pull 127.0.0.1:7777/images/library/alpine:3.22'])
  assert.match(text(panel), /Advisories complete/)
  assert.match(text(panel), /Advisories unavailable/)
  assert.match(text(panel), /Scans require Trivy/)
  for (const [state, label] of [['active', 'Trivy active'], ['stale', 'Trivy database stale'], ['unavailable', 'Trivy unavailable']] as const) {
    const view = gatewayPanel({ repositories, gateway_url }, { status: 'ok', ecosystems: { oci: { state } } })
    assert.ok(text(view).includes(label))
    assert.doesNotMatch(text(view), /Scans require Trivy/)
  }
  assert.doesNotMatch(text(frame(tabs[0], true)), /Exception turnaround/)
})
