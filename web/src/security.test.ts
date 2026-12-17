// SPDX-License-Identifier: AGPL-3.0-or-later

import { goDurationSeconds } from './duration.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { api, type Account } from './api.ts'
import { checkQuery, readQuery, trailPath, trailRows, trailView, utcTime, type TrailEvent, type TrailQuery } from './audit-trail.ts'
import type { Explanation } from './decisions.ts'
import { decisionBody, lifetime, queueItems, queuePage, requestPane, traceView, type Queued } from './exception-queue.ts'
import { render, type Doc } from './render.ts'
import type { Child, El } from './tree.ts'

function text(child: Child): string {
  return typeof child === 'string' ? child : child.kids.map(text).join('')
}

function nodes(child: Child): El[] {
  return typeof child === 'string' ? [] : [child, ...child.kids.flatMap(nodes)]
}

function buttons(tree: El): Record<string, boolean> {
  return Object.fromEntries(nodes(tree).filter(n => n.tag === 'button').map(b => [text(b), 'disabled' in b.attrs]))
}

const developer = ['signed_in', 'read_dashboards', 'explain_own', 'own_tokens', 'request_exception']
const analyst: Account = { name: 'security-analyst', roles: ['security_analyst'], groups: [],
  permissions: [...developer, 'explain_any', 'decide_exception', 'read_policy'] }
const dev: Account = { name: 'developer', roles: ['developer'], groups: [], permissions: developer }
const request: Queued = { id: 'x1', requester: 'dex1:dev000', repository: 'npm-public', ecosystem: 'npm', package: 'lodash',
  versions: ['4.17.19'], reason: 'CI pins this version', expires_in: '72h0m0s', state: 'requested',
  requested_at: '2026-12-10T10:04:05.5-05:00' }
const finding = (id: string) => ({ id, severity: 'high', class: 'vulnerability', summary: 'Summary ' + id, source: 'OSV' })
const explanation: Explanation = {
  package: { ecosystem: 'npm', name: 'lodash' }, policy_generation: 4, findings_generation: 2,
  rules: { r1: 'Security review required' },
  decisions: [{ version: '4.17.19', effect: 'block', basis: 'rule', reason: 'rule_block', data: 'complete', rule: 'r1',
    enforced: true, withhold: true, findings: [finding('GHSA-1'), finding('GHSA-2'), finding('GHSA-3')],
    matched: [{ rule: 'r1', action: 'block', outcome: 'won' },
      { rule: 'toString', action: 'allow', outcome: 'lost', lost_on: 'scope_specificity' }] }],
}
const query: TrailQuery = { account: '', ecosystem: '', package: '', since: '', until: '', limit: '', count: false, cursor: '' }
const refused: TrailEvent = { id: 'e1', at: '2026-12-10T10:04:05.123456789-05:00', kind: 'artifact_refused', request_id: 'req-1',
  consumer: { id: 'developer', kind: 2, groups: ['devs'] }, repository: 'npm-public', package: { ecosystem: 'npm', name: 'lodash' },
  version: '4.17.19', decision: { effect: 3, basis: 2, reason: 'rule_block', enforced: true, rule: 'r1', top_severity: 4 } }
const failed: TrailEvent = { id: 'e2', at: '2026-12-10T15:04:06Z', kind: 'sign_in_failed', detail: { provider: 'dex1', reason: 'exchange_failed', error: 'bad code' } }

test('all five states show their word and only the controls their state allows', () => {
  const expected: Record<string, Record<string, boolean>> = {
    requested: { Approve: false, Deny: false }, approved: { Revoke: false }, expired: { Revoke: false }, denied: {}, revoked: {},
  }
  const items = Object.keys(expected).map((state, i) => ({ ...request, id: 'x' + i, state }))
  const list = queueItems(items, '', 1)
  for (const state of Object.keys(expected)) assert.match(text(list), new RegExp(state))
  const links = nodes(list).filter(n => n.tag === 'a')
  assert.deepEqual(links.map(a => a.attrs['aria-current']), ['false', 'true', 'false', 'false', 'false'])
  assert.equal(links[1]?.attrs.href, '/exceptions?state=&id=x1')
  for (const x of items) assert.deepEqual(buttons(requestPane(analyst, x)), expected[x.state])
  assert.match(text(queueItems([], 'denied', -1)), /No denied requests/)
  assert.match(text(queuePage(items, 'requested')), /Requests5 requests.*Select a request/)
  assert.deepEqual(buttons(requestPane(dev, request)), {})
})

test('the confirmation survives removal of the decision form', () => {
  for (const state of ['denied', 'revoked']) {
    const pane = requestPane(analyst, { ...request, state }, 'Saved.')
    assert.match(text(pane), /Saved\./)
    assert.deepEqual(buttons(pane), {})
  }
})

test('nobody may decide their own request, though they may revoke their own approval', () => {
  const own = { ...request, requester: analyst.name }
  const pane = requestPane(analyst, own)
  assert.deepEqual(buttons(pane), { Approve: true, Deny: true })
  assert.match(text(pane), /Nobody may decide their own request/)
  assert.deepEqual(buttons(requestPane(analyst, { ...own, state: 'approved' })), { Revoke: false })
  assert.doesNotMatch(text(requestPane(analyst, request)), /Nobody may decide/)
})

test('Go durations read as people say them', () => {
  for (const [go, words] of [['72h0m0s', '3 days'], ['24h0m0s', '1 day'], ['1h30m0s', '1 hour 30 minutes'], ['30m0s', '30 minutes'],
    ['1m0s', '1 minute'], ['36h0m0s', '36 hours'], ['1m30.5s', '1 minute 30.5 seconds'], ['soon', 'soon'], ['0s', '0s']]) {
    assert.equal(lifetime(go ?? ''), words)
  }
  assert.equal(goDurationSeconds('2160h0m0s'), 90 * 86400)
  assert.equal(goDurationSeconds('1.5ms'), 0.0015)
  assert.equal(goDurationSeconds('72h0m0sx'), null)
  const pane = text(requestPane(analyst, { ...request, state: 'approved', expires_at: '2026-12-11T00:00:00+01:00', decided_by: 'admin',
    decision_reason: 'Ticket 42' }))
  assert.match(pane, /Lifetime asked3 days/)
  assert.match(pane, /Requested2026-12-10T15:04:05Z/)
  assert.match(pane, /Expires2026-12-10T23:00:00Z/)
  assert.match(pane, /Approved by admin: Ticket 42/)
})

test('the decision trace shows the deciding rule, every matched rule and the findings', () => {
  const trace = traceView(explanation)
  const words = text(trace)
  assert.match(words, /block.*basis rule.*rule_block.*data complete/)
  assert.match(words, /Deciding rule r1Security review required/)
  assert.match(words, /wonblockr1/)
  assert.match(words, /lostallowtoStringlost on scope specificity/)
  assert.doesNotMatch(words, /function|native code/)
  assert.match(words, /GHSA-1.*GHSA-2.*1 more finding.*GHSA-3/)
  assert.equal(nodes(trace).filter(n => n.tag === 'details').length, 1)
  const two = traceView({ ...explanation, decisions: explanation.decisions.flatMap(d => [d, { ...d, version: '4.17.18', matched: [], findings: [] }]) })
  assert.match(text(two), /4\.17\.19.*4\.17\.18.*No rule matched.*No findings/)
})

test('decision bodies need a reason to deny and shorten approvals in hours', () => {
  assert.throws(() => decisionBody('deny', '', ''), /reason to deny/)
  assert.deepEqual(decisionBody('deny', 'No ticket', '5'), { reason: 'No ticket' })
  assert.deepEqual(decisionBody('approve', '', '12'), { expires_in: '12h' })
  assert.deepEqual(decisionBody('approve', 'ok', ''), { reason: 'ok' })
  assert.deepEqual(decisionBody('revoke', '', ''), {})
  assert.throws(() => decisionBody('approve', '', '0'), /one minute to 90 days/)
})

test('the audit trail pages with the opaque cursor and keeps the filters', () => {
  const q = readQuery(new URLSearchParams('account=dex1:dev000&ecosystem=npm&package=lodash&limit=50&count=true&cursor=abc'), analyst)
  assert.equal(trailPath(q), '/audit?account=dex1%3Adev000&ecosystem=npm&package=lodash&limit=50&count=true&cursor=abc')
  assert.deepEqual(readQuery(new URLSearchParams(trailPath(q).slice(7)), analyst), q)
  const view = trailView(analyst, q, { events: [refused, failed], next: 'n/x+y', count: 7 })
  const links = Object.fromEntries(nodes(view).filter(n => n.tag === 'a').map(a => [text(a), a.attrs.href]))
  assert.equal(links['Next page'], '/audit?account=dex1%3Adev000&ecosystem=npm&package=lodash&limit=50&count=true&cursor=n%2Fx%2By')
  assert.equal(links['First page'], '/audit?account=dex1%3Adev000&ecosystem=npm&package=lodash&limit=50&count=true')
  assert.equal(links['req-1'], '/requests/req-1')
  assert.match(text(view), /7 events match/)
  const last = trailView(analyst, query, { events: [refused], count: 1 })
  assert.match(text(last), /1 event matches these filters/)
  assert.match(text(last), /1 event on this page/)
  assert.match(text(last), /End of the trail/)
  assert.ok(!nodes(last).some(n => n.tag === 'a' && /page/.test(text(n))))
  assert.equal(trailPath(query), '/audit')
})

test('audit history shows the exact retention boundary on filtered pages and empty results', () => {
  const pruned_before = '2026-10-11T12:34:56.000000001Z'
  const q = { ...query, account: 'developer', count: true, cursor: 'next' }
  const page = { events: [refused], count: 2 }
  const view = trailView(analyst, q, { ...page, pruned_before })
  assert.ok(text(view).includes(pruned_before))
  assert.match(text(view), /Counts include only retained events.*2 events match.*artifact refused.*First page/)
  const empty = trailView(dev, query, { events: [], pruned_before })
  assert.ok(text(empty).includes(pruned_before))
  assert.match(text(empty), /No events match/)
  assert.doesNotMatch(text(trailView(analyst, q, page)), /retained events/)
  assert.doesNotMatch(text(trailView(dev, query, { events: [] })), /retained events/)
})

test('only explain_any sees and sends the account filter', () => {
  const inputs = (me: Account) => nodes(trailView(me, query, { events: [] })).filter(n => n.tag === 'input').map(n => n.attrs.name)
  assert.ok(inputs(analyst).includes('account'))
  assert.ok(!inputs(dev).includes('account'))
  const own = readQuery(new URLSearchParams('account=someone&count=true'), dev)
  assert.equal(trailPath(own), '/audit?count=true')
  assert.equal(checkQuery(own, dev), '')
  assert.notEqual(checkQuery(own, analyst), '')
})

test('the kind filter narrows the page in hand and says so', () => {
  const view = trailView(analyst, query, { events: [refused, failed, { ...failed, id: 'e3' }] })
  assert.match(text(view), /Kind \(this page only\)/)
  const options = nodes(view).filter(n => n.tag === 'option' && n.attrs.value !== undefined && /^\d+$/.test(n.attrs.value))
  assert.deepEqual(options.map(text), ['artifact refused', 'sign in failed'])
  const rows = trailRows([refused, failed, { ...failed, id: 'e3' }], 'sign_in_failed')
  assert.match(text(rows), /2 of 3 events on this page/)
  assert.equal(nodes(rows).filter(n => n.tag === 'tr').length, 3)
  assert.match(text(trailRows([refused], 'sign_in')), /No events match/)
})

test('filters are checked before a read, and times with Z or an offset read alike', () => {
  assert.equal(utcTime('2026-12-10T10:04:05.123456789-05:00'), '2026-12-10T15:04:05Z')
  assert.equal(utcTime('2026-12-10T15:04:05Z'), '2026-12-10T15:04:05Z')
  assert.equal(utcTime('yesterday'), 'yesterday')
  assert.equal(checkQuery({ ...query, since: '2026-12-10T10:04:05-05:00', until: '2026-12-11T00:00:00.5Z' }, analyst), '')
  const bads: Partial<TrailQuery>[] = [{ ecosystem: 'npm' }, { package: 'lodash' }, { since: '2026-12-10' },
    { until: '2026-12-10 10:00:00Z' }, { limit: '1001' }, { limit: '0' }, { limit: '1.5' }, { count: true }]
  for (const bad of bads) {
    assert.notEqual(checkQuery({ ...query, ...bad }, analyst), '')
  }
  assert.equal(checkQuery({ ...query, count: true, account: 'developer' }, analyst), '')
  const row = text(trailRows([refused, failed], ''))
  assert.match(row, /2026-12-10T15:04:05Z.*artifact refused.*developerGroups devs.*lodash@4\.17\.19.*block · rule/)
  assert.match(row, /sign in failed.*provider dex1.*reason exchange_failed.*error bad code/)
  assert.match(text(trailRows([{ ...refused, request_id: '..' }], '')), /\.\./)
  assert.ok(!nodes(trailRows([{ ...refused, request_id: '../x' }], '')).some(n => n.tag === 'a'))
})

test('Go mux text/plain 404 and 405 answers show their words in the pane', async t => {
  for (const [status, body] of [[404, '404 page not found\n'], [405, 'Method Not Allowed\n']] as const) {
    const mock = t.mock.method(globalThis, 'fetch', async () => new Response(body, { status, headers: { 'Content-Type': 'text/plain; charset=utf-8' } }))
    const error = await api('/explain?x').catch((e: unknown) => e)
    mock.mock.restore()
    assert.ok(error instanceof Error)
    for (const tree of [traceView(error), trailView(analyst, query, error)]) {
      const alert = nodes(tree).find(n => n.attrs.role === 'alert')
      assert.equal(alert && text(alert), body.trim())
      assert.ok(!nodes(tree).some(n => n.tag === 'table'))
    }
  }
})

test('hostile names, reasons and details stay text in every security view', () => {
  const fake = {
    createElement: (tag: string) => ({ tag, setAttribute() {}, append() {} }),
    createTextNode: (data: string) => ({ data }),
  } as unknown as Doc
  for (const value of ['left-pad<img src=x onerror=alert(1)>', '...<script>window.__xss=1</script>...', '..."><svg onload=alert(1)>']) {
    const x: Queued = { ...request, requester: 'dex1:' + value, package: value, versions: [value], reason: value, state: 'revoked',
      decided_by: value, decision_reason: value, revoked_by: value, revoke_reason: value }
    const events: TrailEvent[] = [
      { ...refused, consumer: { id: 'dex1:' + value, groups: [value] }, package: { ecosystem: 'npm', name: value }, version: value },
      { ...failed, detail: { error: value, reason: value, account: value } },
    ]
    const trees = [queueItems([x], '', 0), requestPane(analyst, { ...x, state: 'requested' }), requestPane(analyst, x),
      traceView({ ...explanation, rules: { r1: value }, decisions: explanation.decisions.map(d => ({ ...d, version: value,
        findings: [{ ...finding(value), summary: value, url: 'javascript:' + value }] })) }),
      trailView(analyst, query, { events }), trailRows(events, 'sign_in_failed')]
    for (const tree of trees) {
      assert.ok(text(tree).includes(value))
      render(fake, tree)
      for (const node of nodes(tree)) {
        assert.ok(!['img', 'script', 'svg'].includes(node.tag))
        for (const [key, attr] of Object.entries(node.attrs)) {
          assert.doesNotMatch(key, /^on/i)
          assert.ok(!attr.includes(value) && !attr.includes('<'), `${node.tag} ${key}=${attr}`)
        }
      }
    }
  }
})

test('a Helm queue item identifies the refusal and waits for the recorded coverage before approval', () => {
  const linked = { ...request, ecosystem: 'helm', repository: 'charts', package: 'team/demo', request_id: 'pull-1' }
  const pane = requestPane(analyst, linked)
  assert.equal(nodes(pane).find(n => n.tag === 'a')?.attrs.href, '/requests/pull-1')
  assert.match(text(pane), /Approval applies only to dex1:dev000 for this chart version/)
  assert.deepEqual(buttons(pane), { Approve: true, Deny: false })
  const recorded = { id: '1', at: request.requested_at, kind: 'artifact_refused', request_id: 'pull-1',
    decision: { reason: 'rule_block' }, detail: { images: ['registry.example/team/tiny:v1'] } }
  assert.match(text(traceView({ ...explanation, recorded })),
    /Refused 2026-12-10T15:04:05Z · rule_block.*team\/tiny:v1.*Current chart decision.*data complete/)
})
