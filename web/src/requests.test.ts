// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Account } from './api.ts'
import type { Child, El } from './tree.ts'
import { type AuditEvent, type Explanation, explainPath, osvLink, stored } from './decisions.ts'
import { duration, displayDuration, mine } from './exceptions.ts'
import { explained, notFound, refusalList, requestDetail, requestLookup, requestRule } from './requests.ts'
import { mayAddRule } from './rule-draft.ts'
import { shell } from './shell.ts'

function text(child: Child): string {
  return typeof child === 'string' ? child : child.kids.map(text).join('')
}

function nodes(child: Child): El[] {
  return typeof child === 'string' ? [] : [child, ...child.kids.flatMap(nodes)]
}

const me: Account = { name: 'dev', roles: [], permissions: ['request_exception'], groups: [] }
const pkg = { name: 'demo', ecosystem: 'npm' }
const facts = { effect: 3, basis: 2, reason: 'rule_block', enforced: true, top_severity: 4, policy_gen: 2, findings_gen: 3 }
const event: AuditEvent = { id: '1', request_id: 'a', at: 'now', kind: 'artifact_refused', repository: 'npm-a', package: pkg, version: '1', decision: facts }
const answer: Explanation = {
  package: pkg, policy_generation: 2, findings_generation: 3,
  rules: { a: 'This version needs review.' },
  decisions: [{ version: '1', effect: 'block', enforced: true, withhold: true, data: 'complete', rule: 'a',
    reason: 'rule_block', basis: 'rule', matched: [], findings: [
      { id: 'DEMO', severity: 'high', class: 'vulnerability', fixed_in: ['2.0'], summary: 'test', source: 'OSV' },
    ] }],
}

test('stored numeric facts and metadata outcomes', () => {
  for (const [i, name] of ['allow', 'warn', 'block'].entries()) assert.match(text(stored({ effect: i + 1 })), new RegExp(name))
  for (const [i, name] of ['hard block', 'rule', 'baseline', 'unverified'].entries()) assert.match(text(stored({ basis: i + 1 })), new RegExp(name))
  for (const [i, name] of ['unrated', 'low', 'medium', 'high', 'critical'].entries()) assert.match(text(stored({ top_severity: i + 1 })), new RegExp(name))
  const filtered: AuditEvent = { kind: 'metadata_filtered', id: '2', at: 'now', request_id: 'other',
    detail: { withheld: 2, passed_through: 1, groups: [{ facts, versions: ['1', '2'] }, { facts: { ...facts, enforced: false }, versions: ['3'] }] } }
  const page = text(requestDetail(me, filtered))
  assert.match(page, /1 \(withheld\)2 \(withheld\)3 \(passed through\)/)
  assert.match(text(refusalList([event, filtered, { ...event, kind: 'artifact_served' }], true)), /2 refusals in the last 3/)
  assert.match(text(notFound()), /Security analyst/)
})

test('a size refusal stays distinct from policy and other upstream failures', () => {
  const desktop = { ...me, desktop: true, permissions: ['administer'] }
  const request_id = '01a27b55e507752e93697aa3a505254b'
  const decision = { effect: 1, basis: 4, enforced: true, reason: 'artifact_too_large' }
  const refused = { ...event, request_id, decision }
  assert.match(text(stored(decision)), /HTTP 502.*4 GiB.*Policy.*allow.*artifact_too_large/)
  const blob = 'sha256:' + 'a'.repeat(64)
  const layer = { ...refused, package: { name: 'team/app', ecosystem: 'oci' }, detail: { blob } }
  for (const item of [refused, layer]) {
    const view = text(requestDetail(desktop, item))
    assert.ok(view.includes('Request ID ' + request_id))
    assert.match(view, /HTTP 502.*4 GiB.*Policy.*allow/)
    assert.doesNotMatch(view, /Request exception|purge|retry|repeat the pull/i)
  }
  assert.match(text(requestDetail(desktop, refused)), /package file/)
  const image = text(requestDetail(desktop, layer))
  assert.match(image, /per blob/)
  assert.ok(image.includes(blob))
  assert.doesNotMatch(text(requestDetail(me, refused)), /Request exception/)
  for (const reason of ['upstream_failed', 'rule_block_hard']) {
    const view = text(requestDetail(desktop, { ...refused, decision: { ...decision, reason } }))
    assert.ok(view.includes(reason))
    assert.doesNotMatch(view, /4 GiB/)
  }
})

test('the generation banner appears only for a different policy or advisory generation', () => {
  const current = text(requestDetail(me, event, answer))
  assert.match(current, /Fixed in 2.0/)
  assert.match(current, /This version needs review/)
  assert.doesNotMatch(current, /changed since/)
  for (const diff of [{ policy_generation: 3 }, { findings_generation: 4 }]) {
    assert.match(text(requestDetail(me, event, { ...answer, ...diff })), /policy or advisories changed since/)
  }
  assert.match(current, /Request exception/)
  assert.doesNotMatch(text(requestDetail({ ...me, permissions: [] }, event, answer)), /Request exception/)
})

test('durations, query parameters and advisory links', () => {
  assert.equal(duration('1', 'minutes'), '1m')
  assert.throws(() => duration('0.99', 'minutes'))
  assert.equal(duration('3', 'days'), '72h')
  assert.equal(duration('0.5', 'hours'), '0.5h')
  assert.throws(() => duration('91', 'days'))
  assert.throws(() => duration('', 'hours'))
  assert.equal(displayDuration('24h0m0s'), '1 day')
  assert.equal(explainPath('r', '@org/pkg', ['a+b', '2'], 'a:b'), '/explain?repository=r&package=%40org%2Fpkg&version=a%2Bb&version=2&account=a%3Ab')
  assert.equal(osvLink('https://osv.dev/vulnerability/ID'), 'https://osv.dev/vulnerability/ID')
  for (const url of ['javascript:alert(1)', 'https://osv.dev.example/', 'https://osv.dev@evil/', 'http://osv.dev/']) assert.equal(osvLink(url), null)
})

test('untrusted package, version, advisory and reasons remain text', () => {
  for (const value of ['left-pad<img src=x onerror=alert(1)>', '<script>window.__xss=1</script>', '"><svg onload=alert(1)>']) {
    const hostile = { ...event, package: { ...pkg, name: value }, version: value }
    const detail = requestDetail(me, hostile, { ...answer, rules: { a: value },
      decisions: answer.decisions.map(d => ({ ...d, version: value, findings: d.findings.map(f => ({ ...f, summary: value, url: 'javascript:' + value })) })) })
    const list = mine([{ id: 'a', requester: 'dev', package: value, versions: [value], reason: value, repository: 'npm', ecosystem: 'npm',
      expires_in: '1h0m0s', state: 'requested', requested_at: 'today' }], 'dev', '')
    for (const tree of [detail, list]) {
      assert.ok(text(tree).split(value).length >= 4)
      assert.ok(nodes(tree).every(n => !['img', 'script', 'svg'].includes(n.tag) && !Object.keys(n.attrs).some(k => /^on/i.test(k))))
    }
  }
})

test('a registry request keeps its original digest and scan state next to the current decision', () => {
  const digest = 'sha256:' + 'a'.repeat(64)
  const image = { name: 'library/alpine', ecosystem: 'oci' }
  const item = { ...event, repository: 'images', package: image, version: digest,
    detail: { reference: 'latest', digest, data: 'pending' } }
  const current = { ...answer, package: image, decisions: answer.decisions.map(d => ({ ...d, version: digest })) }
  const view = text(requestDetail(me, item, current))
  assert.ok(view.includes('Requested latestResolved digest ' + digest))
  assert.match(view, /At request time.*Scan pending.*Current decision.*Scan complete/)
  const pending = { ...current, decisions: current.decisions.map(d => ({ ...d, data: 'pending' })) }
  const disabled = text(requestDetail(me, item, pending, 0, true))
  assert.match(disabled, /At request time.*No scan result was available.*Current decision.*Image scanning is off/)
  assert.doesNotMatch(disabled, /Check again/)
  assert.match(text(explained(me, 'images', pending, true)), /Image scanning is off/)
  const filters = nodes(requestLookup()).filter(n => n.tag === 'option').map(o => o.attrs.value)
  assert.ok(filters.includes('oci') && filters.includes('helm'))
})

test('chart decisions name known images and disclose unresolved references as text', () => {
  const page = requestDetail(me, { ...event, package: { name: 'cart', ecosystem: 'helm' }, version: '1.2.3',
    detail: { data: 'unavailable', images: ['example.org/worker:2'], blocked_by: 'example.org/worker:2', missing: ['<img src=x>'] } })
  assert.match(text(page), /Blocked by image example.org\/worker:2.*Repeat the pull/)
  assert.match(text(page), /Incomplete scan coverage.*example.org\/worker:2.*Unresolved references.*<img src=x>.*Template logic/)
  assert.ok(!nodes(page).some(n => n.tag === 'img'))
})

test('only the requester can submit a linked Helm refusal with an overridable chart block', () => {
  const chart = { name: 'team/demo', ecosystem: 'helm' }
  const refusal = { ...event, package: chart, consumer: { id: me.name, kind: 2 }, detail: { coverage_digest: 'key' } }
  const current = { ...answer, package: chart, recorded: refusal }
  const page = requestDetail(me, refusal, current)
  const form = nodes(page).find(n => n.attrs.id === 'exception')
  assert.equal(form?.attrs['data-request-id'], 'a')
  assert.match(text(page), /Approval applies only to dev for this chart version.*checks each image/)
  assert.equal(explainPath('charts', chart.name, ['1'], me.name, 'a+b'),
    '/explain?repository=charts&package=team%2Fdemo&version=1&account=dev&request_id=a%2Bb')
  for (const change of [
    { kind: 'artifact_served' }, { consumer: { id: 'other', kind: 2 } }, { consumer: { id: me.name, kind: 1 } },
    { decision: { ...facts, enforced: false } }, { decision: { ...facts, basis: 1 } },
    { detail: {} }, { detail: { ...refusal.detail, blob: 'blob' } }, { request_id: 'other' },
  ]) {
    assert.doesNotMatch(text(requestDetail(me, { ...refusal, ...change }, current)), /Request exception/)
  }
  for (const change of [{ data: 'stale' }, { data: 'unavailable' }, { basis: 'hard_block' }, { withhold: false }]) {
    const decisions = current.decisions.map(d => ({ ...d, ...change }))
    assert.doesNotMatch(text(requestDetail(me, refusal, { ...current, decisions })), /Request exception/)
  }
  assert.doesNotMatch(text(requestDetail(me, refusal)), /Request exception/)
})

test('Inspect a request explains where to find the ID and links to Audit trail; the header form stays clean', () => {
  const dev: Account = { ...me, permissions: ['explain_own', 'request_exception'] }
  const page = shell(dev, '/requests/req-1', false, requestLookup())
  const all = nodes(page)
  const inspect = all.find(n => n.attrs.id === 'inspect')!
  const help = all.find(n => n.attrs.id === 'inspect-help')!
  assert.equal(nodes(inspect).find(n => n.tag === 'input')?.attrs['aria-describedby'], 'inspect-help')
  assert.equal(text(help), 'Find the request ID in the Request column of Audit trail. Select the ID there to open the request directly. Your package client may also show it in an error message.')
  assert.equal(all.filter(n => n.attrs.id === 'inspect-help').length, 1)
  const link = nodes(help).find(n => n.tag === 'a')!
  assert.deepEqual([text(link), link.attrs.href, 'data-route' in link.attrs], ['Audit trail', '/audit', true])
  const jump = all.find(n => n.attrs.id === 'jump')!
  assert.ok(!nodes(jump).some(n => 'aria-describedby' in n.attrs))
  assert.doesNotMatch(text(jump), /Audit trail/)
})

const developer = ['read_dashboards', 'own_tokens', 'explain_own', 'request_exception']
const analyst = [...developer, 'explain_any', 'read_policy', 'read_users', 'decide_exception']
const policyAdmin: Account = { ...me, permissions: [...developer, 'explain_any', 'read_policy', 'decide_exception', 'write_policy'] }

// drafts reads the target of each Add Rule button in a tree.
function drafts(tree: El) {
  return nodes(tree).filter(n => n.attrs['data-add-rule']).map(n => {
    assert.deepEqual([n.tag, n.attrs.type, text(n)], ['button', 'button', 'Add Rule'])
    const url = new URL(n.attrs['data-add-rule']!, 'http://decant.invalid')
    assert.equal(url.pathname, '/rules')
    return Object.fromEntries(url.searchParams)
  })
}

test('Add Rule needs both read_policy and write_policy', () => {
  const all = [...policyAdmin.permissions, 'read_users', 'administer']
  for (const [role, account, shown] of [
    ['Desktop', { ...me, desktop: true, permissions: all }, true], ['Policy admin', policyAdmin, true], ['Admin', { ...me, permissions: all }, true],
    ['Developer', { ...me, permissions: developer }, false], ['Viewer', { ...me, permissions: ['read_dashboards'] }, false],
    ['Security analyst', { ...me, permissions: analyst }, false], ['write only', { ...me, permissions: ['write_policy'] }, false],
  ] as const) {
    const who: Account = { ...account, permissions: [...account.permissions] }
    assert.equal(mayAddRule(who), shown, role)
    for (const tree of [requestDetail(who, event, answer), explained(who, 'npm-a', answer)]) {
      assert.equal(drafts(tree).length, shown ? 1 : 0, role)
      assert.equal(/Add Rule/.test(text(tree)), shown, role)
    }
  }
})

test('a refusal by name alone shows its recorded decision and how to ask for an exception', () => {
  const { version: _, ...byName } = event
  const shown = text(requestDetail(me, { ...byName, decision: { ...facts, rule: 'rule-7' } }))
  assert.match(shown, /rule-7/)
  assert.match(shown, /Request lookup/)
})

test('a request offers Add Rule for the version it names, and metadata for the selected version', () => {
  const target = { ecosystem: 'npm', repository: 'npm-a', package: 'demo' }
  assert.deepEqual(drafts(requestDetail(policyAdmin, event)), [{ ...target, version: '1' }])
  const filtered: AuditEvent = { kind: 'metadata_filtered', id: '2', at: 'now', repository: 'npm-a', package: pkg,
    detail: { withheld: 2, passed_through: 1, groups: [{ facts, versions: ['1', '2'] }, { facts: { ...facts, enforced: false }, versions: ['3'] }] } }
  for (const [i, version] of ['1', '2', '3'].entries()) {
    assert.deepEqual(drafts(requestDetail(policyAdmin, filtered, answer, i)), [{ ...target, version }])
    assert.deepEqual(drafts(requestRule(policyAdmin, filtered, i)[0]!), [{ ...target, version }])
  }
  const { package: _, ...unnamed } = event
  assert.deepEqual(drafts(requestDetail(policyAdmin, unnamed)), [])
})

test('Add Rule names an image by its manifest digest, and never by a tag or a layer', () => {
  const digest = 'sha256:' + 'a'.repeat(64)
  const other = 'sha256:' + 'b'.repeat(64)
  const image = { name: 'library/alpine', ecosystem: 'oci' }
  const target = { ecosystem: 'oci', repository: 'images', package: 'library/alpine' }
  const pull = { ...event, repository: 'images', package: image }
  for (const [change, want] of [
    [{ version: digest, detail: { reference: 'latest', digest } }, { ...target, version: digest }],
    [{ version: digest, detail: { digest: other } }, { ...target, version: digest }],
    [{ version: 'latest', detail: { digest } }, { ...target, version: digest }],
    [{ version: '', detail: { digest } }, { ...target, version: digest }],
    [{ version: 'latest', detail: {} }, target],
    [{ version: digest, kind: 'blob_denied' }, target],
  ] as const) assert.deepEqual(drafts(requestDetail(policyAdmin, { ...pull, ...change })), [want])
  const chart = { ...event, package: { name: 'cart', ecosystem: 'helm' }, version: '1.2.3', detail: { digest } }
  assert.equal(drafts(requestDetail(policyAdmin, chart))[0]!.version, '1.2.3')

  const decision = answer.decisions[0]!
  assert.deepEqual(drafts(explained(policyAdmin, 'images', { ...answer, package: image, decisions: [
    { ...decision, version: digest }, { ...decision, version: 'latest', digest: other }] })),
    [{ ...target, version: digest }, { ...target, version: other }])
})
