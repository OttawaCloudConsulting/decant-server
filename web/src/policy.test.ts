// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { api, ApiError, type Account } from './api.ts'
import type { Repositories } from './decisions.ts'
import { policyPage } from './policy.ts'
import { deleteForm, dryRunFailure, dryRunView, mayWrite, problem, ruleFrom, rulesView, ruleTable, type DryRun, type Rule } from './rules.ts'
import { cacheControls, cacheSize, loadSettings, nextGenerationTag, rowsOf, saveFailure, saveSettings, settingsFrom, settingsView, updateView, type SettingsForm, type Settings, type UpdateStatus } from './settings.ts'
import type { Child, El } from './tree.ts'

function text(child: Child): string {
  return typeof child === 'string' ? child : child.kids.map(text).join('')
}

function nodes(child: Child): El[] {
  return typeof child === 'string' ? [] : [child, ...child.kids.flatMap(nodes)]
}

function buttons(tree: El): El[] {
  return nodes(tree).filter(n => n.tag === 'button')
}

const read = ['signed_in', 'read_dashboards', 'explain_own', 'own_tokens', 'request_exception', 'explain_any', 'decide_exception', 'read_policy']
const analyst: Account = { name: 'an1', roles: ['security_analyst'], groups: [], permissions: read }
const policyAdmin: Account = { name: 'pa1', roles: ['policy_admin'], groups: [], permissions: [...read, 'write_policy'] }
const admin: Account = { name: 'root', roles: ['admin'], groups: [], permissions: [...read, 'write_policy', 'administer'] }
const config: Repositories = { repositories: [{ id: 'npm-public', ecosystem: 'npm' }], gateway_url: 'http://gw' }

const block: Rule = {
  id: 'r1', target: { ecosystem: 'npm', name: { kind: 'exact', value: 'lodash' }, versions: { exact: ['4.17.20'] } },
  scope: { kind: 'everyone' }, action: 'block', reason: 'Review first', author: 'pa1', origin: 'manual', created: '2026-12-11T10:00:00Z',
}
const hard: Rule = { ...block, id: 'r2', action: 'block_hard', target: { name: { kind: 'prefix', value: '@evil/' }, versions: { all: true } } }
const managed: Rule = { ...block, id: 'r3', action: 'allow', origin: 'exception:x-9', expires: '2026-12-12T10:00:00.5Z' }

function run(rule: Rule, mode: 'add' | 'delete' = 'add', extra: Partial<DryRun> = {}): DryRun {
  return {
    [mode]: rule, generation: 12, since: '2026-11-11T10:00:00.123Z', complete: true,
    coverage: { decided: 3, total: 3 }, versions: 4, changed: [{ before: 'allow', after: 'block', versions: 2 }],
    changes: [{
      consumer: { id: 'dave', kind: 2, credential: 'tok-1' }, repository: 'npm-public', package: { ecosystem: 'npm', name: 'lodash' },
      version: '4.17.20', before: { effect: 'allow', enforced: true, reason: 'no_findings' }, after: { effect: 'block', enforced: true, reason: 'rule_block', rule: 'p' },
    }],
    skipped: [], ...extra,
  }
}

const defaults: Settings = {
  hard_block_classes: ['malware'], thresholds: { '': { block_at: 'high', warn_at: 'medium' } },
  precedence: ['more_specific_target', 'narrower_scope', 'block_over_allow', 'newer_rule'],
  failure_mode: { '': 'fail_open' }, max_data_age: { '': '24h0m0s', maven: '168h0m0s', nuget: '264h0m0s' }, report_only: {},
}

function controls(tree: El, edits: Record<string, string | boolean> = {}, ignoreDisabled = false): SettingsForm {
  const enabled = new Set<string>()
  const found = new Map<string, string | boolean | undefined>()
  const walk = (node: Child, off: boolean) => {
    if (typeof node === 'string') return
    const disabled = !ignoreDisabled && (off || 'disabled' in node.attrs)
    if (node.tag === 'fieldset' && node.attrs.id && !disabled) enabled.add(node.attrs.id)
    const name = node.attrs.name
    if (name && node.tag === 'select') {
      const options = node.kids.filter((k): k is El => typeof k !== 'string')
      found.set(name, disabled ? undefined : (options.find(o => 'selected' in o.attrs) ?? options[0])?.attrs.value ?? '')
    } else if (name && node.tag === 'input') {
      found.set(name, disabled ? undefined : node.attrs.type === 'checkbox' ? 'checked' in node.attrs : node.attrs.value ?? '')
    }
    node.kids.forEach(kid => walk(kid, disabled))
  }
  walk(tree, false)
  return { enabled, read: name => found.get(name) === undefined ? undefined : edits[name] ?? found.get(name) }
}

test('a Security analyst reads rules and dry-runs, with no Add, Delete or Save control', () => {
  const page = rulesView(analyst, [block, hard, managed], config)
  const preview = dryRunView(analyst, run(block))
  for (const tree of [page, preview, settingsView(analyst, defaults, config)]) {
    for (const b of buttons(tree)) assert.doesNotMatch(text(b), /\b(Add|Delete|Save)\b/)
  }
  assert.ok(buttons(page).some(b => text(b) === 'Dry-run'))
  assert.deepEqual(buttons(page).filter(b => 'data-delete' in b.attrs).map(b => [text(b), 'disabled' in b.attrs]),
    [['Dry-run removal', false], ['Dry-run removal', false], ['Dry-run removal', true]])
  assert.equal(nodes(preview).some(n => n.attrs.id === 'commit'), false)
  assert.match(text(preview), /previews rule changes/)
  const settings = settingsView(analyst, defaults, config)
  assert.equal(nodes(settings).filter(n => n.tag === 'fieldset').every(n => 'disabled' in n.attrs), true)
  assert.ok([...rowsOf(defaults, config).thresholds.keys()].every(i => controls(settings).read(`block-${i}`) === undefined))
})

test('a Policy admin writes non-block_hard rules and thresholds only, and an Admin everything', () => {
  const rows = (me: Account) => buttons(ruleTable(me, [block, hard, managed])).map(b => [text(b), 'disabled' in b.attrs])
  assert.deepEqual(rows(policyAdmin), [['Delete…', false], ['Dry-run removal', false], ['Delete…', true]])
  assert.deepEqual(rows(admin), [['Delete…', false], ['Delete…', false], ['Delete…', true]])
  assert.equal(mayWrite(policyAdmin, hard), false)
  assert.equal(mayWrite(admin, hard), true)
  const commit = (me: Account, rule: Rule, mode: 'add' | 'delete') => nodes(dryRunView(me, run(rule, mode))).find(n => n.attrs.id === 'commit')
  assert.equal(text(commit(policyAdmin, block, 'add')!), 'Add rule')
  assert.equal('disabled' in commit(policyAdmin, block, 'add')!.attrs, false)
  assert.equal(text(commit(policyAdmin, block, 'delete')!), 'Delete rule')
  assert.equal('disabled' in commit(policyAdmin, hard, 'add')!.attrs, true)
  assert.match(text(dryRunView(policyAdmin, run(hard))), /Only an administrator adds or deletes a hard-block rule/)
  assert.equal('disabled' in commit(admin, hard, 'delete')!.attrs, false)
  assert.match(text(rulesView(policyAdmin, [], config)), /Only an administrator commits a hard-block rule/)
  assert.doesNotMatch(text(rulesView(admin, [], config)), /Only an administrator/)

  const groups = (me: Account) => nodes(settingsView(me, defaults, config)).filter(n => n.tag === 'fieldset')
    .map(n => [n.attrs.id, !('disabled' in n.attrs)])
  assert.deepEqual(groups(policyAdmin), [['thresholds', true], ['report-only', false], ['hard-block', false],
    ['precedence', false], ['failure-mode', false], ['max-age', false]])
  assert.ok(groups(admin).every(([, enabled]) => enabled))
  for (const me of [policyAdmin, admin]) assert.ok(buttons(settingsView(me, defaults, config)).some(b => text(b) === 'Save settings'))
})

test('a save repeats every field the role cannot change, and sends what a forced edit changed', () => {
  const rows = rowsOf(defaults, config)
  assert.deepEqual(rows, { thresholds: ['', 'npm'], failure: ['', 'npm'], ages: ['', 'maven', 'npm', 'nuget'], repos: ['npm-public'] })
  for (const me of [policyAdmin, admin]) {
    assert.deepEqual(settingsFrom(defaults, rows, controls(settingsView(me, defaults, config))), defaults)
  }
  const pa = settingsView(policyAdmin, defaults, config)
  const medium = settingsFrom(defaults, rows, controls(pa, { 'block-0': 'medium', 'report-0': true }))
  assert.deepEqual(medium, { ...defaults, thresholds: { '': { block_at: 'medium', warn_at: 'medium' } } })
  assert.deepEqual(settingsFrom(defaults, rows, controls(pa, { 'own-1': true, 'block-1': 'critical' })).thresholds,
    { '': defaults.thresholds[''], npm: { block_at: 'critical', warn_at: 'medium' } })
  const forced = settingsFrom(defaults, rows, controls(pa, { 'report-0': true, 'failure-0': 'fail_closed' }, true))
  assert.deepEqual([forced.report_only, forced.failure_mode], [{ 'npm-public': true }, { '': 'fail_closed' }])
  const full = settingsFrom({ ...defaults, report_only: { 'npm-public': true } }, rows, controls(settingsView(admin, defaults, config), {
    'report-0': false, 'class-1': true, 'precedence-0': 'newer_rule', 'precedence-3': 'more_specific_target',
    'failure-1': 'fail_closed', 'age-2': '48h', 'age-1': '',
  }))
  assert.deepEqual(full, {
    hard_block_classes: ['malware', 'vulnerability'], thresholds: defaults.thresholds,
    precedence: ['newer_rule', 'narrower_scope', 'block_over_allow', 'more_specific_target'],
    failure_mode: { '': 'fail_open', npm: 'fail_closed' }, max_data_age: { '': '24h0m0s', npm: '48h', nuget: '264h0m0s' },
    report_only: { 'npm-public': false },
  })
  assert.match(text(settingsView(admin, defaults, config)), /hard blocks included.*serves malware/s)
  assert.match(text(settingsView(analyst, defaults, config)), /not dry-run/)
})

test('settings saves send If-Match from the ETag, and a second save the next generation', async t => {
  const sent: (string | null)[] = []
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    assert.equal(url, '/api/v1/settings')
    const headers = new Headers(init.headers)
    assert.equal(headers.has('Authorization'), false)
    if (init.method === 'GET') {
      assert.equal(headers.has('If-Match'), false)
      return new Response(JSON.stringify(defaults), { status: 200, headers: { 'Content-Type': 'application/json', ETag: '"7"' } })
    }
    assert.equal(init.method, 'PUT')
    assert.equal(headers.get('Content-Type'), 'application/json')
    sent.push(headers.get('If-Match'))
    if (sent.length === 3) {
      return new Response('{"error":"policy changed: If-Match does not name the settings\' current generation, \\"10\\"; read them again"}',
        { status: 409, headers: { 'Content-Type': 'application/json' } })
    }
    return new Response(String(init.body), { status: 200, headers: { 'Content-Type': 'application/json' } })
  })
  const { data, etag } = await loadSettings()
  assert.equal(etag, '"7"')
  await saveSettings(data, etag)
  await saveSettings(data, nextGenerationTag(etag))
  const error = await saveSettings(data, nextGenerationTag(nextGenerationTag(etag))).catch((e: unknown) => e)
  assert.deepEqual(sent, ['"7"', '"8"', '"9"'])
  assert.ok(error instanceof ApiError && error.status === 409)
  const banner = saveFailure(error, problem(error))
  assert.equal(banner.attrs.role, 'alert')
  assert.match(text(banner), /changed after you loaded these settings, so nothing was saved/)
  assert.match(text(banner), /If-Match does not name/)
  assert.ok(buttons(banner).some(b => 'data-reload' in b.attrs && text(b) === 'Reload settings'))
  assert.equal(buttons(saveFailure(new ApiError(403, 'only an administrator changes settings other than thresholds', null), 'x')).length, 0)
  assert.equal(nextGenerationTag('W/"7"'), '')
})

test('dry-run coverage, the change cap, the deadline and mux text/plain errors', async t => {
  const partial = text(dryRunView(admin, run(block, 'add', { complete: false, coverage: { decided: 12, total: 40 } })))
  assert.match(partial, /Incomplete: the dry-run reached its deadline after deciding 12 of 40 consumer-packages/)
  assert.doesNotMatch(text(dryRunView(admin, run(block))), /Incomplete/)
  const capped = dryRunView(admin, run(block, 'add', { versions: 900, changed: [{ before: 'allow', after: 'block', versions: 150 }, { before: 'warn', after: 'block', versions: 5 }] }))
  assert.match(text(capped), /The first 1 of 155 changed versions/)
  assert.deepEqual(nodes(capped).filter(n => n.attrs.class === 'count' && n.tag === 'td').map(text), ['150', '5', '745'])
  assert.match(text(dryRunView(admin, run(block, 'add', { changed: [], changes: [], versions: 4 }))), /No pulled version would change effect/)
  assert.match(text(dryRunView(admin, run(block, 'add', { skipped: [{ entry: 'npm-old', reason: 'repository not configured' }] }))), /npm-old repository not configured/)
  const timeout = dryRunFailure(new ApiError(503, 'the dry-run did not read its traffic within its 10s deadline', null))
  assert.equal(timeout.attrs.role, 'alert')
  assert.match(text(timeout), /The dry-run timed out: the dry-run did not read its traffic within its 10s deadline\. Nothing changed/)

  for (const [status, body, type, want] of [
    [404, '404 page not found\n', 'text/plain; charset=utf-8', /no such API route \(HTTP 404\)/],
    [405, 'Method Not Allowed\n', 'text/plain; charset=utf-8', /does not accept that request \(HTTP 405\)/],
    [404, '{"error":"rule \\"r9\\" not found"}', 'application/json', /^rule "r9" not found$/],
    [409, '{"error":"policy changed: rule \\"r3\\" is exception x-9\'s; revoke the exception instead"}', 'application/json', /revoke the exception instead/],
  ] as const) {
    const mock = t.mock.method(globalThis, 'fetch', async () => new Response(body, { status, headers: { 'Content-Type': type } }))
    const error = await api('/rules/dry-run', 'POST', { delete: 'r3' }).catch((e: unknown) => e)
    assert.match(problem(error), want)
    assert.match(text(dryRunFailure(error)), want)
    mock.mock.restore()
  }
})

test('exception rules are managed in the Exception queue', () => {
  const table = ruleTable(policyAdmin, [managed])
  const row = nodes(table).find(n => n.tag === 'tr' && n.attrs.class === 'managed')!
  assert.match(text(row), /Exception x-9/)
  assert.match(text(row), /Managed in the Exception queue/)
  assert.match(text(row), /2026-12-12 10:00:00Z/)
  assert.ok(nodes(row).some(n => n.tag === 'a' && n.attrs.href === '/exceptions'))
  const button = buttons(row)[0]!
  assert.ok('disabled' in button.attrs && button.attrs['data-delete'] === '0')
  assert.equal(nodes(ruleTable({ ...policyAdmin, permissions: ['read_policy'] }, [managed])).some(n => n.tag === 'a'), false)
})

test('the proposal form builds one consistent rule', () => {
  const form = (values: Record<string, string>) => (name: string) => values[name] ?? ''
  assert.deepEqual(ruleFrom(form({ name_kind: 'exact', name: 'ms', versions: 'exact', exact: '2.1.3, 2.1.2 ', scope: 'everyone', scope_id: 'x', action: 'block', reason: 'Review first', ecosystem: 'npm' })), {
    target: { ecosystem: 'npm', name: { kind: 'exact', value: 'ms' }, versions: { exact: ['2.1.3', '2.1.2'] } },
    scope: { kind: 'everyone' }, action: 'block', reason: 'Review first',
  })
  assert.deepEqual(ruleFrom(form({ name_kind: 'any', name: 'ignored', versions: 'range', introduced: '1.0.0', scope: 'group', scope_id: 'dex1:devs', action: 'allow', repository: 'npm-public' })), {
    target: { repository: 'npm-public', name: { kind: 'any' }, versions: { ranges: [{ introduced: '1.0.0' }] } },
    scope: { kind: 'group', id: 'dex1:devs' }, action: 'allow',
  })
  const expiring = ruleFrom(form({ name_kind: 'prefix', name: '@corp/', versions: 'all', scope: 'anonymous', action: 'block_hard', expires: '2030-01-02T03:04' }))
  assert.equal(expiring.expires, new Date('2030-01-02T03:04').toISOString())
  assert.deepEqual(expiring.target.versions, { all: true })
  assert.throws(() => ruleFrom(form({ name_kind: 'any', versions: 'all', scope: 'everyone', action: 'block', expires: 'soon' })), /valid expiry/)
})

test('OCI rules accept exact digests or all versions while Helm accepts version ranges', () => {
  const config = { gateway_url: '', repositories: [{ id: 'images', ecosystem: 'oci' }, { id: 'charts', ecosystem: 'helm' }] }
  const rows = rowsOf(defaults, config)
  assert.deepEqual(rows.failure, ['', 'helm', 'oci'])
  assert.match(text(rulesView(admin, [], config)), /exact sha256 digests.*chart versions/)
  const digest = 'sha256:' + 'a'.repeat(64)
  const form = (ecosystem: string, versions: string) => {
    const fields: Record<string, string> = { ecosystem, versions, name_kind: 'any', action: 'block', scope: 'everyone', exact: digest, introduced: '1.2.3' }
    return ruleFrom(name => fields[name] ?? '').target.versions
  }
  assert.deepEqual(form('oci', 'all'), { all: true })
  assert.deepEqual(form('oci', 'exact'), { exact: [digest] })
  assert.throws(() => form('oci', 'range'), /exact sha256 digests/)
  assert.deepEqual(form('helm', 'range'), { ranges: [{ introduced: '1.2.3' }] })
})

test('untrusted rule reasons, target names, scope IDs and dry-run changes remain text', () => {
  for (const value of ['left-pad<img src=x onerror=alert(1)>', '...<script>window.__xss=1</script>...', '..."><svg onload=alert(1)>']) {
    const rule: Rule = { ...block, reason: value, scope: { kind: 'group', id: value }, target: { ...block.target, name: { kind: 'exact', value } } }
    const preview = run(rule, 'delete', {
      changes: [{ ...run(block).changes[0]!, consumer: { id: value, kind: 3 }, repository: value, package: { ecosystem: 'npm', name: value }, version: value }],
      skipped: [{ entry: value, reason: value }],
    })
    for (const tree of [ruleTable(admin, [rule]), deleteForm(rule), dryRunView(admin, preview)]) {
      assert.ok(text(tree).split(value).length >= 3)
      for (const node of nodes(tree)) {
        assert.ok(!['img', 'script', 'svg'].includes(node.tag))
        for (const [key, attr] of Object.entries(node.attrs)) {
          assert.doesNotMatch(key, /^on/i)
          assert.ok(!attr.includes(value))
        }
      }
    }
  }
})

test('only desktop offers cache deletion and asks for confirmation outside the policy form', () => {
  assert.doesNotMatch(text(settingsView(admin, defaults, config)), /Purge cache/)
  const view = settingsView({ ...admin, desktop: true }, defaults, config)
  assert.deepEqual(buttons(view).filter(b => b.attrs['data-cache']).map(text), ['Purge cache'])
  assert.doesNotMatch(text(nodes(view).find(n => n.tag === 'form')!), /Purge cache/)
  assert.deepEqual(buttons(cacheControls(true)).map(text), ['Cancel', 'Confirm purge'])
})

test('the cache size reads in MB below 1 GB and in GB from there, rounded down', () => {
  for (const [bytes, want] of [
    [0, '0 MB'], [1, 'Less than 0.1 MB'], [99_999, 'Less than 0.1 MB'], [100_000, '0.1 MB'], [1_500_000, '1.5 MB'],
    [512_340_000, '512.3 MB'], [999_999_999, '999.9 MB'], [1e9, '1.00 GB'], [1_999_999_999, '1.99 GB'], [12_345_678_901, '12.34 GB'],
  ] as const) assert.equal(cacheSize(bytes), want)
  assert.equal(cacheSize(), 'Calculating…')
  assert.equal(cacheSize('failed'), 'Unavailable. Reload to try again.')

  const view = settingsView({ ...admin, desktop: true }, defaults, config)
  const panel = nodes(view).find(n => n.tag === 'section' && nodes(n).some(k => k.tag === 'h2' && text(k) === 'Local cache'))!
  assert.match(text(panel), /Size on diskCalculating…Purge cache/)
  assert.equal(text(nodes(panel).find(n => n.attrs.id === 'cache-size')!), 'Calculating…')
  assert.doesNotMatch(text(nodes(view).find(n => n.tag === 'form')!), /Size on disk/)
  assert.doesNotMatch(text(settingsView(admin, defaults, config)), /Local cache|Size on disk/)
})

// The part of the DOM that the Settings page uses. A selector is a comma-separated list of tags, #ids and [names].
class FakeElement {
  readonly attrs: Record<string, string> = {}
  kids: (FakeElement | string)[] = []
  readonly listeners: ((event: { target: FakeElement }) => void)[] = []
  readonly tag: string
  constructor(tag: string) {
    this.tag = tag
  }
  setAttribute(name: string, value: string) {
    this.attrs[name] = value
  }
  hasAttribute(name: string) {
    return name in this.attrs
  }
  get id() {
    return this.attrs.id ?? ''
  }
  get dataset() {
    return Object.fromEntries(Object.entries(this.attrs).filter(([name]) => name.startsWith('data-')).map(([name, value]) => [name.slice(5), value]))
  }
  get disabled() {
    return 'disabled' in this.attrs
  }
  set disabled(value: boolean) {
    if (value) this.attrs.disabled = ''
    else delete this.attrs.disabled
  }
  append(...kids: (FakeElement | string)[]) {
    this.kids.push(...kids)
  }
  replaceChildren(...kids: (FakeElement | string)[]) {
    this.kids = kids
  }
  get textContent(): string {
    return this.kids.map(kid => typeof kid === 'string' ? kid : kid.textContent).join('')
  }
  set textContent(value: string) {
    this.kids = [value]
  }
  matches(selector: string): boolean {
    return selector.split(', ').some(part => part.startsWith('#') ? this.id === part.slice(1)
      : part.startsWith('[') ? part.slice(1, -1) in this.attrs : this.tag === part)
  }
  closest(selector: string): FakeElement | null {
    return this.matches(selector) ? this : null
  }
  querySelectorAll(selector: string): FakeElement[] {
    return this.kids.flatMap(kid => typeof kid === 'string' ? [] : [...(kid.matches(selector) ? [kid] : []), ...kid.querySelectorAll(selector)])
  }
  querySelector(selector: string): FakeElement | null {
    return this.querySelectorAll(selector)[0] ?? null
  }
  addEventListener(type: string, listener: (event: { target: FakeElement }) => void) {
    if (type === 'click') this.listeners.push(listener)
  }
  focus() {}
}

const settle = () => new Promise(resolve => setImmediate(resolve))

// openSettings shows the Settings page in a fake document. usage answers each read of the cache size in turn:
// a number of bytes, a failing status as a string, or a promise of either to answer later.
async function openSettings(t: TestContext, me: Account, usage: (number | string | Promise<number | string>)[] = [], purged = { removed_bytes: 0, skipped: 0 }) {
  const calls: string[] = []
  const failures: unknown[] = []
  const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ETag: '"7"' } })
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const call = `${init.method} ${url.slice('/api/v1'.length)}`
    calls.push(call)
    if (call === 'GET /settings') return json(defaults)
    if (call === 'GET /repositories') return json(config)
    if (call === 'GET /update') return json({ current: '0.14.1', latest: '0.14.1', state: 'current' })
    if (call === 'POST /cache/purge') return json(purged)
    assert.equal(call, 'GET /cache/usage')
    const answer = await usage.shift()
    return typeof answer === 'number' ? json({ size_bytes: answer }) : json({ error: 'cache unavailable' }, Number(answer))
  })
  const content = new FakeElement('main')
  content.setAttribute('id', 'content')
  const saved = { document: globalThis.document, Element: globalThis.Element }
  globalThis.document = {
    createElement: (tag: string) => new FakeElement(tag),
    createElementNS: (_: string, tag: string) => new FakeElement(tag),
    createTextNode: (value: string) => value,
    getElementById: (id: string) => content.id === id ? content : content.querySelector('#' + id),
  } as unknown as Document
  globalThis.Element = FakeElement as unknown as typeof Element
  t.after(() => Object.assign(globalThis, saved))
  await policyPage({ me, signal: new AbortController().signal, fail: error => failures.push(error), navigate: () => {} }, '/settings')
  await settle()
  const click = async (label: string) => {
    const button = content.querySelectorAll('button').find(b => b.textContent === label)!
    for (const listener of content.listeners) listener({ target: button })
    await settle()
  }
  const shown = (id: string) => content.querySelector('#' + id)?.textContent
  return { calls, failures, click, shown }
}

const desktop: Account = { ...admin, desktop: true }

test('desktop Settings reads the cache size when it opens, on Reload and after each purge', async t => {
  const { calls, failures, click, shown } = await openSettings(t, desktop, [512_340_000, 2_500_000_000, 0, 4096], { removed_bytes: 7e6, skipped: 0 })
  assert.equal(shown('cache-size'), '512.3 MB')
  assert.equal(calls.filter(call => call === 'GET /cache/usage').length, 1)

  await click('Reload')
  assert.equal(shown('settings-status'), 'Settings reloaded.')
  assert.equal(shown('cache-size'), '2.50 GB')

  await click('Purge cache')
  assert.equal(calls.includes('POST /cache/purge'), false)
  await click('Confirm purge')
  assert.equal(shown('cache-status'), 'Cache cleared. Removed 7.00 MB.')
  assert.equal(shown('cache-size'), '0 MB')
  assert.deepEqual(calls.slice(-2), ['POST /cache/purge', 'GET /cache/usage'])

  await click('Purge cache')
  await click('Confirm purge')
  assert.equal(shown('cache-size'), 'Less than 0.1 MB')
  assert.equal(calls.filter(call => call === 'GET /cache/usage').length, 4)
  assert.deepEqual(failures, [])
})

test('a purge that skips entries shows what is left in the cache', async t => {
  const { click, shown } = await openSettings(t, desktop, [3e9, 1_200_000_000], { removed_bytes: 1_800_000_000, skipped: 2 })
  await click('Purge cache')
  await click('Confirm purge')
  assert.equal(shown('cache-status'), 'Removed 1.80 GB. Skipped 2 cache entries that Decant could not safely remove.')
  assert.equal(shown('cache-size'), '1.20 GB')
})

test('a slow or failed cache size read leaves Settings usable, and a late answer never replaces a newer one', async t => {
  let answerFirst = (_: number | string) => {}
  const first = new Promise<number | string>(resolve => { answerFirst = resolve })
  const { failures, click, shown } = await openSettings(t, desktop, [first, 2e6, '503', 5e6])
  assert.equal(shown('cache-size'), 'Calculating…')
  assert.equal(shown('save-settings'), 'Save settings')

  await click('Reload')
  assert.equal(shown('cache-size'), '2.0 MB')
  answerFirst(9e9)
  await settle()
  assert.equal(shown('cache-size'), '2.0 MB')

  await click('Reload')
  assert.equal(shown('cache-size'), 'Unavailable. Reload to try again.')
  assert.equal(shown('settings-status'), 'Settings reloaded.')
  assert.equal(shown('save-settings'), 'Save settings')
  assert.deepEqual(failures, [])

  await click('Reload')
  assert.equal(shown('cache-size'), '5.0 MB')
})

test('server Settings has no Local cache panel and never asks for the cache size', async t => {
  const { calls, failures, click, shown } = await openSettings(t, admin)
  await click('Reload')
  assert.equal(shown('settings-status'), 'Settings reloaded.')
  assert.equal(shown('cache-size'), undefined)
  assert.equal(shown('cache-controls'), undefined)
  assert.deepEqual(calls, ['GET /settings', 'GET /repositories', 'GET /settings'])
  assert.deepEqual(failures, [])
})

const update = (extra: Partial<UpdateStatus>): UpdateStatus => ({ current: '0.14.1', latest: '0.14.2', state: 'available', ...extra })
const unknown = (extra: Partial<UpdateStatus> = {}): UpdateStatus => ({ current: '0.14.1', state: 'unknown', ...extra })
const steps = (status?: UpdateStatus) => buttons(updateView(status)).map(b => `${text(b)}${'disabled' in b.attrs ? ' (disabled)' : ''}`)

test('only desktop shows the update section, above the cache controls', () => {
  assert.doesNotMatch(text(settingsView(admin, defaults, config)), /Updates/)
  const view = settingsView({ ...admin, desktop: true }, defaults, config, update({}))
  const heads = nodes(view).filter(n => n.tag === 'h2').map(text)
  assert.deepEqual(heads, ['Updates', 'Local cache'])
  assert.doesNotMatch(text(nodes(view).find(n => n.tag === 'form')!), /Download|Install/)
})

test('the update section walks from the versions to Download, then Install', () => {
  const view = (status?: UpdateStatus) => text(updateView(status))
  assert.match(view(), /Checking for updates/)
  assert.deepEqual(steps(), [])

  assert.match(view(update({ state: 'current', latest: '0.14.1' })), /Current version0\.14\.1Latest version0\.14\.1.*up to date/)
  assert.deepEqual(steps(update({ state: 'current' })), ['Check again'])

  assert.match(view(update({})), /Current version0\.14\.1Latest version0\.14\.2.*Version 0\.14\.2 is available/)
  assert.deepEqual(steps(update({})), ['Download'])

  const downloading = update({ state: 'downloading', received: 8e6, total: 32e6 })
  assert.match(view(downloading), /Downloading 8\.0 MB of 32\.0 MB \(25%\)/)
  assert.deepEqual(steps(downloading), ['Downloading… (disabled)'])
  const bar = nodes(updateView(downloading)).find(n => n.tag === 'progress')!
  assert.deepEqual([bar.attrs.value, bar.attrs.max], ['8000000', '32000000'])

  assert.match(view(update({ state: 'ready' })), /downloaded and ready to install/)
  assert.deepEqual(steps(update({ state: 'ready' })), ['Install'])
  assert.deepEqual(steps(update({ state: 'installing' })), ['Installing… (disabled)'])
  assert.ok(!nodes(updateView(update({}))).some(n => n.tag === 'progress'))
})

test('the update buttons name their step', () => {
  const step = (status: UpdateStatus) => buttons(updateView(status)).map(b => b.attrs['data-update'])
  assert.deepEqual(step(update({})), ['download'])
  assert.deepEqual(step(update({ state: 'ready' })), ['install'])
  assert.deepEqual(step(update({ state: 'current' })), ['check'])
  assert.deepEqual(step(unknown()), ['check'])
})

test('the update section explains failures, blockers and development builds', () => {
  const failed = updateView(unknown({ error: 'Could not check for updates: github.com answered HTTP 404' }))
  assert.match(text(failed), /Latest versionUnknown/)
  assert.match(text(failed), /Could not check for the latest version/)
  const alert = nodes(failed).find(n => n.attrs.role === 'alert')!
  assert.match(text(alert), /HTTP 404/)

  const blocked = updateView(update({ blocker: 'Move Decant to Applications to update.' }))
  assert.match(text(blocked), /Move Decant to Applications/)
  assert.deepEqual(buttons(blocked).map(b => 'disabled' in b.attrs), [true])

  assert.match(text(updateView(update({ current: '(devel)' }))), /Current versionDevelopment build/)
  const notes = nodes(updateView(update({ url: 'https://github.com/o/r/releases/tag/v0.14.2' }))).find(n => n.tag === 'a')!
  assert.deepEqual([notes.attrs.target, notes.attrs.rel], ['_blank', 'noreferrer'])
  assert.ok(!nodes(updateView(update({ state: 'current', url: 'https://x' }))).some(n => n.tag === 'a'))
})
