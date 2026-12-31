// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { api, ApiError } from './api.ts'
import { scanStatus, type Decision } from './decisions.ts'
import { checkFile, checkLimit, checkView, denied, problem, pulledView, reportView, rowsView, severityChart, summary, visible, type Report, type Row } from './developer-report.ts'
import { secretBanner, snippet, snippets, tokenList, tokenRequest, tokenState, tokensView, type Token } from './developer-tokens.ts'
import { suggestions, type Filter } from './pulled-filters.ts'
import { imageScanningDisabled } from './request-page.ts'
import { ruleDraft } from './rule-draft.ts'
import type { Child, El } from './tree.ts'

function text(child: Child): string {
  return typeof child === 'string' ? child : child.kids.map(text).join('')
}

function nodes(child: Child): El[] {
  return typeof child === 'string' ? [] : [child, ...child.kids.flatMap(nodes)]
}

const order = ['critical', 'high', 'medium', 'low', 'unrated', 'none']

function decision(version: string, extra: Partial<Decision> = {}): Decision {
  return { version, effect: 'allow', basis: 'baseline', reason: 'no_findings', data: 'complete', enforced: true,
    withhold: false, findings: [], matched: [], ...extra }
}

function pulledFixture(n: number): Report {
  const versions: Row[] = Array.from({ length: n }, (_, i) => ({
    repository: 'npm-public', package: { ecosystem: 'npm', name: 'pkg-' + i }, version: '1.0.' + i,
    severity: order[i % 6]!, served: 2, first_at: '2026-11-20T10:00:00Z', last_served_at: '2026-12-10T10:00:00Z',
    decision: decision('1.0.' + i),
  }))
  const severities = Object.fromEntries(order.map(s => [s, versions.filter(v => v.severity === s).length]))
  return { account: 'dex1:dev000', since: '2026-11-11T00:00:00Z', severities, versions, skipped: [] }
}

test('Refresh waits for the first pulled report and allows retry after failure', () => {
  const filter = { severities: [], query: '', page: 0 }
  const refresh = (report: Report | null, error?: string) =>
    nodes(pulledView(report, filter, error)).find(n => n.attrs.id === 'refresh')!.attrs
  assert.ok('disabled' in refresh(null))
  assert.ok(!('disabled' in refresh(null, 'Try again')))
  assert.ok(!('disabled' in refresh(pulledFixture(1))))
})

function stub(t: TestContext, response: () => Response) {
  const calls: [string, RequestInit][] = []
  const mock = t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    calls.push([url, init])
    return response()
  })
  return { calls, restore: () => mock.mock.restore() }
}

test('the severity chart shows every severity in order with the totals', () => {
  const chart = severityChart({ critical: 3, high: 10, medium: 0, low: 7, unrated: 1, none: 7201 })
  assert.match(text(chart), /^7,222 versions by highest severity/)
  const rows = nodes(chart).filter(n => n.tag === 'li')
  assert.deepEqual(rows.map(r => r.attrs['data-severity']), order)
  assert.deepEqual(rows.map(text), ['critical3', 'high10', 'medium0', 'low7', 'unrated1', 'none7,201'])
  for (const bar of nodes(chart).filter(n => n.tag === 'progress')) {
    assert.equal(bar.attrs.max, '7222')
    assert.equal(bar.attrs['aria-hidden'], 'true')
  }
  assert.equal(nodes(severityChart({})).find(n => n.tag === 'progress')?.attrs.max, '1')
})

test('filters and pages thousands of pulled versions on the client', () => {
  const report = pulledFixture(7222)
  const all = visible(report, { severities: [], query: '', page: 1 })
  assert.equal(all.matches, 7222)
  assert.equal(all.pages, 73)
  assert.equal(all.rows[0]?.package.name, 'pkg-100')
  assert.equal(text(summary(all, 7222)), 'Showing 101–200 of 7,222 versions')
  const table = rowsView('pulled', all)
  assert.equal(nodes(table).filter(n => n.tag === 'tr').length, 101)
  assert.deepEqual(nodes(table).filter(n => n.attrs['data-page']).map(n => 'disabled' in n.attrs), [false, false])
  const last = visible(report, { severities: [], query: '', page: 99 })
  assert.deepEqual([last.page, last.rows.length], [72, 22])
  assert.deepEqual(nodes(rowsView('pulled', last)).filter(n => n.attrs['data-page']).map(n => 'disabled' in n.attrs), [false, true])
  const high = visible(report, { severities: ['high'], query: '', page: 0 })
  assert.equal(high.matches, report.severities.high)
  assert.ok(high.rows.every(r => r.severity === 'high'))
  const named = visible(report, { severities: [], query: '  PKG-72 ', page: 0 })
  assert.equal(named.matches, 33)
  assert.equal(text(summary(named, 7222)), 'Showing 1–33 of 33 matching versions')
  assert.equal(nodes(rowsView('pulled', named)).some(n => n.attrs['data-page']), false)
  assert.equal(visible(report, { severities: ['high'], query: 'pkg-0@', page: 0 }).matches, 0)
  assert.equal(visible(report, { severities: [], query: '[(*', page: 0 }).matches, 0)
  assert.equal(text(summary(visible(report, { severities: [], query: 'nothing', page: 3 }), 7222)), 'No versions match this filter.')
  const page = reportView('pulled', report, { severities: ['low'], query: 'pkg-1', page: 0 })
  assert.equal(nodes(page).find(n => n.attrs.id === 'filter-package')?.attrs.value, 'pkg-1')
  assert.ok(nodes(page).some(n => n.tag === 'input' && n.attrs.value === 'low' && 'checked' in n.attrs))
})

test('package suggestions narrow across pages, respect other filters and select exact names', () => {
  const report = pulledFixture(120)
  report.versions[101]!.package.name = 'react'
  report.versions[102]!.package.name = 'react'
  report.versions[103]!.package.name = 'react-dom'
  report.versions[104]!.package.name = 'react-router'
  report.versions[104]!.decision.effect = 'warn'
  const filter = { query: 'REA', severities: [], page: 0 }
  assert.deepEqual(suggestions(report.versions, filter), ['react', 'react-dom', 'react-router'])
  assert.deepEqual(suggestions(report.versions, { ...filter, query: 'react-d' }), ['react-dom'])
  assert.equal(visible(report, { ...filter, query: 'react', exact: true }).matches, 2)
  const combined = { ...filter, severities: ['critical', 'high', 'medium'], decisions: ['allow', 'block'] }
  assert.deepEqual(suggestions(report.versions, combined), ['react', 'react-dom'])
  assert.deepEqual(visible(report, combined).rows.map(r => r.version), ['1.0.102', '1.0.103'])
})

test('pulled headings sort all matching versions before paging without changing the report', () => {
  const report = pulledFixture(120)
  const filter = { query: '', severities: [], page: 0 }
  const last = report.versions[119]!
  last.served = 10
  last.decision.effect = 'warn'
  last.decision.findings = [{ id: 'a', class: 'vulnerability', severity: 'high', fixed_in: ['1.0.120'] }]
  last.last_served_at = '2026-12-11T00:00:00Z'
  const columns = ['Package', 'Version', 'Severity', 'Decision', 'Findings', 'Fixed in', 'Last served', 'Served'] as const
  const tree = nodes(reportView('pulled', report, filter))
  assert.deepEqual(tree.flatMap(n => n.attrs['data-sort'] ?? []), columns)
  assert.deepEqual(tree.flatMap(n => n.attrs.popovertarget ?? []), ['options-Package', 'options-Severity', 'options-Decision'])
  for (const column of columns) {
    const first = (direction: 'ascending' | 'descending') => visible(report, { ...filter, sort: { column, direction } }).rows[0]
    assert.equal(first('descending'), column === 'Severity' ? report.versions[0] : last, column)
    assert.equal(first('ascending'), column === 'Severity' ? report.versions[5] : report.versions[0], column)
  }
  assert.equal(report.versions[0]?.version, '1.0.0')
})

test('pulled history distinguishes the retention boundary from the report window on every page', () => {
  const pruned_before = '2026-10-11T12:34:56.000000001Z'
  const filter = { severities: [], query: 'pkg-1', page: 1 }
  const report = pulledFixture(200)
  const page = pulledView({ ...report, pruned_before }, filter)
  assert.ok(text(page).includes(pruned_before))
  assert.match(text(page), /first retained event for a version can be a refusal.*pkg-199.*Page 2 of 2/)
  const empty = pulledView({ ...pulledFixture(0), pruned_before }, filter)
  assert.ok(text(empty).includes(pruned_before))
  assert.match(text(empty), /no packages/)
  assert.doesNotMatch(text(pulledView(report, filter)), /retained events/)
  assert.doesNotMatch(text(pulledView(pulledFixture(0), filter)), /retained events/)
})

test('rows show the decision, findings with credits, fixed-in versions and served dates', () => {
  const row: Row = { repository: 'npm-public', package: { ecosystem: 'npm', name: 'lodash' }, version: '4.17.20', severity: 'high',
    served: 3, first_at: '2026-11-20T10:00:00Z', last_served_at: '2026-12-10T10:00:00Z',
    decision: decision('4.17.20', { effect: 'warn', reason: 'severity_warn', findings: [
      { id: 'GHSA-1', severity: 'high', class: 'vulnerability', url: 'https://osv.dev/vulnerability/GHSA-1', fixed_in: ['4.17.21'], source: 'GitHub', summary: 'Prototype pollution' },
      { id: 'GHSA-2', severity: 'medium', class: 'vulnerability', url: 'https://evil.example/GHSA-2', fixed_in: ['4.17.21', '5.0.0'] },
    ] }) }
  const report: Report = { account: 'a', severities: { high: 1 }, versions: [row], skipped: [] }
  const pulled = rowsView('pulled', visible(report, { severities: [], query: '', page: 0 }))
  const cells = nodes(pulled).filter(n => n.tag === 'tr')[1]!.kids.map(text)
  assert.deepEqual(cells, ['lodashnpm · npm-public', '4.17.20', 'high', 'warn severity warn',
    'high GHSA-1 via GitHubPrototype pollutionmedium GHSA-2 via OSV', '4.17.21, 5.0.0', '2026-12-10first 2026-11-20', '3'])
  const links = nodes(pulled).filter(n => n.tag === 'a')
  assert.deepEqual(links.map(a => a.attrs.href), ['https://osv.dev/vulnerability/GHSA-1'])
  assert.equal(links[0]?.attrs.rel, 'noopener noreferrer')
  const checked = rowsView('check', visible({ ...report, versions: [{ ...row, entries: ['node_modules/lodash', 'node_modules/a/node_modules/lodash'] }] },
    { severities: [], query: '', page: 0 }))
  assert.match(text(checked), /Lockfile entries.*node_modules\/lodash, node_modules\/a\/node_modules\/lodash/)
  assert.doesNotMatch(text(checked), /Last served/)
  assert.match(text(reportView('check', { ...report, versions: [], skipped: [{ entry: 'line 3', reason: 'not a pin' }] }, { severities: [], query: '', page: 0 })),
    /no entries it could check.*1 entry skipped.*line 3 not a pin/)
  assert.match(text(reportView('check', { ...report, versions: [], skipped: [{ entry: 'line 3', reason: 'not a pin' }], skipped_omitted: 4000 }, { severities: [], query: '', page: 0 })),
    /4,001 entries skipped.*The first 1 are listed.*line 3 not a pin/)
})

test('file checks send the exact bytes as the raw body', async t => {
  const { calls } = stub(t, () => Response.json({ account: 'a', severities: {}, versions: [], skipped: [] }))
  const { signal } = new AbortController()
  for (const [format, name, content] of [
    ['package-lock', 'package-lock.json', '{"lockfileVersion":3,"packages":{"node_modules/pad":{"version":"1.0.0"}}}'],
    ['cyclonedx', 'sbom.json', '{"bomFormat":"CycloneDX","components":[{"purl":"pkg:pypi/idna@3.10"}]}'],
    ['requirements', 'requirements.txt', 'idna==3.10\n'],
  ] as const) {
    const file = new File([content], name, { type: name.endsWith('.json') ? 'application/json' : 'text/plain' })
    await checkFile(file, format, ['npm-public', 'pypi-public'], signal)
    assert.equal(calls.length, 1)
    const [url, init] = calls.pop()!
    assert.equal(url, '/api/v1/check?format=' + format + '&repository=npm-public&repository=pypi-public')
    assert.equal(init.method, 'POST')
    assert.equal(init.signal, signal)
    assert.equal(init.headers, undefined)
    assert.deepEqual(init.body, await file.arrayBuffer())
  }
})

test('file checks enforce 8 MiB before reading the file', async t => {
  const { calls } = stub(t, () => Response.json({}))
  assert.equal(checkLimit, 8 << 20)
  const atLimit = new Blob([new Uint8Array(checkLimit)])
  const over = new Blob([atLimit, 'x'])
  const read = t.mock.method(over, 'arrayBuffer')
  await assert.rejects(checkFile(over, 'requirements', []), (e: unknown) => e instanceof ApiError && e.status === 413)
  assert.equal(read.mock.callCount(), 0)
  assert.equal(calls.length, 0)
  await checkFile(atLimit, 'requirements', [])
  assert.ok(calls[0]?.[1].body instanceof ArrayBuffer)
  assert.equal(calls[0][1].body.byteLength, checkLimit)
})

test('a nonempty file that reads as empty cannot produce a successful check', async t => {
  const { calls } = stub(t, () => Response.json({ versions: [] }))
  const file = new File(['idna==3.10\n'], 'requirements.txt')
  t.mock.method(file, 'arrayBuffer', async () => new ArrayBuffer(0))
  await assert.rejects(checkFile(file, 'requirements', ['pypi']), /Could not read the selected file/)
  assert.equal(calls.length, 0)
})

test('cancelling before or during the file read prevents upload', async t => {
  const { calls } = stub(t, () => Response.json({}))
  const file = new Blob(['idna==3.10\n'])
  const controller = new AbortController()
  const read = t.mock.method(file, 'arrayBuffer', async () => {
    controller.abort()
    return new ArrayBuffer(file.size)
  })
  await assert.rejects(checkFile(file, 'requirements', [], AbortSignal.abort()), { name: 'AbortError' })
  assert.equal(read.mock.callCount(), 0)
  await assert.rejects(checkFile(file, 'requirements', [], controller.signal), { name: 'AbortError' })
  assert.equal(read.mock.callCount(), 1)
  assert.equal(calls.length, 0)
})

test('ordinary API requests still send JSON', async t => {
  const { calls } = stub(t, () => Response.json({}))
  await api('/sign-in', 'POST', { name: 'developer' })
  const [, init] = calls[0]!
  assert.equal(init.body, '{"name":"developer"}')
  assert.equal(new Headers(init.headers).get('Content-Type'), 'application/json')
})

test('the check form offers one repository per ecosystem and all three formats', () => {
  const form = checkView({ gateway_url: '', repositories: [{ id: 'npm-public', ecosystem: 'npm' }, { id: 'nuget-private', ecosystem: 'nuget' }, { id: 'nuget-public', ecosystem: 'nuget' }] })
  const selects = nodes(form).filter(n => n.tag === 'select' && n.attrs.name === 'repository')
  assert.deepEqual(selects.map(s => s.kids.map(o => typeof o === 'string' ? o : o.attrs.value)), [['npm-public', ''], ['nuget-private', 'nuget-public', '']])
  const formats = nodes(form).find(n => n.tag === 'select' && n.attrs.name === 'format')
  assert.deepEqual(formats?.kids.map(o => typeof o === 'string' ? o : [o.attrs.value, text(o)]),
    [['package-lock', 'npm package-lock.json'], ['requirements', 'pip requirements.txt (== pins)'], ['cyclonedx', 'CycloneDX JSON SBOM']])
})

test('413, 415 and the mux text/plain 404 and 405 read as plain advice', async t => {
  const failure = async (status: number, body: string, type: string) => {
    const { restore } = stub(t, () => new Response(body, { status, headers: { 'Content-Type': type } }))
    const error = await api('/check?format=x', 'POST', new Blob(['x'])).then(() => assert.fail('expected an error'), (e: unknown) => e)
    restore()
    return error
  }
  assert.match(problem(await failure(413, '{"error":"the body is over 8 MiB"}\n', 'application/json'), 'file checks'), /over 8 MiB.*smaller lockfile or SBOM/)
  assert.match(problem(await failure(415, '{"error":"format must be one of cyclonedx"}\n', 'application/json'), 'file checks'), /cannot read this format/)
  assert.equal(problem(await failure(404, '404 page not found\n', 'text/plain; charset=utf-8'), 'file checks'),
    'This Decant server does not offer file checks. It may run an older version.')
  assert.equal(problem(await failure(405, 'Method Not Allowed\n', 'text/plain; charset=utf-8'), 'personal tokens'),
    'This Decant server does not offer personal tokens. It may run an older version.')
  assert.equal(problem(await failure(404, '{"error":"token \\"t1\\" not found"}\n', 'application/json'), 'token revocation'), 'token "t1" not found')
  assert.equal(problem(new Error('Choose at least one repository for a pull token.'), 'x'), 'Choose at least one repository for a pull token.')
  assert.match(text(denied('Pulled packages')), /Your roles do not allow Pulled packages/)
})

test('a new secret renders once, in its banner, and never in the token list', () => {
  const now = Date.parse('2026-12-11T12:00:00Z')
  const tokens: Token[] = [
    { id: 't1', account: 'dex1:dev000', purpose: 'pull', repositories: ['npm-public'], created_at: '2026-12-01T00:00:00Z', expires_at: '2027-03-01T00:00:00Z', secret: 'decant_leaked' },
    { id: 't2', account: 'dex1:dev000', purpose: 'api', repositories: [], created_at: '2026-10-01T00:00:00Z', expires_at: '2026-12-01T00:00:00Z' },
    { id: 't3', account: 'dex1:dev000', purpose: 'pull', repositories: ['pypi-public'], created_at: '2026-11-01T00:00:00Z', revoked_at: '2026-11-02T00:00:00Z' },
  ]
  assert.deepEqual(tokens.map(t => tokenState(t, now)), ['active', 'expired', 'revoked'])
  const page = tokensView(tokens, { gateway_url: '', repositories: [] }, now)
  assert.doesNotMatch(JSON.stringify(page), /decant_leaked/)
  assert.deepEqual(nodes(page).filter(n => n.attrs['data-revoke']).map(n => n.attrs['data-revoke']), ['t1'])
  assert.match(text(page), /t3pullpypi-public2026-11-01Neverrevoked/)
  const confirming = tokenList(tokens, now, 't1')
  assert.ok(nodes(confirming).some(n => n.attrs['data-revoke-confirm'] === 't1'))
  assert.ok(!nodes(confirming).some(n => n.attrs['data-revoke']))
  const banner = secretBanner('decant_secret')
  assert.equal(JSON.stringify(banner).split('decant_secret').length, 2)
  assert.equal(nodes(banner).find(n => n.attrs.id === 'secret')?.attrs.value, 'decant_secret')
  assert.match(text(banner), /shows this secret once/)
})

test('token requests leave out what the API refuses', () => {
  const now = Date.parse('2026-12-11T12:00:00Z')
  assert.deepEqual(tokenRequest('pull', ['npm-public'], '', now), { purpose: 'pull', repositories: ['npm-public'] })
  assert.deepEqual(tokenRequest('api', ['npm-public'], ' ', now), { purpose: 'api' })
  assert.deepEqual(tokenRequest('api', [], '30', now), { purpose: 'api', expires_at: '2027-01-10T12:00:00.000Z' })
  assert.throws(() => tokenRequest('pull', [], '', now), /at least one repository/)
  for (const days of ['0', '366', '1.5', 'soon']) assert.throws(() => tokenRequest('api', [], days, now), /1 to 365 days/)
})

test('setup snippets match the gateway host, keep the token in the password and need gateway_url', () => {
  const gw = 'https://gw.example:8443/decant/'
  assert.equal(snippet('npm', 'npm-public', gw)?.text,
    'registry=https://gw.example:8443/decant/npm-public/\n//gw.example:8443/decant/npm-public/:_authToken=${DECANT_TOKEN}\n')
  assert.equal(snippet('pypi', 'pypi-public', gw)?.text,
    'export PIP_INDEX_URL="https://__token__:${DECANT_TOKEN}@gw.example:8443/decant/pypi-public/simple/"\n')
  assert.equal(snippet('pypi', 'pypi-public', 'http://pkgs.internal')?.text,
    'export PIP_INDEX_URL="http://__token__:${DECANT_TOKEN}@pkgs.internal/pypi-public/simple/"\nexport PIP_TRUSTED_HOST="pkgs.internal"\n')
  assert.doesNotMatch(snippet('pypi', 'pypi-public', 'http://127.0.0.1:19310')?.text ?? '', /TRUSTED/)
  assert.ok(snippet('pypi', 'pypi', 'https://example.org/$HOME/')?.text.includes(String.raw`/\$HOME/`))
  const maven = snippet('maven', 'maven-central', gw)?.text ?? ''
  assert.match(maven, /<url>https:\/\/gw\.example:8443\/decant\/maven-central\/<\/url>/)
  assert.match(maven, /<username>__token__<\/username>\s*<password>\$\{env\.DECANT_TOKEN\}<\/password>/)
  assert.match(maven, /<aether\.transport\.http\.preemptiveAuth>true<.*<activeProfile>decant</s)
  const nuget = snippet('nuget', 'nuget-public', gw)?.text ?? ''
  assert.match(nuget, /value="https:\/\/gw\.example:8443\/decant\/nuget-public\/v3\/index\.json" \/>/)
  assert.match(nuget, /key="Username" value="__token__".*key="ClearTextPassword" value="%DECANT_TOKEN%"/s)
  assert.match(snippet('nuget', 'nuget-public', 'http://127.0.0.1:19310')?.text ?? '', /index\.json" allowInsecureConnections="true" \/>/)
  const goSnippet = snippet('go', 'go-public', gw)?.text ?? ''
  assert.match(goSnippet, /machine %s login %s password %s.*gw\.example:8443.*__token__.*\$DECANT_TOKEN.*>> ~\/\.netrc/)
  assert.match(goSnippet, /export GOPROXY="https:\/\/gw\.example:8443\/decant\/go-public\/"/)
  assert.doesNotMatch(goSnippet, /GOPROXY="[^"]*DECANT_TOKEN/)
  const rubySnippet = snippet('rubygems', 'rubygems-public', gw)?.text ?? ''
  assert.match(rubySnippet, /bundle config set --local mirror\.https:\/\/rubygems\.org "https:\/\/gw\.example:8443\/decant\/rubygems-public\/"/)
  assert.match(rubySnippet, /bundle config set --local "https:\/\/gw\.example:8443\/decant\/rubygems-public\/" "__token__:\$DECANT_TOKEN"/)
  assert.match(rubySnippet, /gem install <gem> --clear-sources --source "https:\/\/__token__:\$\{DECANT_TOKEN\}@gw\.example:8443\/decant\/rubygems-public\/"/)
  assert.doesNotMatch(rubySnippet, /Gemfile/)
  const cargoSnippet = snippet('cargo', 'cargo-public', gw)?.text ?? ''
  assert.match(cargoSnippet, /\[source\.crates-io\]\nreplace-with = "decant"/)
  assert.match(cargoSnippet, /\[registries\.decant\]\nindex = "sparse\+https:\/\/gw\.example:8443\/decant\/cargo-public\/"\ncredential-provider = "cargo:token"/)
  assert.match(cargoSnippet, /export CARGO_REGISTRIES_DECANT_TOKEN="\$DECANT_TOKEN"/)
  const composerSnippet = snippet('composer', 'composer-public', gw)?.text ?? ''
  assert.match(composerSnippet, /composer config --auth "http-basic\.gw\.example:8443" "__token__" "\$DECANT_TOKEN"/)
  assert.match(composerSnippet, /composer config repositories\.packagist false/)
  assert.match(composerSnippet, /composer config repositories\.decant composer "https:\/\/gw\.example:8443\/decant\/composer-public\/"/)
  assert.doesNotMatch(composerSnippet, /secure-http/)
  assert.match(snippet('composer', 'composer-public', 'http://127.0.0.1:19310')?.text ?? '', /composer config secure-http false/)
  for (const eco of ['npm', 'pypi', 'maven', 'nuget', 'go', 'rubygems', 'cargo', 'composer']) {
    for (const bad of ['', 'ftp://gw.example/', 'not a url']) assert.equal(snippet(eco, 'r', bad), null)
  }
  const repositories = [
    { id: 'maven-central', ecosystem: 'maven' }, { id: 'npm-public', ecosystem: 'npm' }, { id: 'nuget-private', ecosystem: 'nuget' },
    { id: 'nuget-public', ecosystem: 'nuget' }, { id: 'pypi-public', ecosystem: 'pypi' }, { id: 'go-public', ecosystem: 'go' },
    { id: 'rubygems-public', ecosystem: 'rubygems' },
    { id: 'cargo-public', ecosystem: 'cargo' },
    { id: 'composer-public', ecosystem: 'composer' },
  ]
  const configured = snippets({ gateway_url: 'http://127.0.0.1:19310', repositories })
  const sections = nodes(configured).filter(n => n.attrs['data-ecosystem'])
  assert.deepEqual(sections.map(s => [s.attrs['data-ecosystem'], nodes(s).filter(n => n.tag === 'pre').length]),
    [['npm', 1], ['pypi', 1], ['maven', 1], ['nuget', 2], ['go', 1], ['rubygems', 1], ['cargo', 1], ['composer', 1]])
  assert.match(text(configured), /keep 127\.0\.0\.1:19310 exactly.*localhost and 127\.0\.0\.1 are different/)
  assert.match(text(configured), /pip sends the token as the password/)
  assert.match(text(configured), /mvn sends credentials only after a 401.*preemptiveAuth/)
  assert.match(text(configured), /dotnet sends credentials only after a 401.*requires a token/)
  assert.match(text(configured), /Go reads credentials from ~\/\.netrc \(_netrc on Windows\) for HTTPS proxies only/)
  assert.match(text(configured), /Bundler stores per-host credentials in \.bundle\/config/)
  assert.match(text(configured), /Cargo sends credentials only after a 401 challenge on config\.json.*recorded as anonymous/)
  assert.match(text(configured), /Composer writes http-basic credentials to auth\.json/)
  assert.ok(nodes(configured).filter(n => n.attrs['data-copy']).every(b => nodes(configured).some(n => n.attrs.id === b.attrs['data-copy'])))
  assert.match(text(snippets({ gateway_url: 'https://gw.example', repositories: [] })), /No npm repository is configured.*No NuGet repository is configured.*No Go repository is configured.*No RubyGems repository is configured.*No Cargo repository is configured.*No Composer repository is configured/)
  const unset = snippets({ gateway_url: '', repositories })
  assert.match(text(unset), /gateway_url\) is not configured.*npm, pip, Maven, NuGet, Go, RubyGems, Cargo or Composer/)
  assert.equal(nodes(unset).filter(n => n.tag === 'pre').length, 0)
  assert.doesNotMatch(text(unset), /DECANT_TOKEN|127\.0\.0\.1|localhost/)
})

test('registry setup logs in to the host and pulls from the selected repository', () => {
  const gateway_url = 'https://gateway.example:5443/'
  const repositories = [
    { id: 'images', ecosystem: 'oci' }, { id: 'charts', ecosystem: 'helm' },
    { id: 'stable', ecosystem: 'helm', helm_mode: 'index' as const },
  ]
  const setup = snippets({ gateway_url, repositories })
  const commands = nodes(setup).filter(n => n.tag === 'pre').map(text)
  assert.deepEqual(commands, [
    'printf \'%s\\n\' "$DECANT_TOKEN" | docker login "gateway.example:5443" --username decant --password-stdin\n' +
      'docker pull "gateway.example:5443/images/library/alpine:3.22"\n',
    'printf \'%s\\n\' "$DECANT_TOKEN" | helm registry login "gateway.example:5443" --username decant --password-stdin\n' +
      'helm pull "oci://gateway.example:5443/charts/my-chart" --version 1.2.3\n',
    'printf \'%s\\n\' "$DECANT_TOKEN" | helm repo add stable "https://gateway.example:5443/stable/" --username decant --password-stdin\n' +
      'helm repo update stable\nhelm pull stable/my-chart --version 1.2.3\n',
  ])
  assert.doesNotMatch(text(setup), /must contain OCI charts/)
  assert.equal(snippet('helm', 'charts', 'http://localhost:5000')?.text.match(/--plain-http/g)?.length, 2)
  assert.match(text(snippets({ gateway_url: gateway_url + 'path', repositories })), /without a path/)
  assert.doesNotMatch(text(checkView({ gateway_url, repositories })), /Docker|Helm/)
})

test('only an explicit disabled OCI health state turns off image scanning on Desktop', async t => {
  const me = { name: 'desktop', roles: [], groups: [], permissions: [], desktop: false }
  const page = { me, signal: new AbortController().signal, navigate() {}, fail() {} }
  let state = 'disabled'
  const { calls } = stub(t, () => Response.json({ ecosystems: { oci: { state } } }))
  assert.equal(await imageScanningDisabled(page), false)
  assert.equal(calls.length, 0)
  me.desktop = true
  assert.equal(await imageScanningDisabled(page), true)
  assert.equal(calls[0]?.[0], '/api/v1/health')
  state = 'active'
  assert.equal(await imageScanningDisabled(page), false)
})

test('pending image rows distinguish disabled scanning from a pending scan', () => {
  const row: Row = { package: { ecosystem: 'oci', name: 'library/alpine' }, repository: 'images', version: 'sha256:abc',
    severity: 'none', decision: decision('sha256:abc', { data: 'pending', reason: 'pass_through_pending' }) }
  const view = rowsView('pulled', { rows: [row], matches: 1, page: 0, pages: 1 })
  assert.ok(text(view).includes('Scan pending. Check again after the scan finishes.'))
  assert.doesNotMatch(text(view), /Scan complete/)
  const report = { ...pulledFixture(1), versions: [row], imageScanningDisabled: true }
  for (const kind of ['pulled', 'check'] as const) {
    const result = text(reportView(kind, report, { severities: [], query: '', page: 0 }))
    assert.match(result, /Image scanning is off\. Scans require Trivy\./)
    assert.doesNotMatch(result, /Scan pending|Check again/)
  }
})

test('disabled image scanning only changes pending OCI decisions', () => {
  assert.equal(text(scanStatus('oci', 'pending', false)), 'Scan pending. Check again after the scan finishes.')
  assert.equal(text(scanStatus('helm', 'pending', true)), 'Scan pending. Check again after the scan finishes.')
  assert.equal(text(scanStatus('oci', 'complete', true)), 'Scan complete.')
  assert.equal(text(scanStatus('oci', 'stale', true)), 'Incomplete scan coverage. Data stale.')
})

test('hostile package, version, advisory, entry and skipped strings stay text', () => {
  for (const value of ['left-pad<img src=x onerror=alert(1)>', '...<script>window.__xss=1</script>...', '..."><svg onload=alert(1)>']) {
    const row: Row = { repository: 'npm-public', package: { ecosystem: 'npm', name: value }, version: value, severity: value, entries: [value],
      decision: decision(value, { reason: value, findings: [{ id: value, severity: value, class: 'malware', summary: value, source: value, url: 'javascript:' + value, fixed_in: [value] }] }) }
    const report: Report = { account: value, severities: { [value]: 1, critical: 1 }, versions: [row], skipped: [{ entry: value, reason: value }] }
    for (const tree of [reportView('check', report, { severities: [], query: value, page: 0 }), reportView('pulled', report, { severities: [], query: '', page: 0 })]) {
      assert.ok(text(tree).split(value).length >= 8)
      assert.ok(nodes(tree).every(n => !['img', 'script', 'svg', 'iframe'].includes(n.tag) && !Object.keys(n.attrs).some(k => /^on/i.test(k))))
      assert.ok(nodes(tree).every(n => !n.attrs.href || n.attrs.href.startsWith('https://')))
      assert.ok(nodes(tree).every(n => !n.attrs.class?.includes('<')))
    }
  }
})

test('each pulled and checked row offers Add Rule for its own version, through every view of the table', () => {
  const digest = 'sha256:' + 'a'.repeat(64)
  const report: Report = { ...pulledFixture(230), addRule: true }
  const image = (version: string, extra: Partial<Decision>): Row =>
    ({ ...report.versions[0]!, repository: 'images', package: { ecosystem: 'oci', name: 'pkg-image' }, version, decision: decision(version, extra) })
  report.versions.push(image(digest, {}), image('latest', { digest }), image('3.22', {}))
  const targets = (tree: El) => nodes(tree).filter(n => 'data-add-rule' in n.attrs).map(n => {
    assert.deepEqual([n.tag, n.attrs.type, text(n)], ['button', 'button', 'Add Rule'])
    return ruleDraft(n.attrs['data-add-rule']!.slice('/rules'.length))
  })
  const filters: Filter[] = [
    { severities: [], query: '', page: 0 }, { severities: [], query: '', page: 2 }, { severities: ['high'], query: 'pkg-1', page: 0 },
    { severities: [], query: '', page: 1, sort: { column: 'Version', direction: 'descending' } },
  ]
  for (const kind of ['pulled', 'check'] as const) {
    for (const filter of filters) {
      const v = visible(report, filter)
      const table = rowsView(kind, v, filter)
      assert.deepEqual(targets(table), v.rows.map(r => ({ ecosystem: r.package.ecosystem, repository: r.repository, package: r.package.name,
        ...(r.package.ecosystem === 'npm' ? { version: r.version } : r.version === '3.22' ? {} : { version: digest }) })))
      const rows = nodes(table).filter(n => n.tag === 'tr')
      assert.equal(text(rows[0]!.kids.at(-1)!), 'Rule')
      assert.ok(rows.every(r => r.kids.length === rows[0]!.kids.length))
    }
    const images = targets(reportView(kind, report, { severities: [], query: 'pkg-image', page: 0 }))
    assert.deepEqual(images.map(d => d?.version), [digest, digest, undefined])
  }
})

test('without the permission to add rules the tables have no Rule column', () => {
  const filter = { severities: [], query: '', page: 0 }
  for (const kind of ['pulled', 'check'] as const) {
    const plain = reportView(kind, pulledFixture(3), filter)
    assert.doesNotMatch(text(plain), /Add Rule/)
    const heads = nodes(plain).filter(n => n.tag === 'thead').flatMap(nodes).filter(n => n.tag === 'th').map(text)
    assert.equal(heads.includes('Rule'), false)
    const rows = nodes(plain).filter(n => n.tag === 'tr')
    assert.ok(rows.every(r => r.kids.length === heads.length))
  }
})
