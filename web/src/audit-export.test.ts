// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { ApiError } from './api.ts'
import { auditSnapshot, exportFailure } from './audit-export.ts'

const query = {
  account: 'dex:dev', ecosystem: 'npm', package: '@org/pkg',
  since: '2026-10-01T00:00:00.000000001Z', until: '2026-10-31T20:00:00.000000001-04:00',
  count: true, limit: '1', cursor: 'trail',
}
const header = { snapshot: 'first', expires: '2026-11-02T00:00:00Z', pruned_before: '2026-10-05T00:00:00Z' }
const first = { ...header, events: [{ id: 'one' }], next: 'a/b+c' }
const signal = new AbortController().signal

function pages(t: TestContext, ...responses: (object | number)[]) {
  const requests: string[] = []
  t.mock.method(globalThis, 'fetch', async (path: string, init: RequestInit) => {
    assert.equal(init.method, 'POST')
    requests.push(path)
    const response = responses.shift()
    assert.ok(response)
    return typeof response === 'number' ? new Response('', { status: response }) : Response.json(response)
  })
  return requests
}

test('a snapshot freezes only server filters and saves one JSON document with its cutoff', async t => {
  const last = { ...header, events: [{ id: 'two', actor: 'α' }] }
  const requests = pages(t, first, last)
  const filters = { ...query }
  const result = await auditSnapshot(filters, signal, () => { filters.account = 'changed' })
  const path = '/api/v1/audit/export?account=dex%3Adev&ecosystem=npm&package=%40org%2Fpkg' +
    '&since=2026-10-01T00%3A00%3A00.000000001Z&until=2026-10-31T20%3A00%3A00.000000001-04%3A00&limit=1000'
  assert.deepEqual(requests, [path, path + '&cursor=a%2Fb%2Bc'])
  assert.equal(result.count, 2)
  assert.equal(result.file.type, 'application/json')
  assert.deepEqual(JSON.parse(await result.file.text()), { ...header, events: [...first.events, ...last.events] })
})

test('an empty snapshot is a complete JSON download', async t => {
  pages(t, { ...header, events: [] })
  const { file, count } = await auditSnapshot(query, signal, () => assert.fail())
  assert.equal(count, 0)
  assert.deepEqual(JSON.parse(await file.text()), { ...header, events: [] })
})

test('export requires a paired package and a positive window of at most 31 days', async t => {
  const requests = pages(t)
  for (const changes of [{ since: '' }, { until: '' }, { package: '' }, { ecosystem: '' }, { since: 'today' },
    { until: query.since }, { until: '2026-09-30T00:00:00Z' }, { until: '2026-11-01T00:00:00.000000002Z' }]) {
    await assert.rejects(auditSnapshot({ ...query, ...changes }, signal, () => assert.fail()))
  }
  assert.equal(requests.length, 0)
})

test('a repeated cursor discards the partial snapshot', async t => {
  const requests = pages(t, first, { ...first, next: 'second' }, first)
  await assert.rejects(auditSnapshot(query, signal, () => {}), /cursor/)
  assert.equal(requests.length, 3)
})

test('a changed snapshot cannot finish an export', async t => {
  pages(t, first, { ...header, snapshot: 'different', events: [{ id: 'two' }] })
  await assert.rejects(auditSnapshot(query, signal, () => {}), /inconsistent/)
})

for (const code of [410, 500]) {
  test(`HTTP ${code} on a later page fails the entire download`, async t => {
    pages(t, first, code)
    await assert.rejects(auditSnapshot(query, signal, () => {}), err => {
      assert.ok(err instanceof ApiError && err.status === code)
      assert.match(exportFailure(err), code === 410 ? /expired/ : /500/)
      return true
    })
  })
}

test('cancellation between pages stops the download', async t => {
  const requests = pages(t, first)
  const controller = new AbortController()
  await assert.rejects(auditSnapshot(query, controller.signal, () => controller.abort()), { name: 'AbortError' })
  assert.equal(requests.length, 1)
})

test('the size limit counts UTF-8 bytes across pages', async t => {
  const events = [{ id: 'one', actor: 'α'.repeat(1024 * 1024) }]
  pages(t, ...Array.from({ length: 16 }, (_, i) => ({ ...header, events, next: String(i) })))
  await assert.rejects(auditSnapshot(query, signal, () => {}), /32 MiB/)
})
