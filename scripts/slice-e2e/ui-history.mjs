// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { browserRun, password, session, shot } from './ui-lib.mjs'

const pruned = process.argv.includes('--pruned')

async function open({ page, calls }, path, ready) {
  const route = path.split('?')[0]
  calls.length = 0
  const response = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1' + route)
  await page.goto(path)
  const res = await response
  assert.equal(res.status(), 200)
  const data = await res.json()
  await page.locator(ready).waitFor()
  assert.deepEqual(calls, ['GET /me', 'GET ' + route])
  assert.equal(Boolean(data.pruned_before), pruned)
  const notice = page.getByText(/Counts include only retained events/)
  assert.equal(await notice.count(), pruned ? 1 : 0)
  if (pruned) {
    assert.equal(await notice.locator('time').innerText(), data.pruned_before)
    assert.match(await notice.innerText(), /first retained event for a version can be a refusal/)
  }
  return data
}

await browserRun(async browser => {
  for (const name of ['developer', 'security-analyst', 'developer2']) {
    const user = await session(browser)
    const { page } = user
    const analyst = name === 'security-analyst'
    const empty = name === 'developer2'
    await page.goto('/requests')
    await password(page, name)

    const query = 'ecosystem=npm&package=lodash&count=true' + (analyst ? '' : '&account=security-analyst')
    const audit = await open(user, '/audit?' + query, '#trail-rows')
    assert.equal(await page.locator('input[name=account]').count(), analyst ? 1 : 0)
    assert.equal(audit.events.length === 0, empty)
    if (analyst) assert.ok(new Set(audit.events.map(e => e.consumer.id)).size > 1)
    else assert.ok(audit.events.every(e => e.consumer.id === name))
    const events = await page.locator('#trail-rows tbody tr').evaluateAll(rows => rows.map(({ cells }) =>
      [cells[1].innerText, cells[2].querySelector('.ref').innerText, cells[5].innerText]))
    assert.deepEqual(events, audit.events.map(e => [e.kind.replaceAll('_', ' '), e.consumer.id, e.request_id]))
    assert.equal(await page.getByText(/^\d+ events? match/).locator('strong').innerText(), String(audit.count))
    if (empty) await page.getByText('No events match these filters.').waitFor()
    await shot(page, name + '-audit')
    console.log(name, 'audit', audit.pruned_before ?? 'unpruned', events)

    if (!analyst) {
      const pulled = await open(user, '/pulled', '#refresh:enabled')
      assert.equal(pulled.account, name)
      assert.equal(pulled.pruned_before, audit.pruned_before)
      assert.equal(pulled.versions.length === 0, empty)
      const versions = await page.locator('#rows tbody tr').evaluateAll(rows => rows.map(({ cells }) =>
        [cells[0].querySelector('code').innerText, cells[1].innerText, cells[7].innerText,
          ...Array.from(cells[6].querySelectorAll('time'), t => t.innerText)]))
      assert.deepEqual(versions, pulled.versions.map(v => [v.package.name, v.version, v.served.toLocaleString('en-US'),
        v.last_served_at.slice(0, 10), v.first_at.slice(0, 10)]))
      if (empty) await page.getByText(/You pulled no packages/).waitFor()
      await shot(page, name + '-pulled')
      console.log(name, 'pulled', pulled.pruned_before ?? 'unpruned', versions)
    }
    assert.deepEqual(user.errors, [])
  }
})
