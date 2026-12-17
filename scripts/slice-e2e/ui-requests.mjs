// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { browserRun, session, idle, password, shot, origin } from './ui-lib.mjs'

const repository = 'npm-public'
const gateway = 'http://' + process.env.E2E_GW
const admin = readFileSync(join(process.env.E2E_DIR, 'admin-token'), 'utf8').trim()

async function block(name) {
  const res = await fetch(origin + '/api/v1/rules', {
    method: 'POST', headers: { Authorization: 'Bearer ' + admin },
    body: JSON.stringify({ target: { ecosystem: 'npm', name: { kind: 'exact', value: name }, versions: { all: true } },
      scope: { kind: 'everyone' }, action: 'block', reason: 'Review before deployment' }),
  })
  assert.equal(res.status, 201)
}

async function timed(page, path, selector) {
  const times = []
  for (let i = 0; i < 5; ++i) {
    await page.goto(path)
    await page.locator(selector).waitFor()
    times.push(await page.evaluate(() => performance.now()))
  }
  times.sort((a, b) => a - b)
  console.log(path, 'render times in ms', times)
  assert.ok(times[2] < 1000)
}

await browserRun(async browser => {
  await block('lodash')
  const dev = await session(browser, ['400 /exceptions'])
  const { page, calls } = dev
  await page.goto('/')
  await password(page, 'developer')
  const issued = await page.request.post('/api/v1/me/tokens', { data: { purpose: 'pull', repositories: [repository] } })
  assert.equal(issued.status(), 201)
  const { secret } = await issued.json()
  const refusal = await fetch(gateway + '/' + repository + '/lodash/-/lodash-4.17.20.tgz',
    { headers: { Authorization: 'Bearer ' + secret } })
  assert.equal(refusal.status, 403)
  const path = '/requests/' + refusal.headers.get('x-request-id')
  assert.ok((await refusal.json()).error.includes('details at ' + origin + path))
  await page.locator('#sign-out').click()
  await page.waitForURL('**/sign-in')
  await page.goto(path)
  await password(page, 'developer')
  await page.getByText('Review before deployment').waitFor()
  assert.equal(new URL(page.url()).pathname, path)
  assert.match(await page.locator('#detail').innerText(), /Fixed in/)
  assert.equal(await page.getByText(/policy or advisories changed since/).count(), 0)
  await block('unrelated')
  calls.length = 0
  await page.reload()
  await page.getByText(/policy or advisories changed since/).waitFor()
  assert.deepEqual(calls, ['GET /me', 'GET ' + path, 'GET /explain'])
  await shot(page, 'refusal')
  await timed(page, path, '#exception')
  await page.getByLabel('Reason').fill('CI needs this exact version')
  await page.getByRole('button', { name: 'Request exception' }).click()
  await page.getByText('View my exceptions').click()
  await page.getByText('CI needs this exact version').waitFor()
  await timed(page, '/exceptions/mine', '.panel')
  await page.goto('/requests')
  await page.locator('#search').waitFor()
  calls.length = 0
  await page.locator('#search input').fill('lodash')
  await page.getByText('Find refusals', { exact: true }).click()
  await page.locator('#results a').first().waitFor()
  assert.deepEqual(calls, ['GET /audit'])
  await page.getByText('Look up a package version').click()
  await page.getByLabel('Package name').fill('left-pad')
  await page.getByLabel('Version', { exact: true }).fill('1.3.0')
  await page.getByText('Explain decision').click()
  await page.locator('#exception').waitFor()
  assert.deepEqual(calls.slice(1), ['GET /repositories', 'GET /explain'])
  const denied = page.waitForResponse(r => r.url() === origin + '/api/v1/exceptions' && r.request().method() === 'POST')
  await page.getByLabel('Reason').fill('Test malware rejection')
  await page.getByRole('button', { name: 'Request exception' }).click()
  assert.equal((await denied).status(), 400)
  await page.locator('#exception [role=alert]').waitFor()
  assert.match(await page.locator('#exception [role=alert]').innerText(), /malware/i)
  for (const [name, visible] of [['developer2', false], ['security-analyst', true]]) {
    const other = await session(browser, visible ? [] : ['404 ' + path])
    await other.page.goto(path)
    await password(other.page, name)
    if (visible) await other.page.getByText('Review before deployment').waitFor()
    else await other.page.getByText(/A Security analyst can look up/).waitFor()
    assert.deepEqual(other.errors, [])
    await other.page.context().close()
  }
  await idle(calls)
  assert.deepEqual(dev.errors, [])
  console.log('Request ownership, decisions, exceptions and navigation passed.')
})
