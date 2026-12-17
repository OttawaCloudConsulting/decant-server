// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { dex, origin, session } from './ui-lib.mjs'

const { chromium } = createRequire(new URL('../../web/package.json', import.meta.url))('playwright-core')
const directory = process.env.E2E_DIR
const developers = ['/requests', '/pulled', '/check', '/exceptions/mine']
const analyst = ['/exceptions', '/audit', '/dashboards']
const ready = {
  '/requests': '#search', '/pulled': '#showing', '/check': '#check-file', '/exceptions/mine': '#state',
  '/exceptions': '#queue-items', '/audit': '#trail-rows', '/dashboards': '#dashboard[data-state="ready"]',
}
const stop = new AbortController()
const browser = await chromium.launch({ channel: 'chrome', headless: true, handleSIGTERM: false })
let ended
process.once('SIGTERM', () => {
  ended = performance.now()
  stop.abort()
})

async function prepare(index) {
  const who = 'dev00' + index
  const { page, calls, errors } = await session(browser)
  await page.goto('/requests')
  await dex(page, 'dex1', who)
  await page.locator('#search').waitFor()
  assert.equal(await page.locator('.account strong').innerText(), 'dex1:' + who)
  page.on('response', response => {
    if (response.url().startsWith(origin + '/api/v1/') && !response.ok()) errors.push(response.status())
  })
  let requestId
  if (index < 3) {
    const response = await page.request.get('/api/v1/audit?limit=100')
    assert.equal(response.status(), 200)
    const { events } = await response.json()
    requestId = events.find(e => e.repository === 'npm-public' && e.kind === 'artifact_served' && e.request_id)?.request_id
    assert.ok(requestId, 'No recent npm request for ' + who)
  }
  calls.length = 0
  return { page, calls, errors, requestId, visits: 0, paths: index === 3 ? analyst : developers, index }
}

async function tour(person) {
  const { page, paths, index } = person
  while (!stop.signal.aborted) {
    const path = paths[(person.visits + index) % paths.length]
    await page.locator('#navigation a[href="' + path + '"]').click()
    await page.waitForURL(origin + path)
    await page.locator(ready[path]).waitFor()
    if (path === '/requests') {
      await page.locator('#inspect input').fill(person.requestId)
      await page.locator('#inspect input').press('Enter')
      await page.getByRole('heading', { name: 'At request time' }).waitFor()
      assert.match(await page.locator('#detail').innerText(), new RegExp(person.requestId))
      assert.doesNotMatch(await page.locator('#detail').innerText(), /Current decision unavailable/)
    } else if (path === '/check') {
      await page.getByLabel('File', { exact: true }).setInputFiles('scripts/slice-e2e/lockfiles/left-pad/package-lock.json')
      await page.getByRole('button', { name: 'Check file' }).click()
      await page.locator('#report #showing').waitFor()
    }
    assert.equal(await page.locator('#notice [role=alert]').count(), 0)
    person.visits++
    await delay(5000, undefined, { signal: stop.signal }).catch(error => {
      if (error.name !== 'AbortError') throw error
    })
  }
}

try {
  const people = await Promise.all([0, 1, 2, 3].map(prepare))
  const began = performance.now()
  writeFileSync(join(directory, 'tour-ready'), '')
  await Promise.all(people.map(tour))
  const seconds = (ended - began) / 1000
  const reads = people.flatMap(person => person.calls).filter(call => call.startsWith('GET ') || call === 'POST /check')
  const sent = reads.length
  const checks = reads.filter(call => call === 'POST /check').length
  const lookups = reads.filter(call => call.startsWith('GET /requests/')).length
  assert.ok(checks && lookups, 'Tour must include file checks and request lookups')
  const errors = people.flatMap(person => person.errors)
  if (errors.length) console.error('Browser errors', errors)
  writeFileSync(join(directory, 'ui.json'), JSON.stringify({
    Sent: sent, Checks: checks, Lookups: lookups, Seconds: +seconds.toFixed(2), Rate: +(sent / seconds).toFixed(2),
    Errors: errors.length, Visits: people.map(person => person.visits),
  }))
} finally {
  await browser.close()
}
