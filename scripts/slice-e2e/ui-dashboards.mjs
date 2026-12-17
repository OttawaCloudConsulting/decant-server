// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { browserRun, session, idle, password, shot } from './ui-lib.mjs'

const tabs = {
  blocks: { name: 'Blocks', path: '/dashboards', limit: 1000 },
  'fail-open': { name: 'Fail-open', path: '/dashboards?tab=fail-open', limit: 1000 },
  impact: { name: 'Advisory impact', path: '/dashboards?tab=impact', limit: 1500 },
  exceptions: { name: 'Exception turnaround', path: '/dashboards?tab=exceptions', limit: 1000 },
  cache: { name: 'Cache', path: '/dashboards?tab=cache', limit: 1000 },
}
const severities = ['critical', 'high', 'medium', 'low', 'unrated', 'none']
const states = ['requested', 'approved', 'denied', 'revoked', 'expired']
const count = n => n.toLocaleString('en-US')
const reads = calls => calls.filter(call => call.startsWith('GET /dashboards/'))
const answered = (page, id) => page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/dashboards/' + id)

async function ready(page, id) {
  await page.locator(`#dashboard[data-tab="${id}"][data-state="ready"][aria-busy="false"]`).waitFor()
}

async function text(page, selector) {
  return (await page.locator(selector).innerText()).trim()
}

async function duration(page, key, raw, none) {
  if (raw) assert.equal(await page.locator(`[data-kpi="${key}"] data`).getAttribute('value'), raw)
  else assert.equal(await text(page, `[data-kpi="${key}"]`), none)
}

async function check(page, id, body) {
  const kpi = key => text(page, `[data-kpi="${key}"]`)
  if (id === 'blocks' || id === 'fail-open') {
    assert.equal(await page.locator('#dashboard .col').count(), body.days.length)
    const rows = page.locator('#dashboard .latest tbody tr')
    assert.equal(await rows.count(), body.latest.length)
    if (body.latest.length) assert.ok((await rows.first().innerText()).includes(body.latest[0].version))
  }
  if (id === 'blocks') {
    assert.equal(await kpi('enforced'), count(body.enforced))
    assert.equal(await kpi('report_only'), count(body.report_only))
    assert.match(await text(page, '#dashboard'), /not versions hidden from package metadata/)
    assert.match(await text(page, '#dashboard'), /Recent refusals \(last 100 enforced artifact blocks in 30 days\)/)
  } else if (id === 'fail-open') {
    assert.equal(await kpi('events'), count(body.events))
  } else if (id === 'impact') {
    assert.equal(await kpi('versions'), count(body.versions))
    assert.equal(await kpi('incomplete'), `${count(body.incomplete)} of ${count(body.versions)}`)
    for (const s of severities) assert.equal(await text(page, `[data-count="${s}"]`), count(body.severities[s] ?? 0), s)
  } else if (id === 'cache') {
    const stats = await (await fetch(`http://${process.env.E2E_DEBUG}/debug/cache`)).json()
    const total = stats.hits + stats.misses
    assert.deepEqual(body, { ...stats, hit_rate: total ? stats.hits / total : null })
    for (const key of ['hits', 'misses', 'referenced_bytes']) assert.equal(await kpi(key), count(stats[key]), key)
    assert.equal(await kpi('hit_rate'), total ? Math.round(body.hit_rate * 1000) / 10 + '%' : 'No downloads')
    assert.equal(await page.locator('#dashboard time').getAttribute('datetime'), stats.since)
    assert.match(await text(page, '#dashboard'), /Counts reset on restart/)
  } else {
    for (const key of ['total', 'decided', 'waiting']) assert.equal(await kpi(key), count(body[key]), key)
    for (const s of states) assert.equal(await text(page, `[data-count="${s}"]`), count(body.states[s]), s)
    await duration(page, 'median', body.median_turnaround, 'No decisions')
    await duration(page, 'slowest', body.slowest_turnaround, 'No decisions')
    await duration(page, 'longest', body.longest_wait, 'Nobody waiting')
  }
}

async function open({ page, calls }, id) {
  const start = calls.length
  const response = answered(page, id)
  await page.locator('.dash-tabs').getByRole('link', { name: tabs[id].name, exact: true }).click()
  const body = await (await response).json()
  await ready(page, id)
  assert.equal(new URL(page.url()).pathname + new URL(page.url()).search, tabs[id].path)
  assert.deepEqual(reads(calls.slice(start)), ['GET /dashboards/' + id])
  await check(page, id, body)
  await shot(page, 'dashboards-' + id)
  return body
}

await browserRun(async browser => {
  const viewer = await session(browser)
  await viewer.page.goto(tabs.cache.path)
  await viewer.page.locator('#password').waitFor()
  assert.deepEqual(reads(viewer.calls), [], 'signed out sees no dashboard data')
  assert.equal(await viewer.page.locator('[data-kpi]').count(), 0)
  await viewer.page.goto('/dashboards')
  await viewer.page.waitForURL('**/sign-in?next=%2Fdashboards')
  viewer.calls.length = 0
  const first = answered(viewer.page, 'blocks')
  await password(viewer.page, 'viewer')
  let blocks = await (await first).json()
  await ready(viewer.page, 'blocks')
  assert.equal(new URL(viewer.page.url()).pathname, '/dashboards')
  assert.deepEqual(reads(viewer.calls), ['GET /dashboards/blocks'], 'landing reads Blocks only')
  await check(viewer.page, 'blocks', blocks)
  const shown = blocks.latest.find(l => l.request_id)
  assert.ok(shown, 'the 1x template must hold a recent refusal with a request ID (it ages out 30 days after seeding)')
  assert.equal(await viewer.page.locator('#dashboard a[href^="/requests/"]').count(), 0)
  assert.ok((await text(viewer.page, '#dashboard .latest')).includes(shown.request_id))
  console.log('Viewer landed on Blocks with 1 dashboard read and request IDs as plain text')

  for (const id of ['fail-open', 'impact', 'exceptions', 'cache', 'blocks']) await open(viewer, id)
  assert.equal(await viewer.page.locator('#dashboard a[href^="/requests/"]').count(), 0)

  let start = viewer.calls.length
  const again = answered(viewer.page, 'blocks')
  await viewer.page.getByRole('button', { name: 'Refresh' }).click()
  blocks = await (await again).json()
  await ready(viewer.page, 'blocks')
  assert.deepEqual(reads(viewer.calls.slice(start)), ['GET /dashboards/blocks'], 'Refresh re-reads the active tab only')
  await check(viewer.page, 'blocks', blocks)
  console.log('Viewer switched through all tabs with 1 read each, and Refresh read Blocks once')

  for (const [id, tab] of Object.entries(tabs)) {
    const times = []
    for (let i = 0; i < 5; ++i) {
      start = viewer.calls.length
      await viewer.page.goto(tab.path)
      await ready(viewer.page, id)
      times.push(await viewer.page.evaluate(() => performance.now()))
      assert.deepEqual(viewer.calls.slice(start), ['GET /me', 'GET /dashboards/' + id])
    }
    times.sort((a, b) => a - b)
    console.log(`${tab.name} first render in ms (5 loads, 1 dashboard read each)`, times.map(Math.round))
    assert.ok(times[2] < tab.limit, `${tab.name} median ${Math.round(times[2])} ms is above ${tab.limit} ms`)
  }

  await viewer.page.setViewportSize({ width: 390, height: 840 })
  await viewer.page.goto('/dashboards')
  await ready(viewer.page, 'blocks')
  await viewer.page.getByRole('button', { name: 'Dark mode' }).click()
  await shot(viewer.page, 'dashboards-blocks-mobile')
  assert.ok(await viewer.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'no horizontal page scroll at 390px')
  await viewer.page.setViewportSize({ width: 1440, height: 900 })

  const analyst = await session(browser)
  await analyst.page.goto('/sign-in?next=%2Fdashboards')
  await password(analyst.page, 'security-analyst')
  await ready(analyst.page, 'blocks')
  for (const id of ['fail-open', 'impact', 'exceptions', 'cache']) await open(analyst, id)
  blocks = await open(analyst, 'blocks')
  const row = blocks.latest.findIndex(l => l.request_id)
  assert.ok(row >= 0, 'the 1x template must hold a recent refusal with a request ID to follow')
  const id = blocks.latest[row].request_id
  const link = analyst.page.locator('#dashboard .latest tbody tr').nth(row).getByRole('link')
  assert.equal(await link.getAttribute('href'), '/requests/' + encodeURIComponent(id))
  start = analyst.calls.length
  await link.click()
  await analyst.page.waitForURL('**/requests/' + encodeURIComponent(id))
  await analyst.page.getByRole('heading', { name: 'At request time' }).waitFor()
  assert.equal((await analyst.page.locator('#detail .panel code').first().innerText()).trim(), id)
  assert.ok(analyst.calls.slice(start).includes('GET /requests/' + encodeURIComponent(id)))
  assert.equal(await analyst.page.locator('#notice [role=alert]').count(), 0)
  assert.doesNotMatch(await analyst.page.locator('#detail').innerText(), /Current decision unavailable/)
  await shot(analyst.page, 'dashboards-request')
  console.log('Security analyst switched through all tabs and opened request', id, 'from Recent refusals')

  await viewer.page.goto(tabs.cache.path)
  await ready(viewer.page, 'cache')
  await analyst.page.goto(tabs.blocks.path)
  await ready(analyst.page, 'blocks')
  await Promise.all([idle(viewer.calls), idle(analyst.calls)])
  assert.deepEqual(viewer.errors, [])
  assert.deepEqual(analyst.errors, [])
  console.log('Dashboards passed for Viewer and Security analyst. No CSP violations or console errors.')
})
