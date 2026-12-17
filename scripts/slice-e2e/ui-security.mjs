// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { browserRun, session, idle, password, shot, origin } from './ui-lib.mjs'

const repository = 'npm-public'
const gateway = 'http://' + process.env.E2E_GW
const admin = { Authorization: 'Bearer ' + readFileSync(join(process.env.E2E_DIR, 'admin-token'), 'utf8').trim() }
const tag = Date.now().toString(36)
const reasons = { approve: 'Queue approve ' + tag, deny: 'Queue deny ' + tag, self: 'Queue self ' + tag }

async function adminCall(method, path, body) {
  const res = await fetch(origin + '/api/v1' + path, { method, headers: admin, ...(body ? { body: JSON.stringify(body) } : {}) })
  assert.ok(res.ok, `${method} ${path}: ${res.status} ${await res.clone().text()}`)
  return res.status === 204 ? undefined : res.json()
}

async function ask(page, version, reason, expires_in) {
  const res = await page.request.post('/api/v1/exceptions', { data: { repository, package: 'lodash', versions: [version], reason, expires_in } })
  assert.equal(res.status(), 201, await res.text())
  return (await res.json()).id
}

async function timed({ page, calls }, path, selector, expected) {
  const times = []
  for (let i = 0; i < 5; ++i) {
    calls.length = 0
    await page.goto(path)
    await page.locator(selector).first().waitFor()
    times.push(await page.evaluate(() => performance.now()))
    assert.deepEqual(calls.filter(c => c !== 'GET /me'), expected)
  }
  times.sort((a, b) => a - b)
  console.log(path, 'first render in ms', times.map(Math.round), 'API calls', expected)
  assert.ok(times[2] < 1000, `${path} median ${times[2]} ms`)
}

async function aboveFold(page, ...locators) {
  await page.evaluate(() => scrollTo(0, 0))
  for (const locator of locators) {
    const box = await locator.boundingBox()
    assert.ok(box && box.y >= 0 && box.y + box.height <= page.viewportSize().height, `${locator} at ${JSON.stringify(box)}`)
  }
}

async function step({ calls }, expected, action) {
  calls.length = 0
  await action()
  assert.deepEqual(calls, expected)
}

async function fits(page) {
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
}

await browserRun(async browser => {
  const rule = await adminCall('POST', '/rules', {
    target: { ecosystem: 'npm', name: { kind: 'exact', value: 'lodash' }, versions: { all: true } },
    scope: { kind: 'everyone' }, action: 'block', reason: 'Security review required ' + tag,
  })

  const dev = await session(browser)
  await dev.page.goto('/')
  await password(dev.page, 'developer')
  const issued = await dev.page.request.post('/api/v1/me/tokens', { data: { purpose: 'pull', repositories: [repository] } })
  assert.equal(issued.status(), 201)
  const refusal = await fetch(gateway + '/' + repository + '/lodash/-/lodash-4.17.19.tgz',
    { headers: { Authorization: 'Bearer ' + (await issued.json()).secret } })
  assert.equal(refusal.status, 403)
  const ids = {
    approve: await ask(dev.page, '4.17.19', reasons.approve, '72h'),
    deny: await ask(dev.page, '4.17.18', reasons.deny, '24h'),
  }

  const an = await session(browser)
  const { page } = an
  await page.goto('/')
  await password(page, 'security-analyst')
  ids.self = await ask(page, '4.17.17', reasons.self, '24h')
  const item = name => page.locator('.queue-list a', { hasText: reasons[name] })
  const trace = page.locator('#trace-body .matched')
  const button = name => page.locator('#decide').getByRole('button', { name, exact: true })
  const effect = word => page.locator('#trace-body > .stack > .line:first-child > .chip:first-child', { hasText: new RegExp(`^${word}$`) })

  await timed(an, '/exceptions', '#queue-items > *', ['GET /exceptions'])
  await step(an, ['GET /explain'], async () => {
    await item('approve').click()
    await trace.waitFor()
  })
  assert.equal(new URL(page.url()).searchParams.get('id'), ids.approve)
  assert.match(await page.locator('#exception-detail').innerText(), /developer[\s\S]*3 days[\s\S]*Security review required/)
  assert.equal(await effect('block').count(), 1)
  await aboveFold(page, page.locator('#trace-title'), trace, button('Approve'), button('Deny'))
  await shot(page, 'queue-selected')

  await step(an, [`POST /exceptions/${ids.approve}/approve`, 'GET /explain'], async () => {
    await page.getByLabel('Shorten to hours (optional)').fill('12')
    await page.getByLabel('Reason (required to deny)').fill('Approved for the CI pin ' + tag)
    await button('Approve').click()
    await page.getByText('Approved.', { exact: true }).waitFor()
    await effect('allow').waitFor()
  })
  const approved = await adminCall('GET', '/exceptions/' + ids.approve)
  assert.equal(approved.state, 'approved')
  assert.ok(Math.abs(Date.parse(approved.expires_at) - Date.parse(approved.decided_at) - 12 * 3600e3) < 1000)
  assert.match(await item('approve').innerText(), /approved/)

  await step(an, [`POST /exceptions/${ids.approve}/revoke`, 'GET /explain'], async () => {
    await page.getByLabel('Reason (optional)').fill('CI moved to 4.17.21 ' + tag)
    await button('Revoke').click()
    await page.getByText(/^Revoked\./).waitFor()
    await effect('block').waitFor()
  })
  assert.equal((await adminCall('GET', '/exceptions/' + ids.approve)).state, 'revoked')

  await step(an, ['GET /explain'], async () => {
    await item('deny').focus()
    await page.keyboard.press('Enter')
    await page.locator('#request-title', { hasText: '4.17.18' }).waitFor()
    await trace.waitFor()
  })
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'request-title')
  await step(an, [], async () => {
    await button('Deny').click()
    await page.locator('#decide [role=alert]', { hasText: 'Give a reason to deny' }).waitFor()
  })
  await step(an, [`POST /exceptions/${ids.deny}/deny`, 'GET /explain'], async () => {
    await page.getByLabel('Reason (required to deny)').fill('Use 4.17.21 instead ' + tag)
    await button('Deny').click()
    await page.getByText('Denied.', { exact: true }).waitFor()
    await trace.waitFor()
  })
  assert.equal((await adminCall('GET', '/exceptions/' + ids.deny)).state, 'denied')

  await step(an, ['GET /explain'], async () => {
    await item('self').click()
    await page.locator('#request-title', { hasText: '4.17.17' }).waitFor()
    await trace.waitFor()
  })
  assert.ok(await button('Approve').isDisabled())
  assert.ok(await button('Deny').isDisabled())
  await page.getByText('Nobody may decide their own request').waitFor()
  const own = await page.request.post(`/api/v1/exceptions/${ids.self}/approve`, { data: {} })
  assert.equal(own.status(), 403)
  assert.match((await own.json()).error, /own exception request/)
  await shot(page, 'queue-self')

  await step(an, ['GET /exceptions'], async () => {
    await page.locator('#state').selectOption('denied')
    await item('deny').waitFor()
  })
  assert.equal(await item('approve').count(), 0)

  await timed(an, '/audit', '#trail-rows', ['GET /audit'])
  assert.equal(await page.locator('input[name=account]').count(), 1)
  const accounts = new Set(await page.locator('table.trail tbody td:nth-child(3) .ref').allInnerTexts())
  assert.ok(accounts.size >= 2, 'accounts on the first page: ' + [...accounts])
  for (const at of await page.locator('table.trail tbody time').allInnerTexts()) assert.match(at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/)
  const first = await page.locator('table.trail tbody tr').first().innerText()
  await step(an, [], async () => {
    const kind = await page.locator('#kind option').nth(1).innerText()
    await page.locator('#kind').selectOption({ index: 1 })
    await page.getByText(/ of \d+ events on this page/).waitFor()
    for (const shown of await page.locator('table.trail tbody td:nth-child(2)').allInnerTexts()) assert.equal(shown, kind)
  })
  await step(an, ['GET /audit'], async () => {
    await page.getByRole('link', { name: 'Next page' }).click()
    await page.waitForURL(/cursor=/)
    await page.getByRole('link', { name: 'First page' }).waitFor()
  })
  assert.notEqual(await page.locator('table.trail tbody tr').first().innerText(), first)
  await step(an, [], async () => {
    await page.getByLabel('Since (RFC 3339)').fill('2026-12-10')
    await page.getByRole('button', { name: 'Apply filters' }).click()
    await page.locator('#trail-filter [role=alert]', { hasText: 'RFC 3339' }).waitFor()
  })
  const offset = new Date(Date.now() - 86400e3 - 5 * 3600e3).toISOString().slice(0, 19) + '-05:00'
  await step(an, ['GET /audit'], async () => {
    await page.getByLabel('Account').fill('developer')
    await page.getByLabel('Since (RFC 3339)').fill(offset)
    await page.getByLabel('Count matching events').check()
    await page.getByRole('button', { name: 'Apply filters' }).click()
    await page.getByText(/^(1 event matches|\d+ events match) these filters/).waitFor()
  })
  const query = new URL(page.url()).searchParams
  assert.equal(query.get('account'), 'developer')
  assert.equal(query.get('since'), offset)
  await shot(page, 'audit')
  const link = page.locator('table.trail a[href^="/requests/"]').first()
  const path = await link.getAttribute('href')
  await link.click()
  await page.waitForURL('**' + path)
  await page.getByRole('heading', { name: 'At request time' }).waitFor()
  assert.match(await page.locator('#detail').innerText(), /Security review required/)

  const decisions = () => dev.page.getByRole('button', { name: /^(Approve|Deny|Revoke)$/ }).count()
  await dev.page.goto('/exceptions')
  await dev.page.getByRole('heading', { name: 'Page unavailable' }).waitFor()
  assert.equal(await decisions(), 0)
  await dev.page.goto('/exceptions/mine')
  await dev.page.getByText(reasons.deny).waitFor()
  assert.equal(await decisions(), 0)
  await timed(dev, '/audit?account=security-analyst', '#trail-rows', ['GET /audit'])
  assert.equal(await dev.page.locator('input[name=account]').count(), 0)
  const rows = await dev.page.locator('table.trail tbody tr').count()
  const owners = await dev.page.locator('table.trail tbody td:nth-child(3) .ref').allInnerTexts()
  assert.ok(rows >= 1 && owners.length === rows && owners.every(name => name === 'developer'), 'developer rows: ' + owners)

  await dev.page.getByLabel('Count matching events').check()
  const counted = dev.page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/audit')
  await dev.page.getByRole('button', { name: 'Apply filters' }).click()
  const response = await counted
  assert.equal(new URL(response.url()).search, '?count=true')
  assert.ok((await response.json()).count >= rows)

  await page.emulateMedia({ colorScheme: 'dark' })
  await page.setViewportSize({ width: 390, height: 844 })
  for (const [path, selector, name] of [['/exceptions?state=', '#queue-items > *', 'queue-mobile-dark'], ['/audit', '#trail-rows', 'audit-mobile-dark']]) {
    await page.goto(path)
    await page.locator(selector).first().waitFor()
    await fits(page)
    await shot(page, name)
  }
  await page.emulateMedia({ colorScheme: 'light' })
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto(`/exceptions?state=requested&id=${ids.self}`)
  await trace.waitFor()
  await fits(page)
  await dev.page.goto('/audit')
  await dev.page.locator('#trail-rows').waitFor()
  await Promise.all([idle(an.calls), idle(dev.calls)])
  assert.deepEqual(an.errors, [])
  assert.deepEqual(dev.errors, [])
  await adminCall('DELETE', '/rules/' + rule.id)
  console.log('Exception queue, decisions, self-decision gating, audit paging and role limits passed. No console or CSP errors.')
})
