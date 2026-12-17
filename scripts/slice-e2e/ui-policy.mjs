// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { browserRun, session, idle, password, shot, origin } from './ui-lib.mjs'

const repository = 'npm-public'
const gateway = 'http://' + process.env.E2E_GW
const token = readFileSync(join(process.env.E2E_DIR, 'admin-token'), 'utf8').trim()
const marker = 'ui-policy ' + Date.now()

async function call(method, path, body) {
  const res = await fetch(origin + '/api/v1' + path, {
    method, headers: { Authorization: 'Bearer ' + token }, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  const text = await res.text()
  return { status: res.status, etag: res.headers.get('etag'), body: res.headers.get('content-type')?.includes('json') ? JSON.parse(text) : text }
}

async function pull(secret) {
  const res = await fetch(gateway + '/' + repository + '/ms/-/ms-2.1.3.tgz', { headers: { Authorization: 'Bearer ' + secret } })
  await res.arrayBuffer()
  return res.status
}

async function callsOnOpen(s, path, selector) {
  s.calls.length = 0
  await s.page.goto(path)
  await s.page.locator(selector).waitFor()
  return s.calls.filter(c => c !== 'GET /me').sort()
}

async function timed(page, path, selector) {
  const times = []
  for (let i = 0; i < 5; ++i) {
    await page.goto(path)
    await page.locator(selector).waitFor()
    times.push(await page.evaluate(() => performance.now()))
  }
  times.sort((a, b) => a - b)
  console.log(path, 'first render in ms', times.map(t => t.toFixed(1)).join(' '))
  assert.ok(times[2] < 1000)
}

async function propose(page, { name, version, scope = 'everyone', scopeId, action, reason }) {
  const form = page.locator('#rule-form')
  await form.locator('[name=ecosystem]').selectOption('npm')
  await form.locator('[name=name_kind]').selectOption('exact')
  await form.locator('[name=name]').fill(name)
  await form.locator('[name=versions]').selectOption(version ? 'exact' : 'all')
  await form.locator('[name=exact]').fill(version ?? '')
  await form.locator('[name=scope]').selectOption(scope)
  await form.locator('[name=scope_id]').fill(scopeId ?? '')
  await form.locator('[name=action]').selectOption(action)
  await form.locator('[name=reason]').fill(reason)
}

async function dryRun(s) {
  s.calls.length = 0
  await s.page.locator('#rule-form').getByRole('button', { name: 'Dry-run' }).click()
  await s.page.locator('#dry-run .dry-run, #dry-run > [role=alert]').first().waitFor()
  assert.deepEqual(s.calls, ['POST /rules/dry-run'])
  return s.page.locator('#dry-run')
}

async function commit(s, status) {
  s.calls.length = 0
  await s.page.locator('#commit').click()
  await s.page.locator('#rule-status').getByText(status).waitFor()
  assert.equal(s.calls.length, 1)
  return s.calls[0]
}

async function alerted(locator, pattern) {
  await locator.waitFor()
  assert.match(await locator.innerText(), pattern)
}

async function save(s, want) {
  s.calls.length = 0
  const answer = s.page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/settings' && r.request().method() === 'PUT')
  await s.page.locator('#save-settings').click()
  assert.equal((await answer).status(), want)
  assert.deepEqual(s.calls, ['PUT /settings'])
}

const row = (page, label) => page.locator('#rule-list tr', { hasText: marker + ' ' + label })
const locked = { target: { ecosystem: 'npm', name: { kind: 'exact', value: 'ui-policy-locked' }, versions: { all: true } },
  scope: { kind: 'everyone' }, action: 'block_hard', reason: marker + ' locked' }
const ms = { name: 'ms', version: '2.1.3', scope: 'consumer', scopeId: 'developer', action: 'block', reason: marker + ' ms' }
const msRule = { target: { ecosystem: 'npm', name: { kind: 'exact', value: 'ms' }, versions: { exact: ['2.1.3'] } },
  scope: { kind: 'consumer', id: 'developer' }, action: 'block', reason: ms.reason }

await browserRun(async browser => {
  const dev = await session(browser)
  await dev.page.goto('/')
  await password(dev.page, 'developer')
  const issued = await dev.page.request.post('/api/v1/me/tokens', { data: { purpose: 'pull', repositories: [repository] } })
  assert.equal(issued.status(), 201)
  const { secret } = await issued.json()
  assert.equal(await pull(secret), 200)
  assert.deepEqual(dev.errors, [])
  await dev.page.context().close()
  const hard = await call('POST', '/rules', locked)
  assert.equal(hard.status, 201)

  const an1 = await session(browser)
  await an1.page.goto('/rules')
  await password(an1.page, 'security-analyst')
  assert.deepEqual(await callsOnOpen(an1, '/rules', '#rule-list'), ['GET /repositories', 'GET /rules'])
  assert.equal(await an1.page.getByRole('button', { name: /\b(Add|Delete|Save)\b/ }).count(), 0)
  assert.ok(await row(an1.page, 'locked').getByRole('button', { name: 'Dry-run removal' }).isEnabled())
  await propose(an1.page, ms)
  const preview = await dryRun(an1)
  assert.match(await preview.locator('.changes').innerText(), /developer[\s\S]*npm-public[\s\S]*2\.1\.3[\s\S]*allow[\s\S]*block/)
  assert.equal(await an1.page.locator('#commit').count(), 0)
  const predicted = await (await an1.page.request.post('/api/v1/rules/dry-run', { data: { add: msRule } })).json()
  assert.deepEqual(predicted.changes.map(c => [c.consumer.id, c.version, c.before.effect, c.after.effect]), [['developer', '2.1.3', 'allow', 'block']])
  const effects = await preview.locator('.effects tbody tr').allInnerTexts()
  assert.deepEqual(effects.slice(0, -1).map(r => r.trim().split(/\s+/).join(' ')), predicted.changed.map(c => `${c.before} ${c.after} ${c.versions}`))
  await shot(an1.page, 'policy-analyst-dry-run')
  assert.deepEqual(await callsOnOpen(an1, '/settings', '#settings-form'), ['GET /repositories', 'GET /settings'])
  assert.equal(await an1.page.locator('#settings-form fieldset:not([disabled])').count(), 0)
  assert.equal(await an1.page.getByRole('button', { name: /\b(Add|Delete|Save)\b/ }).count(), 0)
  await shot(an1.page, 'policy-analyst-settings')
  await timed(an1.page, '/rules', '#rule-list')
  await timed(an1.page, '/settings', '#settings-form')

  const pa1 = await session(browser, ['403 /rules', '403 /settings', '409 /settings'])
  const ifMatch = []
  pa1.page.on('request', r => {
    if (r.method() === 'PUT' && new URL(r.url()).pathname === '/api/v1/settings') ifMatch.push(r.headers()['if-match'])
  })
  await pa1.page.goto('/rules')
  await password(pa1.page, 'policy-admin')
  await pa1.page.locator('#rule-list').waitFor()
  assert.ok(await row(pa1.page, 'locked').getByRole('button', { name: 'Dry-run removal' }).isEnabled())
  assert.equal(await row(pa1.page, 'locked').getByRole('button', { name: 'Delete…' }).count(), 0)
  await propose(pa1.page, ms)
  await dryRun(pa1)
  assert.equal(await commit(pa1, 'Rule added.'), 'POST /rules')
  assert.equal(await row(pa1.page, 'ms').count(), 1)
  assert.equal(await pull(secret), 403)
  await row(pa1.page, 'ms').getByRole('button', { name: 'Delete…' }).click()
  const removal = await dryRun(pa1)
  assert.match(await removal.locator('.changes').innerText(), /developer[\s\S]*2\.1\.3[\s\S]*block[\s\S]*allow/)
  assert.match(await commit(pa1, 'Rule deleted.'), /^DELETE \/rules\/[0-9a-f-]+$/)
  assert.equal(await row(pa1.page, 'ms').count(), 0)
  assert.equal(await pull(secret), 200)
  await propose(pa1.page, { name: 'ui-policy-forced', action: 'block_hard', reason: marker + ' forced' })
  await dryRun(pa1)
  assert.ok(await pa1.page.locator('#commit').isDisabled())
  await pa1.page.locator('#commit').evaluate(b => b.removeAttribute('disabled'))
  await pa1.page.locator('#commit').click()
  await alerted(pa1.page.locator('#commit-status [role=alert]'), /only an administrator adds a block_hard rule/)
  await shot(pa1.page, 'policy-admin-rules')

  const before = await call('GET', '/settings')
  const original = before.body.thresholds[''].block_at ?? ''
  const changed = original === 'critical' ? 'high' : 'critical'
  const generation = Number(before.etag.slice(1, -1))
  assert.deepEqual(await callsOnOpen(pa1, '/settings', '#settings-form'), ['GET /repositories', 'GET /settings'])
  assert.deepEqual(await pa1.page.locator('#settings-form fieldset:not([disabled])').evaluateAll(f => f.map(e => e.id)), ['thresholds'])
  const block = pa1.page.locator('#settings-form [name="block-0"]')
  await block.selectOption(changed)
  await pa1.page.route('**/api/v1/settings', async route => {
    const response = await route.fetch()
    assert.ok(await pa1.page.locator('[data-reload]').isDisabled())
    assert.ok(await pa1.page.locator('#save-settings').isDisabled())
    await route.fulfill({ response })
  }, { times: 1 })
  await save(pa1, 200)
  await pa1.page.locator('#settings-status').getByText('Settings saved.').waitFor()
  assert.equal((await call('GET', '/settings')).body.thresholds[''].block_at, changed)
  await block.selectOption(original)
  await save(pa1, 200)
  const restored = await call('GET', '/settings')
  assert.deepEqual(restored.body, before.body)
  assert.deepEqual(ifMatch, [`"${generation}"`, `"${generation + 1}"`])
  assert.equal(restored.etag, `"${generation + 2}"`)

  const temp = await call('POST', '/rules', { ...locked, action: 'block', reason: marker + ' concurrent' })
  assert.equal(temp.status, 201)
  assert.equal((await call('DELETE', '/rules/' + temp.body.id)).status, 204)
  await block.selectOption(changed)
  await save(pa1, 409)
  await alerted(pa1.page.locator('#settings-status [role=alert]'), /changed after you loaded these settings/)
  await shot(pa1.page, 'policy-admin-conflict')
  pa1.calls.length = 0
  await pa1.page.getByRole('button', { name: 'Reload settings' }).click()
  await pa1.page.locator('#settings-status').getByText('Settings reloaded.').waitFor()
  assert.deepEqual(pa1.calls, ['GET /settings'])
  await block.selectOption(changed)
  await save(pa1, 200)
  await block.selectOption(original)
  await save(pa1, 200)
  assert.deepEqual((await call('GET', '/settings')).body, before.body)
  await pa1.page.locator('#report-only').evaluate(f => f.removeAttribute('disabled'))
  await pa1.page.locator('#report-only label', { hasText: repository }).locator('input').check()
  await save(pa1, 403)
  await alerted(pa1.page.locator('#settings-status [role=alert]'), /only an administrator changes settings other than thresholds/)
  assert.deepEqual((await call('GET', '/settings')).body, before.body)

  const root = await session(browser)
  await root.page.goto('/rules')
  await password(root.page, 'admin')
  await root.page.locator('#rule-list').waitFor()
  assert.ok(await row(root.page, 'locked').getByRole('button', { name: 'Delete…' }).isEnabled())
  await propose(root.page, { name: 'ui-policy-root', action: 'block_hard', reason: marker + ' root' })
  await dryRun(root)
  assert.ok(await root.page.locator('#commit').isEnabled())
  assert.equal(await commit(root, 'Rule added.'), 'POST /rules')
  await row(root.page, 'root').getByRole('button', { name: 'Delete…' }).click()
  await dryRun(root)
  assert.match(await commit(root, 'Rule deleted.'), /^DELETE \/rules\//)
  assert.equal(await row(root.page, 'root').count(), 0)
  assert.deepEqual(await callsOnOpen(root, '/settings', '#settings-form'), ['GET /repositories', 'GET /settings'])
  assert.equal(await root.page.locator('#settings-form fieldset[disabled]').count(), 0)
  const reportOnly = root.page.locator('#report-only label', { hasText: repository }).locator('input')
  await reportOnly.check()
  await save(root, 200)
  assert.equal((await call('GET', '/settings')).body.report_only[repository], true)
  await shot(root.page, 'policy-root-settings')
  await reportOnly.uncheck()
  await save(root, 200)
  assert.equal((await call('GET', '/settings')).body.report_only[repository], false)

  assert.equal((await call('DELETE', '/rules/' + hard.body.id)).status, 204)
  await an1.page.goto('/rules')
  await an1.page.locator('#rule-list').waitFor()
  await Promise.all([idle(an1.calls), idle(root.calls)])
  for (const s of [an1, pa1, root]) assert.deepEqual(s.errors, [])
  console.log('Rule editor, dry-run, settings with If-Match and the role locks passed.')
})
