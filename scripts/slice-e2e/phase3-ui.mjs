// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { statSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { browserRun, session, password, dex, origin } from './ui-lib.mjs'

const [scenario, client, name, version, id] = process.argv.slice(2)
const login = async (browser, role, path, expected = []) => {
  const run = await session(browser, expected)
  await run.page.goto(path)
  if (role === 'alice') await dex(run.page, 'dex1', role)
  else if (role === 'bob') await dex(run.page, 'dex2', role)
  else await password(run.page, role)
  return run
}

async function post(page, path, button, status) {
  const response = page.waitForResponse(r => r.url() === origin + '/api/v1' + path && r.request().method() === 'POST')
  await page.getByRole('button', { name: button, exact: true }).click()
  const result = await response
  assert.equal(result.status(), status)
  return result.json()
}

async function decision(browser) {
  const alice = await login(browser, 'alice', client === 'npm' ? '/requests/' + id : '/requests')
  const { page } = alice
  if (client === 'pip') {
    await page.locator('#jump input').fill(id)
    await page.locator('#jump input').press('Enter')
  } else if (client !== 'npm') {
    await page.locator('#search select').selectOption(client === 'mvn' ? 'maven' : 'nuget')
    await page.locator('#search input').fill(name)
    await page.getByRole('button', { name: 'Find refusals' }).click()
    await page.locator('#results a').first().click()
  }
  if (id) await page.waitForURL(origin + '/requests/' + id)
  await page.locator('#exception').waitFor()
  if (await page.locator('#version').count()) {
    const option = page.locator('#version option').filter({ hasText: version }).first()
    await page.locator('#version').selectOption(await option.getAttribute('value'))
  }
  await page.locator('#detail').getByText('phase 3', { exact: true }).waitFor()
  const reason = [scenario, client, name, version].join(' ')
  await page.getByLabel('Reason').fill(reason)
  await page.getByLabel('Duration').fill('1')
  await page.getByLabel('Unit').selectOption(scenario === 'approve' ? 'minutes' : 'hours')
  const asked = await post(page, '/exceptions', 'Request exception', 201)
  assert.equal(asked.requester, 'dex1:alice')
  assert.deepEqual(asked.versions, [version])
  assert.equal(asked.expires_in, scenario === 'approve' ? '1m0s' : '1h0m0s')
  const bob = await login(browser, 'bob', '/exceptions')
  await bob.page.locator('.queue-list a', { hasText: reason }).click()
  await bob.page.locator('#trace-body .matched').first().waitFor()
  const route = '/exceptions/' + asked.id
  const approval = await post(bob.page, route + '/approve', 'Approve', 200)
  assert.equal(approval.decided_by, 'dex2:bob')
  assert.equal(approval.state, 'approved')
  if (scenario === 'approve') {
    writeFileSync(join(process.env.E2E_DIR, 'last-expiry'), approval.expires_at)
  } else {
    const result = await post(bob.page, route + '/revoke', 'Revoke', 200)
    assert.equal(result.state, 'revoked')
  }
  assert.deepEqual([...alice.errors, ...bob.errors], [])
  console.log(client, name, version, scenario, 'passed')
}

async function malware(browser) {
  const { page, errors } = await login(browser, 'alice', '/requests', ['400 /exceptions'])
  await page.getByText('Look up a package version').click()
  await page.getByLabel('Repository').selectOption('npm-public')
  await page.getByLabel('Package name').fill('left-pad')
  await page.getByLabel('Version', { exact: true }).fill('1.3.0')
  await page.getByText('Explain decision').click()
  await page.getByLabel('Reason').fill('Check the malware guard')
  await post(page, '/exceptions', 'Request exception', 400)
  await page.locator('#exception [role=alert]', { hasText: /malware/i }).waitFor()
  assert.deepEqual(errors, [])
}

async function developer(browser) {
  const { page, errors } = await login(browser, 'alice', '/pulled')
  await page.locator('#rows tbody tr').first().waitFor()
  assert.equal(await page.locator('.chart [data-severity]').count(), 6)
  for (const pkg of ['is-number', 'six', 'com.google.code.gson:gson', 'bytesize']) {
    await page.locator('#filter-package').fill(pkg)
    await page.locator('#rows tr').filter({ hasText: pkg }).first().waitFor()
  }
  await page.goto('/check')
  for (const [format, file] of [
    ['package-lock', 'scripts/slice-e2e/lockfiles/left-pad/package-lock.json'],
    ['requirements', 'scripts/slice-e2e/lockfiles/pip-requests/requirements.txt'],
    ['cyclonedx', 'internal/lockfile/testdata/ci-load.syft.cdx.json'],
  ]) {
    await page.getByLabel('Format').selectOption(format)
    await page.getByLabel('File', { exact: true }).setInputFiles(file)
    const response = page.waitForResponse(r => r.url().startsWith(origin + '/api/v1/check?'))
    await page.getByRole('button', { name: 'Check file' }).click()
    const res = await response
    assert.equal(res.status(), 200)
    const headers = await res.request().allHeaders()
    assert.equal(Number(headers['content-length']), statSync(file).size)
    assert.doesNotMatch(headers['content-type'] ?? '', /multipart/)
    await page.locator('#check-status').getByText('Checked ' + basename(file) + '.').waitFor()
    const summary = await page.locator('#report #showing').innerText()
    assert.match(summary, /^Showing 1–/)
    console.log(format, summary)
  }
  await page.goto('/tokens')
  for (const eco of ['npm', 'pypi', 'maven', 'nuget']) {
    const text = await page.locator('[data-ecosystem="' + eco + '"] pre').first().innerText()
    assert.ok(text.includes(new URL(process.env.E2E_GATEWAY_URL).host))
    assert.ok(text.includes('DECANT_TOKEN'))
  }
  const issued = await post(page, '/me/tokens', 'Create token', 201)
  assert.equal(issued.purpose, 'pull')
  assert.ok(issued.secret && issued.secret === await page.locator('#secret').inputValue())
  await page.getByRole('button', { name: 'I have stored it' }).click()
  await page.locator('[data-revoke="' + issued.id + '"]').click()
  await page.locator('[data-revoke-confirm="' + issued.id + '"]').click()
  await page.getByText('Revoked token ' + issued.id + '.').waitFor()
  const revoked = await fetch(process.env.E2E_GATEWAY_URL + '/npm-public/is-number',
    { headers: { Authorization: 'Bearer ' + issued.secret } })
  assert.equal(revoked.status, 401)
  assert.deepEqual(errors, [])
}

async function hostile(browser) {
  const { page, errors } = await login(browser, 'alice', '/requests')
  const packageName = 'lodash<img src=x onerror=alert(1)>'
  const summary = 'Advisory "><svg onload=alert(1)>'
  const rule = 'Rule <script>window.__xss=1</script>'
  const reason = 'Request <img src=x onerror=alert(1)>'
  page.on('dialog', dialog => { errors.push('dialog'); void dialog.dismiss() })
  await page.route('**/api/v1/explain?*', async route => {
    const response = await route.fetch()
    const json = await response.json()
    const decision = json.decisions[0]
    assert.ok(decision.findings.length)
    json.package.name = packageName
    decision.findings[0].summary = summary
    decision.rule = 'test-rule'
    json.rules = { 'test-rule': rule }
    await route.fulfill({ response, json })
  })
  await page.getByText('Look up a package version').click()
  await page.getByLabel('Repository').selectOption('npm-public')
  await page.getByLabel('Package name').fill('lodash')
  await page.getByLabel('Version', { exact: true }).fill('4.17.20')
  await page.getByText('Explain decision').click()
  await page.locator('#exception').waitFor()
  const detail = await page.locator('#detail').innerText()
  for (const text of [packageName, summary, rule]) assert.ok(detail.includes(text))
  async function safe() {
    assert.equal(await page.locator('img, svg[onload], script:not([src])').count(), 0)
    assert.equal(await page.evaluate(() => window.__xss), undefined)
    assert.deepEqual(errors, [])
  }
  await safe()
  const response = await page.request.post('/api/v1/exceptions', { data: {
    repository: 'npm-public', package: 'lodash', versions: ['4.17.20'], reason, expires_in: '1h',
  } })
  assert.equal(response.status(), 201)
  await page.goto('/exceptions/mine')
  await page.getByText(reason, { exact: true }).waitFor()
  await safe()
  console.log('Untrusted package, advisory, rule and exception text passed')
}

async function reports(page) {
  await page.getByRole('link', { name: 'Next page' }).click()
  await page.getByRole('link', { name: 'First page' }).waitFor()
  await page.goto('/dashboards')
  for (const tab of ['blocks', 'fail-open', 'impact', 'exceptions']) {
    if (tab !== 'blocks') await page.locator('.dash-tabs a[href$="tab=' + tab + '"]').click()
    await page.locator('#dashboard[data-state="ready"][data-tab="' + tab + '"]').waitFor()
  }
}

async function preview(page, remove = false) {
  const form = page.locator('#rule-form')
  if (remove) {
    await page.locator('#rule-list tr', { hasText: 'Browser preview for Alice' }).getByRole('button', { name: 'Delete…' }).click()
  } else {
    await form.locator('[name=ecosystem]').selectOption('npm')
    await form.locator('[name=repository]').selectOption('npm-public')
    await form.locator('[name=name]').fill('ms')
    await form.locator('[name=versions]').selectOption('exact')
    await form.locator('[name=exact]').fill('2.1.3')
    await form.locator('[name=scope]').selectOption('consumer')
    await form.locator('[name=scope_id]').fill('dex1:alice')
    await form.locator('[name=reason]').fill('Browser preview for Alice')
  }
  const run = await post(page, '/rules/dry-run', 'Dry-run', 200)
  const effects = remove ? ['block', 'allow'] : ['allow', 'block']
  assert.deepEqual(run.changes.map(c => [c.consumer.id, c.version, c.before.effect, c.after.effect]),
    [['dex1:alice', '2.1.3', ...effects]])
  await page.locator('#dry-run .changes').getByText('dex1:alice', { exact: false }).first().waitFor()
}

async function policy(browser) {
  const bob = await login(browser, 'bob', '/audit?limit=5')
  await reports(bob.page)
  await bob.page.goto('/rules')
  await preview(bob.page)
  assert.equal(await bob.page.locator('#commit').count(), 0)
  const admin = await login(browser, 'policy-admin', '/rules')
  await preview(admin.page)
  const rule = await post(admin.page, '/rules', 'Add rule', 201)
  assert.ok(rule.id)
  await admin.page.getByText('Rule added.').waitFor()
  assert.deepEqual([...bob.errors, ...admin.errors], [])
}

async function removeRule(browser) {
  const { page, errors } = await login(browser, 'policy-admin', '/rules')
  await preview(page, true)
  await page.locator('#commit').click()
  await page.getByText('Rule deleted.').waitFor()
  assert.deepEqual(errors, [])
}

await browserRun(async browser => {
  switch (scenario) {
    case 'approve':
    case 'revoke': return decision(browser)
    case 'policy': return policy(browser)
    case 'delete': return removeRule(browser)
    case 'hostile': return hostile(browser)
    case 'developer': return developer(browser)
    case 'malware': return malware(browser)
    default: throw new Error('Unknown scenario ' + scenario)
  }
})
