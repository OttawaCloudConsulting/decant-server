// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { browserRun, session, dex, idle, password, shot, origin } from './ui-lib.mjs'

const gateway = new URL(process.env.E2E_GATEWAY_URL || assert.fail('set E2E_GATEWAY_URL to the gateway_url that decant serves'))
const prefix = gateway.pathname.replace(/\/+$/, '') + '/'
const base = gateway.origin + prefix
const lockfile = name => fileURLToPath(new URL('./lockfiles/' + name, import.meta.url))

async function open(page, calls, name, ready) {
  calls.length = 0
  await page.locator('#navigation').getByRole('link', { name, exact: true }).click()
  await page.locator(ready).first().waitFor()
}

async function timed(page, path, selector) {
  const times = []
  for (let i = 0; i < 5; ++i) {
    await page.goto(path)
    await page.locator(selector).first().waitFor()
    times.push(await page.evaluate(() => performance.now()))
  }
  times.sort((a, b) => a - b)
  console.log(path, 'render times in ms', times)
  assert.ok(times[2] < 1000)
}

async function check(page, format, file, repositories) {
  await page.getByLabel('Format').selectOption(format)
  for (const [label, option] of Object.entries(repositories)) await page.getByLabel(label).selectOption(option)
  await page.getByLabel('File', { exact: true }).setInputFiles(file)
  await page.getByRole('button', { name: 'Check file' }).click()
  await page.locator('#check-status').getByText('Checked ' + basename(file) + '.').waitFor()
}

await browserRun(async browser => {
  const dev = await session(browser)
  const { page, calls } = dev
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin })
  await page.goto('/')
  await password(page, 'developer')

  await open(page, calls, 'Personal tokens', '#token-create')
  assert.deepEqual(calls.slice().sort(), ['GET /me/tokens', 'GET /repositories'])
  const snippet = eco => page.locator(`[data-ecosystem="${eco}"] pre`).first().innerText()
  const npmrc = await snippet('npm')
  assert.ok(npmrc.includes('registry=' + base + 'npm-public/'))
  assert.ok(npmrc.includes('//' + gateway.host + prefix + 'npm-public/:_authToken=${DECANT_TOKEN}'))
  const pip = await snippet('pypi')
  assert.ok(pip.includes('PIP_INDEX_URL="' + gateway.protocol + '//__token__:${DECANT_TOKEN}@' + gateway.host + prefix + 'pypi-public/simple/"'))
  const maven = await snippet('maven')
  assert.ok(maven.includes('<url>' + base + 'maven-central/</url>'))
  assert.ok(maven.includes('<password>${env.DECANT_TOKEN}</password>'))
  assert.ok(maven.includes('<aether.transport.http.preemptiveAuth>true</aether.transport.http.preemptiveAuth>'))
  const nuget = await snippet('nuget')
  assert.ok(nuget.includes('value="' + base + 'nuget-public/v3/index.json"'))
  assert.ok(nuget.includes('<add key="ClearTextPassword" value="%DECANT_TOKEN%" />'))
  console.log('npm, pip, Maven and NuGet snippets name', gateway.host, 'and read DECANT_TOKEN')

  calls.length = 0
  const created = page.waitForResponse(r => r.url() === origin + '/api/v1/me/tokens' && r.request().method() === 'POST')
  await page.getByRole('button', { name: 'Create token' }).click()
  const { id } = await (await created).json()
  await page.locator('#secret-panel').waitFor()
  assert.deepEqual(calls, ['POST /me/tokens'])
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'secret-panel')
  await page.locator('[data-copy="secret"]').click()
  await page.getByText('Copied to the clipboard.').waitFor()
  const secret = await page.evaluate(() => navigator.clipboard.readText())
  assert.ok(secret === await page.locator('#secret').inputValue(), 'clipboard does not match the issued token')
  assert.ok(secret.startsWith('decant_'))
  assert.equal(await page.locator('pre').filter({ hasText: secret }).count(), 0)
  await page.locator(`[data-revoke="${id}"]`).waitFor()
  await page.getByRole('button', { name: 'I have stored it' }).click()
  assert.equal(await page.locator('#secret').count(), 0)
  await shot(page, 'tokens')

  const project = mkdtempSync(join(process.env.E2E_DIR, 'npm-'))
  writeFileSync(join(project, '.npmrc'), npmrc, { mode: 0o600 })
  writeFileSync(join(project, 'package.json'), JSON.stringify({ name: 'decant-ui-dev-views', version: '1.0.0', private: true }))
  execFileSync('npm', ['install', '--no-audit', '--no-fund', '--ignore-scripts', '--userconfig', join(project, '.npmrc'),
    '--cache', join(project, 'cache'), 'is-number@7.0.0'], { cwd: project, env: { ...process.env, DECANT_TOKEN: secret }, stdio: ['ignore', 'ignore', 'inherit'] })
  console.log('npm installed is-number 7.0.0 with the .npmrc snippet and the copied token')

  await open(page, calls, 'Pulled packages', '#showing')
  assert.deepEqual(calls, ['GET /pulled'])
  const pulledRow = page.locator('#rows tbody tr').filter({ hasText: 'is-number' }).first()
  assert.match(await pulledRow.innerText(), /7\.0\.0/)
  calls.length = 0
  await page.locator('#filter-package').fill('is-num')
  await page.getByRole('option', { name: 'is-number', exact: true }).click()
  assert.match(await page.locator('#showing').innerText(), /^Showing 1–1 of 1 version$/)
  const level = await pulledRow.locator('td').nth(1).innerText()
  await page.getByRole('checkbox', { name: level, exact: true }).check()
  await pulledRow.waitFor()
  const refreshed = page.waitForResponse(r => r.url() === origin + '/api/v1/pulled')
  await page.getByRole('button', { name: 'Refresh' }).click()
  await refreshed
  await page.locator('#refresh:enabled').waitFor()
  await page.waitForFunction(() => document.activeElement?.id === 'refresh')
  assert.equal(await page.locator('#filter-package').inputValue(), 'is-number')
  assert.deepEqual(calls, ['GET /pulled'])
  await shot(page, 'pulled-developer')

  await open(page, calls, 'Check a file', '#check-file')
  assert.deepEqual(calls, ['GET /repositories'])
  calls.length = 0
  await check(page, 'package-lock', lockfile('left-pad/package-lock.json'), { 'npm repository': { value: 'npm-public' } })
  assert.match(await page.locator('#rows tbody tr').filter({ hasText: 'left-pad' }).innerText(), /1\.3\.0[\s\S]*malware/i)
  await check(page, 'requirements', lockfile('pip-requests/requirements.txt'), { 'PyPI repository': { value: 'pypi-public' } })
  assert.match(await page.locator('#showing').innerText(), /of 5 versions$/)
  for (const name of ['certifi', 'charset-normalizer', 'idna', 'requests', 'urllib3']) {
    await page.locator('#rows tbody th').getByText(name, { exact: true }).waitFor()
  }
  await shot(page, 'check')
  await check(page, 'requirements', lockfile('pip-requests/requirements.txt'), { 'PyPI repository': { label: 'Skip PyPI entries' } })
  await page.locator('#report details summary').click()
  assert.match(await page.locator('#report details').innerText(), /5 entries skipped[\s\S]*no repository= names a pypi repository/)
  assert.deepEqual(calls, ['POST /check', 'POST /check', 'POST /check'])

  await open(page, calls, 'Personal tokens', '#token-create')
  calls.length = 0
  await page.locator(`[data-revoke="${id}"]`).click()
  await page.locator(`[data-revoke-confirm="${id}"]`).press('Enter')
  await page.getByText('Revoked token ' + id + '.').waitFor()
  assert.deepEqual(calls, ['DELETE /tokens/' + id])
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'token-list-title')
  const refused = await fetch(base + 'npm-public/is-number', { headers: { Authorization: 'Bearer ' + secret } })
  assert.equal(refused.status, 401)
  assert.deepEqual(dev.errors, [])
  await page.context().close()
  console.log('Developer tokens, snippets, pulled packages and lockfile checks passed.')

  const viewer = await session(browser)
  await viewer.page.goto('/')
  await password(viewer.page, 'viewer')
  assert.doesNotMatch(await viewer.page.locator('#navigation').innerText(), /Pulled packages|Check a file|Personal tokens/)
  for (const [path, title] of [['/pulled', 'Pulled packages'], ['/check', 'Check a file'], ['/tokens', 'Personal tokens']]) {
    viewer.calls.length = 0
    await viewer.page.goto(path)
    await viewer.page.getByText('Your roles do not allow ' + title).waitFor()
    assert.deepEqual(viewer.calls, ['GET /me'])
    assert.equal(await viewer.page.locator('table, #token-create, #check-file, #refresh').count(), 0)
  }
  assert.deepEqual(viewer.errors, [])
  await viewer.page.context().close()
  console.log('A Viewer sees no developer views and gets access-denied pages with no data calls.')

  const big = await session(browser)
  await big.page.goto('/')
  await dex(big.page, 'dex1', 'dev000')
  await timed(big.page, '/pulled', '#rows tbody tr')
  big.calls.length = 0
  const showing = big.page.locator('#showing')
  const total = Number((await showing.innerText()).match(/of ([\d,]+) versions$/)[1].replaceAll(',', ''))
  assert.ok(total > 100)
  await big.page.locator('[data-page="next"]').focus()
  await big.page.keyboard.press('Enter')
  assert.match(await showing.innerText(), /^Showing 101–200 of /)
  assert.equal(await big.page.evaluate(() => document.activeElement?.getAttribute('data-page')), 'next')
  const critical = await big.page.locator('[data-severity="critical"] .count').innerText()
  await big.page.locator('[data-severity="critical"] button').click()
  assert.match(await showing.innerText(), critical === '0' ? /^No versions match/ : new RegExp(' of ' + critical + ' (matching )?versions$'))
  await big.page.getByRole('checkbox', { name: 'high', exact: true }).check()
  await big.page.getByRole('button', { name: 'Filter by Severity' }).click()
  const levels = big.page.locator('#options-Severity')
  for (const name of ['critical', 'high']) {
    const box = levels.getByRole('checkbox', { name, exact: true })
    assert.ok(await box.isChecked())
    await box.uncheck()
  }
  await big.page.keyboard.press('Escape')
  for (const direction of ['ascending', 'descending']) {
    await big.page.getByRole('button', { name: 'Served', exact: true }).click()
    assert.equal(await big.page.locator('th[aria-sort]').getAttribute('aria-sort'), direction)
    const counts = (await big.page.locator('tbody .number').allTextContents()).map(s => Number(s.replaceAll(',', '')))
    assert.deepEqual(counts, counts.toSorted((a, b) => direction === 'ascending' ? a - b : b - a))
  }
  assert.deepEqual(big.calls, [])
  console.log('Pulled shows', total, 'versions for dex1:dev000, paged and filtered with no API calls')
  await shot(big.page, 'pulled')
  await big.page.getByRole('button', { name: 'Dark mode' }).click()
  await big.page.setViewportSize({ width: 390, height: 840 })
  assert.ok(await big.page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await shot(big.page, 'pulled-mobile-dark')
  await idle(big.calls)
  assert.deepEqual(big.errors, [])
  console.log('Developer views passed. No unexpected console or CSP errors.')
})
