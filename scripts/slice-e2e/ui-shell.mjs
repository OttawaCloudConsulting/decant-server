// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { browserRun, session, dex, idle, password, shot } from './ui-lib.mjs'

await browserRun(async browser => {
  const { page, calls, errors } = await session(browser, ['404 /requests/req-demo'])
  const timings = []
  for (let i = 0; i < 5; ++i) {
    calls.length = 0
    await page.goto('/')
    await page.getByRole('heading', { name: 'Sign in to Decant' }).waitFor()
    timings.push(await page.evaluate(() => performance.now()))
    assert.deepEqual(calls.slice().sort(), ['GET /health', 'GET /me', 'GET /sign-in-options'])
  }
  timings.sort((a, b) => a - b)
  console.log('Sign-in page in ms', timings)
  assert.ok(timings[2] < 1000)
  assert.match(await page.locator('.feeds').innerText(), /npm.*complete.*ago/is)
  assert.equal(await page.locator('.resources a').count(), 8)
  assert.doesNotMatch(await page.locator('body').innerText(), /lodash|semver|CVE-\d|GHSA-/)
  await shot(page, 'sign-in')
  await page.getByRole('button', { name: 'Dark mode' }).click()
  await page.setViewportSize({ width: 390, height: 840 })
  await shot(page, 'sign-in-mobile-dark')
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth))
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.goto('/requests/req-demo')
  await page.waitForURL('**/sign-in?next=%2Frequests%2Freq-demo')
  assert.equal(await page.locator('[data-theme-toggle]').getAttribute('aria-pressed'), 'true')
  await dex(page, 'dex1', 'dev000')
  assert.equal(new URL(page.url()).pathname, '/requests/req-demo')
  const nav = page.locator('#navigation')
  assert.match(await nav.innerText(), /Request lookup/)
  assert.doesNotMatch(await nav.innerText(), /Exception queue|Rules|Settings/)
  await shot(page, 'requests')
  calls.length = 0
  await page.goto('/requests')
  await nav.waitFor()
  assert.deepEqual(calls, ['GET /me'])
  await page.locator('#jump input').fill('req-demo')
  await page.locator('#jump input').press('Enter')
  await page.waitForURL('**/requests/req-demo')
  await page.locator('#sign-out').click()
  await page.waitForURL('**/sign-in')
  assert.equal((await page.request.get('/api/v1/me')).status(), 401)
  await password(page, 'viewer')
  assert.equal(await nav.innerText(), 'Home\nDashboards')
  await nav.getByText('Dashboards').click()
  await page.locator('#dashboard[data-state="ready"]').waitFor()
  const entries = Array.from({ length: 10 }, (_, i) => ({
    cveID: 'CVE-2026-100' + i, vendorProject: 'Example', product: 'Tool',
    vulnerabilityName: 'Example Tool Input Validation Vulnerability', dateAdded: '2026-12-10',
  }))
  await page.route('**/api/v1/dashboards/osv', route => route.fulfill({
    json: { entries: entries.map((_, i) => ({ id: 'GHSA-demo-' + i, ecosystem: 'npm', package: 'tool-' + i,
      packages: 1, summary: 'Example advisory', modified: '2026-12-10T00:00:00Z' })) },
  }))
  await page.route('**/api/v1/dashboards/kev', route => route.fulfill({
    json: { entries, weekly: 10, checked: '2026-12-10T12:00:00Z', stale: false },
  }))
  await page.locator('.brand').click()
  await page.locator('#home[aria-busy="false"]').waitFor()
  assert.equal(new URL(page.url()).pathname, '/')
  assert.equal(await page.locator('#osv-list li:visible').count(), 5)
  assert.equal(await page.locator('#cisa-list li:visible').count(), 5)
  assert.equal(await page.locator('#watchlist li a').first().getAttribute('href'), 'https://osv.dev/vulnerability/GHSA-demo-0')
  await page.setViewportSize({ width: 390, height: 840 })
  const packages = page.locator('#osv-list li:visible a')
  assert.equal(await packages.count(), 2)
  await page.locator('#osv-list summary').click()
  assert.equal(await packages.count(), 10)
  const links = page.locator('#cisa-list li:visible a')
  assert.equal(await links.count(), 2)
  assert.equal(await links.first().getAttribute('href'), 'https://nvd.nist.gov/vuln/detail/CVE-2026-1000')
  assert.equal(await page.locator('#check-pulls').count(), 0)
  await page.locator('#cisa-list summary').click()
  assert.equal(await links.count(), 10)
  await page.locator('#cisa-list summary').click()
  for (const chart of await page.locator('#home .dash-chart').all()) {
    assert.ok(await chart.evaluate(el => el.querySelector('.dash-y').offsetHeight === el.querySelector('svg').getBoundingClientRect().height))
  }
  await page.setViewportSize({ width: 1440, height: 900 })
  await page.locator('#sign-out').click()
  await page.waitForURL('**/sign-in')
  await page.goto('/api/v1/auth/dex1/callback')
  await page.getByRole('alert').waitFor()
  assert.match(await page.getByRole('alert').innerText(), /sign-in link/i)
  await idle(calls)
  assert.deepEqual(errors, [])
  console.log('Password, OIDC, roles and redirects passed. No unexpected console or CSP errors.')
})
