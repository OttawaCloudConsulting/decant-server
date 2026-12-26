// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { browserRun, session, password, shot, origin } from './ui-lib.mjs'

// Run from ui-add-rule.sh, whose registry serves is-number 6.0.0 and 7.0.0.
const gateway = 'http://' + process.env.E2E_GW + '/npm-public/'
const token = readFileSync(join(process.env.E2E_DIR, 'admin-token'), 'utf8').trim()
const target = version => ({ ecosystem: 'npm', repository: 'npm-public', package: 'is-number', version })
const digest = 'sha256:' + 'a'.repeat(64)
const add = scope => scope.locator('[data-add-rule]')
const aim = async button => Object.fromEntries(new URL(await button.getAttribute('data-add-rule'), origin).searchParams)
const field = (page, name) => page.locator(`#rule-form [name=${name}]`)
const dryRunButton = page => page.locator('#rule-form').getByRole('button', { name: 'Dry-run' })

async function signIn(browser, name, path = '/', expected = []) {
  const s = await session(browser, expected)
  await s.page.goto(path)
  await password(s.page, name)
  return s
}

async function tokenOf(page) {
  const issued = await page.request.post('/api/v1/me/tokens', { data: { purpose: 'pull', repositories: ['npm-public'] } })
  assert.equal(issued.status(), 201)
  return (await issued.json()).secret
}

async function pull(secret, path) {
  const res = await fetch(gateway + path, { headers: { Authorization: 'Bearer ' + secret } })
  await res.arrayBuffer()
  return { status: res.status, request: '/requests/' + res.headers.get('x-request-id') }
}

// Local time, as the datetime-local control has it, about 30 days from now.
async function checkExpiry(page) {
  const value = await field(page, 'expires').inputValue()
  assert.match(value, /^\d{4}-\d\d-\d\dT\d\d:\d\d$/)
  const days = await page.evaluate(v => (new Date(v) - Date.now()) / 86400e3, value)
  assert.ok(days > 29.9 && days < 30.1, value)
}

async function filled(page, { ecosystem, repository, package: name, version }) {
  await page.locator('#rule-form').waitFor()
  assert.equal(new URL(page.url()).pathname, '/rules')
  const values = []
  for (const control of ['ecosystem', 'repository', 'name_kind', 'name', 'versions', 'exact', 'action']) {
    values.push(await field(page, control).inputValue())
  }
  assert.deepEqual(values, [ecosystem, repository, 'exact', name, 'exact', version, 'block'])
  await checkExpiry(page)
  assert.equal(await page.evaluate(() => document.activeElement?.id), 'rule-form')
  const [top, bottom, height] = await page.locator('#rule-form h2').evaluate(e => [e.getBoundingClientRect().top, e.getBoundingClientRect().bottom, innerHeight])
  assert.ok(top >= 0 && bottom <= height, `the form heading is at ${top} to ${bottom} of ${height}`)
  assert.ok(await dryRunButton(page).isEnabled())
  assert.equal(await page.locator('#draft-hint').innerText(), '')
}

async function blank(page) {
  assert.equal(page.url(), origin + '/rules')
  for (const [name, value] of [['ecosystem', ''], ['repository', ''], ['name', ''], ['versions', 'all'], ['exact', ''], ['expires', '']]) {
    assert.equal(await field(page, name).inputValue(), value, name)
  }
}

async function back(page, path, ready) {
  await page.goBack()
  await page.locator(ready).first().waitFor()
  assert.equal(new URL(page.url()).pathname, path)
}

async function fits(page, what) {
  const [wide, room] = await page.evaluate(() => [document.documentElement.scrollWidth, innerWidth])
  assert.ok(wide <= room, `${what} is ${wide}px wide in ${room}px`)
}

async function oneLine(button) {
  const lines = await button.evaluate(b => {
    const range = document.createRange()
    range.selectNodeContents(b)
    return new Set([...range.getClientRects()].map(r => r.top)).size
  })
  assert.equal(lines, 1)
}

async function checkLockfile(page, entries) {
  await page.locator('#check-file').waitFor()
  const packages = Object.fromEntries(entries.map(([name, version]) => ['node_modules/' + name, { version }]))
  await page.getByLabel('File', { exact: true }).setInputFiles({
    name: 'package-lock.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify({ lockfileVersion: 3, packages })),
  })
  await page.getByRole('button', { name: 'Check file' }).click()
  await page.locator('#check-status').getByText('Checked package-lock.json.').waitFor()
}

await browserRun(async browser => {
  // Add Rule on Pulled packages, by mouse and keyboard, through to a rule that blocks.
  const pa = await signIn(browser, 'policy-admin')
  const { page } = pa
  const secret = await tokenOf(page)
  for (const version of ['6.0.0', '7.0.0']) assert.equal((await pull(secret, `is-number/-/is-number-${version}.tgz`)).status, 200)
  await page.locator('#navigation a[href="/pulled"]').click()
  const row = version => page.locator('#rows tbody tr').filter({ hasText: version })
  await row('7.0.0').waitFor()
  assert.equal(await add(page).count(), 2)
  await shot(page, 'add-rule-pulled')
  for (const step of [
    async () => add(row('7.0.0')).click(),
    async () => { await page.getByRole('button', { name: 'Version', exact: true }).click(); await add(row('7.0.0')).press('Enter') },
    async () => { await page.locator('#filter-package').fill('7.0.0'); assert.equal(await add(page).count(), 1); await add(page).press('Space') },
    async () => {
      const refreshed = page.waitForResponse(r => r.url() === origin + '/api/v1/pulled')
      await page.locator('#refresh').click()
      await refreshed
      await page.waitForFunction(() => document.activeElement?.id === 'refresh')
      await page.getByRole('button', { name: 'Add Rule for is-number 7.0.0' }).click()
    },
  ]) {
    await step()
    await filled(page, target('7.0.0'))
    await back(page, '/pulled', '#rows tbody tr')
  }
  await add(row('7.0.0')).click()
  await filled(page, target('7.0.0'))
  await shot(page, 'add-rule-form')
  const sent = page.waitForRequest(r => r.url() === origin + '/api/v1/rules/dry-run')
  await dryRunButton(page).click()
  const { add: rule } = (await sent).postDataJSON()
  assert.deepEqual({ ...rule, expires: undefined }, {
    target: { ecosystem: 'npm', repository: 'npm-public', name: { kind: 'exact', value: 'is-number' }, versions: { exact: ['7.0.0'] } },
    scope: { kind: 'everyone' }, action: 'block', expires: undefined,
  })
  await page.locator('#commit').click()
  await page.locator('#rule-status').getByText('Rule added.').waitFor()
  await blank(page)
  await back(page, '/pulled', '#rows tbody tr')
  console.log('Pulled packages: click, Enter, Space, sort, filter, Refresh, Back, dry-run and commit passed.')

  // Request lookup: a refusal, the recorded versions of filtered metadata, and a manual lookup.
  const refusal = await pull(secret, 'is-number/-/is-number-7.0.0.tgz')
  assert.equal(refusal.status, 403)
  await page.goto(refusal.request)
  await add(page).click()
  await filled(page, target('7.0.0'))
  await back(page, refusal.request, '#detail [data-add-rule]')
  await shot(page, 'add-rule-request')
  const second = await fetch(origin + '/api/v1/rules', { method: 'POST', headers: { Authorization: 'Bearer ' + token },
    body: JSON.stringify({ target: { ecosystem: 'npm', name: { kind: 'exact', value: 'is-number' }, versions: { exact: ['5.0.0', '6.0.0'] } },
      scope: { kind: 'everyone' }, action: 'block', reason: 'Review' }) })
  assert.equal(second.status, 201)
  const filtered = await pull(secret, 'is-number')
  assert.equal(filtered.status, 200)
  await page.goto(filtered.request)
  await page.locator('#version').waitFor()
  const versions = (await page.locator('#version option').allInnerTexts()).map(o => o.split(' ')[0])
  // Without OSV data, every version that no rule blocks is recorded as passed through.
  for (const version of ['5.0.0', '6.0.0', '7.0.0']) assert.ok(versions.includes(version), version)
  let release
  const held = new Promise(resolve => { release = resolve })
  await page.route('**/api/v1/explain?*', async route => { await held; await route.continue() }, { times: 1 })
  assert.deepEqual(await aim(add(page)), target(versions[0]))
  await page.locator('#version').selectOption('1')
  assert.deepEqual(await aim(add(page)), target(versions[1]), 'Add Rule follows the selection before its decision loads')
  release()
  await page.locator('h2').getByText('is-number ' + versions[1]).waitFor()
  assert.deepEqual(await aim(add(page)), target(versions[1]))
  await page.locator('#version').selectOption('2')
  await page.locator('h2').getByText('is-number ' + versions[2]).waitFor()
  await add(page).press('Enter')
  await filled(page, target(versions[2]))
  await back(page, filtered.request, '#version')
  await page.goto('/requests')
  await page.getByText('Look up a package version').click()
  await page.getByLabel('Package name').fill('is-number')
  await page.getByLabel('Version', { exact: true }).fill('4.0.0')
  await page.getByText('Explain decision').click()
  await add(page).click()
  await filled(page, target('4.0.0'))
  console.log('Request lookup: refusal, recorded versions and manual lookup passed.')

  // Check a file, on a second page of results and through a filter.
  await page.locator('#navigation a[href="/check"]').click()
  await checkLockfile(page, Array.from({ length: 120 }, (_, i) => ['pkg-' + String(i).padStart(3, '0'), '1.0.' + i]))
  assert.equal(await add(page).count(), 100)
  await page.locator('[data-page=next]').click()
  assert.equal(await add(page).count(), 20)
  const last = page.locator('#rows tbody tr').last()
  const [name, version] = [await last.locator('th code').innerText(), await last.locator('td code').first().innerText()]
  assert.deepEqual(await aim(add(last)), { ...target(version), package: name })
  await page.locator('#filter-package').fill('pkg-042')
  assert.equal(await add(page).count(), 1)
  await shot(page, 'add-rule-check')
  await add(page).click()
  await filled(page, { ...target('1.0.42'), package: 'pkg-042' })
  await page.locator('#new-rule').click()
  await blank(page)
  await back(page, '/check', '#check-file')
  console.log('Check a file: paging, filter and Propose a new rule instead passed.')

  // A draft that the page cannot resolve blocks Dry-run until the user completes it.
  await page.goto('/rules?ecosystem=cargo&repository=gone&package=is-number')
  await page.locator('#rule-form').waitFor()
  for (const select of ['ecosystem', 'repository']) assert.equal(await field(page, select).locator('option:checked').innerText(), 'Choose…')
  assert.ok(await dryRunButton(page).isDisabled())
  assert.match(await page.locator('#draft-hint').innerText(), /choose: Ecosystem, Repository, Exact versions/)
  await shot(page, 'add-rule-unresolved')
  await field(page, 'ecosystem').selectOption('npm')
  await field(page, 'repository').selectOption('npm-public')
  assert.ok(await dryRunButton(page).isDisabled())
  await field(page, 'exact').fill('6.0.0')
  assert.ok(await dryRunButton(page).isEnabled())
  assert.equal(await page.locator('#rule-form [aria-invalid]').count(), 0)
  await dryRunButton(page).click()
  await page.locator('#dry-run .dry-run').waitFor()

  const hostile = '"><img src=x onerror=window.__xss=1><script>window.__xss=2</script>'
  await page.goto('/rules?' + new URLSearchParams({ ecosystem: hostile, repository: hostile, package: hostile, version: hostile }))
  await page.locator('#rule-form').waitFor()
  assert.equal(await field(page, 'name').inputValue(), hostile)
  assert.ok(await dryRunButton(page).isDisabled())
  assert.equal(await page.locator('#content :is(img, script)').count(), 0)
  assert.equal(await page.evaluate(() => window.__xss), undefined)
  console.log('Unresolved and hostile drafts passed.')

  // The fixture has no registry for images, so these answers are made here.
  const decision = { version: digest, digest, effect: 'allow', basis: 'baseline', reason: 'no_findings', data: 'complete', enforced: true, withhold: false, findings: [], matched: [] }
  const image = { repository: 'images', package: { ecosystem: 'oci', name: 'library/alpine' }, version: digest, severity: 'none', served: 1, decision }
  await page.route('**/api/v1/pulled', route => route.fulfill({ json: { account: 'policy-admin', severities: { none: 1 }, versions: [image], skipped: [] } }))
  await page.route('**/api/v1/repositories', route => route.fulfill({ json: { gateway_url: '', repositories: [{ id: 'images', ecosystem: 'oci' }, { id: 'npm-public', ecosystem: 'npm' }] } }))
  await page.goto('/pulled')
  await add(page).click()
  await filled(page, { ecosystem: 'oci', repository: 'images', package: 'library/alpine', version: digest })
  await field(page, 'exact').fill('latest')
  assert.ok(await dryRunButton(page).isDisabled())
  assert.match(await page.locator('#draft-hint').innerText(), /full sha256 digest/)
  await page.unrouteAll()

  // A narrow window in both themes.
  await page.setViewportSize({ width: 390, height: 840 })
  for (const theme of ['light', 'dark']) {
    if (theme === 'dark') await page.getByRole('button', { name: 'Dark mode' }).click()
    for (const [what, path, ready] of [['pulled', '/pulled', '#rows [data-add-rule]'], ['request', refusal.request, '#detail [data-add-rule]'],
      ['form', '/rules?' + new URLSearchParams(target('7.0.0')), '#rule-form'], ['unresolved', '/rules?package=is-number', '#rule-form']]) {
      await page.goto(path)
      await page.locator(ready).first().waitFor()
      await fits(page, what)
      if (await add(page).count()) {
        await add(page).first().scrollIntoViewIfNeeded()
        await oneLine(add(page).first())
      }
      await shot(page, `add-rule-${what}-390-${theme}`)
    }
    await page.goto('/check')
    await checkLockfile(page, [['is-number', '7.0.0']])
    await fits(page, 'check')
    await oneLine(add(page))
  }
  assert.deepEqual(pa.errors, [])
  await page.context().close()
  console.log('Images, and 390px in light and dark, passed.')

  // Who sees Add Rule. The analyst may read rules but not write them.
  for (const [name, sees] of [['test-admin', true], ['developer', false], ['security-analyst', false]]) {
    const s = await signIn(browser, name)
    assert.ok([200, 403].includes((await pull(await tokenOf(s.page), 'is-number/-/is-number-6.0.0.tgz')).status))
    const own = await pull(await tokenOf(s.page), 'is-number')
    await s.page.goto(own.request)
    await s.page.locator('#version').waitFor()
    assert.equal(await add(s.page).count(), Number(sees), name)
    await s.page.goto('/check')
    await checkLockfile(s.page, [['is-number', '7.0.0']])
    assert.equal(await add(s.page).count(), Number(sees), name)
    assert.equal(await s.page.getByRole('columnheader', { name: 'Rule', exact: true }).count(), Number(sees), name)
    await s.page.route('**/api/v1/pulled', route => route.fulfill({ json: { account: name, severities: { none: 1 }, versions: [image], skipped: [] } }))
    await s.page.goto('/pulled')
    await s.page.locator('#rows tbody tr').waitFor()
    assert.equal(await add(s.page).count(), Number(sees), name)
    assert.equal(await s.page.getByRole('columnheader', { name: 'Rule', exact: true }).count(), Number(sees), name)
    assert.deepEqual(s.errors, [])
    await s.page.context().close()
  }
  const viewer = await signIn(browser, 'viewer')
  for (const path of ['/pulled', '/check', refusal.request]) {
    await viewer.page.goto(path)
    await viewer.page.locator('#content h1').waitFor()
    assert.equal(await add(viewer.page).count(), 0)
  }
  await viewer.page.context().close()

  // Decant Desktop signs in as a local Admin, with these permissions from /me.
  const desktop = await signIn(browser, 'test-admin')
  await desktop.page.route('**/api/v1/me', async route => {
    const response = await route.fetch()
    await route.fulfill({ response, json: { ...await response.json(), desktop: true, platform: 'linux' } })
  })
  await desktop.page.route('**/api/v1/pulled', route => route.fulfill({ json: { account: 'anonymous', severities: { none: 1 }, versions: [image], skipped: [] } }))
  await desktop.page.goto('/pulled')
  await add(desktop.page).click()
  await desktop.page.locator('#rule-form').waitFor()
  // This server has no image repository.
  assert.match(await desktop.page.locator('#draft-hint').innerText(), /choose: Ecosystem, Repository\.$/)
  assert.equal(await field(desktop.page, 'exact').inputValue(), digest)
  assert.ok(await dryRunButton(desktop.page).isDisabled())
  await desktop.page.keyboard.press('Alt+ArrowLeft')
  await desktop.page.locator('#rows tbody tr').waitFor()
  assert.equal(new URL(desktop.page.url()).pathname, '/pulled')
  assert.deepEqual(desktop.errors, [])
  console.log('Add Rule shows for Policy admin, Admin and Desktop only.')
})
