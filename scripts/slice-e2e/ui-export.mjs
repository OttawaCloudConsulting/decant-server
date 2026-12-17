// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { browserRun, password, session, shot } from './ui-lib.mjs'

const filters = {
  ecosystem: 'npm', package: 'is-number',
  since: new Date(Date.now() - 29 * 86400e3).toISOString(),
  until: new Date(Date.now() + 86400e3).toISOString(),
}
const endpoint = '/api/v1/audit/export'
const match = '**' + endpoint + '?*'
const download = page => page.getByRole('button', { name: 'Download snapshot' })
const status = page => page.locator('#trail-filter [role=status]')

function install() {
  const dir = join(process.env.E2E_DIR, 'npm')
  execFileSync('npm', ['install', 'is-number@7.0.0', '--no-audit', '--no-fund', '--ignore-scripts', '--fetch-retries=0'], {
    cwd: join(dir, 'project'),
    env: { ...process.env, NPM_CONFIG_USERCONFIG: join(dir, 'npmrc-ci-a'), NPM_CONFIG_GLOBALCONFIG: '/dev/null' },
  })
  assert.equal(JSON.parse(readFileSync(join(dir, 'project/node_modules/is-number/package.json'))).version, '7.0.0')
}

async function checkSnapshot(page, size, { account, concurrent, pkg = filters.package } = {}) {
  const params = new URLSearchParams({ ...filters, package: pkg, limit: '1000' })
  if (account) params.set('account', account)
  let later
  const pages = []
  const record = response => {
    if (new URL(response.url()).pathname === endpoint) pages.push(response)
  }
  page.on('response', record)
  if (concurrent) {
    await page.route(match, async route => {
      if (pages.length === 1) {
        install()
        const live = await page.request.get('/api/v1/audit?' + params + '&account=ci-a')
        later = (await live.json()).events.find(e => e.kind === 'artifact_served' && e.consumer.id === 'ci-a')
        assert.ok(later)
        console.log('ci-a installed is-number between pages. Later event', later.id)
      }
      await route.continue()
    })
  }
  const [file] = await Promise.all([page.waitForEvent('download'), download(page).click()])
  const saved = JSON.parse(readFileSync(await file.path(), 'utf8'))
  page.off('response', record)
  if (concurrent) {
    await page.unroute(match)
    assert.ok(later && !saved.events.some(e => e.id === later.id))
  }
  assert.equal(file.suggestedFilename(), 'audit-' + saved.snapshot + '.json')
  assert.equal(saved.events.length, size)
  assert.equal(new Set(saved.events.map(e => e.id)).size, size)
  assert.equal(pages.length, Math.max(1, Math.ceil(size / 1000)))
  let cursor
  let offset = 0
  for (const response of pages) {
    assert.equal(response.request().method(), 'POST')
    if (cursor) params.set('cursor', cursor)
    assert.deepEqual([...new URL(response.url()).searchParams].sort(), [...params].sort())
    const result = await response.json()
    assert.equal(result.snapshot, saved.snapshot)
    assert.equal(result.expires, saved.expires)
    if (cursor) {
      const replay = await page.request.post(endpoint + '?' + params)
      assert.deepEqual(await replay.json(), result)
    }
    assert.deepEqual(saved.events.slice(offset, offset + result.events.length), result.events)
    offset += result.events.length
    cursor = result.next
  }
  assert.equal(cursor, undefined)
  assert.equal(offset, size)
  for (const event of saved.events) {
    assert.ok(!event.source && !event.detail && !event.consumer.source && !event.consumer.credential && !event.consumer.groups)
    assert.equal(event.package.name, pkg)
    assert.ok(['developer', 'security-analyst'].includes(event.consumer.id))
    if (account) assert.equal(event.consumer.id, account)
  }
  console.log('Verified', size, 'unique redacted events across', pages.length, 'pages, snapshot', saved.snapshot)
  return saved.events
}

async function interrupt(page, code) {
  const second = Promise.withResolvers()
  await page.route(match, route => {
    if (new URL(route.request().url()).searchParams.has('cursor')) second.resolve(route)
    else return route.continue()
  })
  await download(page).click()
  const route = await second.promise
  assert.match(await status(page).innerText(), /events so far/)
  if (code) {
    await route.fulfill({ status: code, body: 'Page unavailable' })
    await status(page).getByRole('alert').waitFor()
    assert.match(await status(page).innerText(), code === 410 ? /expired/ : /Page unavailable/)
  } else {
    await page.getByRole('button', { name: 'Cancel export' }).click()
    await route.abort()
    await status(page).getByText(/Export cancelled/).waitFor()
  }
  await page.unroute(match)
  assert.match(await status(page).innerText(), /No file downloaded/)
  await shot(page, 'export-' + (code || 'cancelled'))
  console.log(code || 'Cancel', 'on page two left no download')
}

await browserRun(async browser => {
  for (const name of ['developer', 'security-analyst']) {
    const analyst = name === 'security-analyst'
    const { page, errors } = await session(browser, ['410 /audit/export', '500 /audit/export'])
    let downloads = 0
    page.on('download', () => downloads++)
    await page.goto('/audit')
    await password(page, name)
    const query = new URLSearchParams({ ...filters, limit: '4', count: 'true' })
    if (!analyst) query.set('account', 'security-analyst')
    const read = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/audit' && r.url().includes('limit=4'))
    await page.goto('/audit?' + query)
    const event = (await (await read).json()).events[0]
    assert.ok(event.consumer.source && event.detail && event.consumer.credential && event.consumer.groups)
    assert.equal(await page.locator('[name=account]').count(), analyst ? 1 : 0)
    await page.getByRole('link', { name: 'Next page' }).click()
    await page.getByRole('link', { name: 'First page' }).waitFor()
    await page.locator('#kind').selectOption({ index: 1 })
    await page.getByText(/2 of 4 events/).waitFor()
    if (analyst) {
      const all = await checkSnapshot(page, 10001, { concurrent: true })
      assert.ok(all.some(e => e.consumer.id === name))
      await page.getByLabel('Account', { exact: true }).fill(name)
      await checkSnapshot(page, 1, { account: name })
      await shot(page, 'analyst-snapshot')
      await page.getByLabel('Account', { exact: true }).fill('developer')
      await interrupt(page, 410)
      await interrupt(page, 500)
      await interrupt(page)
    } else {
      const own = await checkSnapshot(page, 10000)
      assert.ok(own.every(e => e.consumer.id === name))
      assert.equal(new Set(own.map(e => e.kind)).size, 2)
      await shot(page, 'developer-snapshot')
      await page.getByLabel('Package', { exact: true }).fill('missing-package')
      await checkSnapshot(page, 0, { pkg: 'missing-package' })
    }
    assert.equal(downloads, 2)
    assert.deepEqual(errors, [])
    await page.close()
  }
})
