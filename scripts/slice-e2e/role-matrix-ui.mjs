// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { browserRun, session, password, origin } from './ui-lib.mjs'

const screens = [
  ['/dashboards', '/dashboards/blocks', 2],
  ['/requests', '/repositories', 3],
  ['/exceptions/mine', '/exceptions', 3],
  ['/pulled', '/pulled', 3],
  ['/check', '/repositories', 3],
  ['/tokens', '/me/tokens', 3],
  ['/audit', '/audit', 3],
  ['/exceptions', '/exceptions', 4],
  ['/rules', '/rules', 4],
  ['/settings', '/settings', 4],
]
const ready = {
  '/dashboards': '#dashboard[data-state="ready"]', '/requests': '#search',
  '/exceptions/mine': '#state', '/pulled': '#refresh:enabled', '/check': '#check-file',
  '/tokens': '#token-create', '/audit': '#trail-rows', '/exceptions': '#queue-items',
  '/rules': '#rule-form', '/settings': '#settings-form',
}
const roles = ['signed-out', 'unassigned', 'viewer', 'developer', 'security-analyst', 'policy-admin', 'admin']
const rule = {
  target: { ecosystem: 'npm', name: { kind: 'exact', value: 'role-test' }, versions: { all: true } },
  scope: { kind: 'everyone' }, action: 'block', reason: 'Role matrix',
}
const base = origin + '/api/v1'
const sample = { repository: 'npm-public', package: 'lodash', versions: ['4.17.21'], reason: 'Role matrix' }

await browserRun(async browser => {
  for (const [rank, role] of roles.entries()) {
    const { page, errors } = await session(browser)
    await page.goto('/')
    await page.locator('#password').waitFor()
    if (rank) await password(page, role)
    const visible = await page.locator('#navigation a').evaluateAll(links => links.map(link => link.pathname).sort())
    const allowed = screens.filter(([, , min]) => rank >= min).map(([path]) => path)
    if (rank >= 2) {
      allowed.push('/')
      await page.locator('#home[aria-busy="false"]').waitFor()
      assert.equal(page.url(), origin + '/')
      assert.equal(await page.locator('#home [role=alert]').count(), 0)
    }
    const readsUsers = rank === 4 || rank === 6
    if (readsUsers) allowed.push('/users')
    assert.deepEqual(visible, allowed.sort(), role + ' navigation')
    await page.goto('/users')
    if (readsUsers) {
      await page.locator('.users table').waitFor()
      assert.equal(await page.locator('#create-user').count(), Number(rank === 6))
      if (rank === 4) assert.equal(await page.locator('.users button').count(), 0)
    } else {
      await page.locator(rank ? '#content' : '#password').waitFor()
      assert.equal(await page.locator('.users').count(), 0)
    }
    assert.equal(await page.locator('#jump').count(), Number(rank >= 3))
    const denied = rank ? 403 : 401
    async function request(method, path, min, data, status = 200, headers) {
      const response = await page.request.fetch(base + path, { method, data, headers })
      assert.equal(response.status(), rank >= min ? status : denied, role + ' ' + method + ' ' + path)
      return response
    }
    const requester = await session(browser)
    await requester.page.goto('/')
    await password(requester.page, 'developer2')
    const example = { ...sample, versions: [`9.0.${rank}`], reason: 'Check access for ' + role }
    const created = await requester.page.request.post(base + '/exceptions', { data: example })
    assert.equal(created.status(), 201)
    const exception = '/exceptions/' + (await created.json()).id
    for (const [path, api, min] of screens) {
      if (path !== '/exceptions') await request('GET', api, min)
      if (rank < min) continue
      await page.locator('#navigation a[href="' + path + '"]').click()
      await page.waitForURL(origin + path)
      await page.locator(ready[path]).waitFor()
      if (path === '/pulled') assert.equal(await page.locator('#content [role=alert]').count(), 0)
      if (path === '/exceptions') {
        await page.locator('.queue-list a', { hasText: example.reason }).click()
        for (const action of ['Approve', 'Deny']) assert.ok(await page.getByRole('button', { name: action, exact: true }).isEnabled())
      }
      if (path === '/rules') {
        const form = page.locator('#rule-form')
        await form.locator('[name=ecosystem]').selectOption('npm')
        await form.locator('[name=name]').fill('role-test')
        for (const action of ['block', 'block_hard']) {
          await form.locator('[name=action]').selectOption(action)
          await form.getByRole('button', { name: 'Dry-run' }).click()
          await page.locator('#dry-run .dry-run').waitFor()
          const button = page.locator('#commit')
          assert.equal(await button.count(), Number(rank >= 5))
          if (rank >= 5) assert.equal(await button.isEnabled(), action === 'block' || rank === 6)
        }
      }
      if (path === '/settings') {
        assert.equal(await page.locator('#save-settings').count(), Number(rank >= 5))
        assert.equal(await page.locator('#thresholds [name=block-0]').isEnabled(), rank >= 5)
        assert.equal(await page.locator('#report-only [name=report-0]').isEnabled(), rank === 6)
      }
      assert.equal(await page.locator('#notice [role=alert]').count(), 0)
    }
    await request('POST', '/audit/export?since=2026-10-01T00:00:00Z&until=2026-10-02T00:00:00Z', 3)
    await request('GET', '/explain?account=developer&repository=npm-public&package=lodash&version=4.17.21', 3)
    for (const tab of ['fail-open', 'impact', 'exceptions', 'cache']) await request('GET', '/dashboards/' + tab, 2)
    await request('POST', '/check?format=package-lock&repository=npm-public', 3, {
      lockfileVersion: 3, packages: { 'node_modules/lodash': { version: '4.17.21' } },
    })
    const token = await request('POST', '/me/tokens', 3, { purpose: 'api' }, 201)
    const tokenID = rank >= 3 ? (await token.json()).id : 'missing'
    await request('DELETE', '/tokens/' + tokenID, 3, undefined, 204)
    await request('POST', '/exceptions', 3, sample, 201)
    await request('POST', exception + '/approve', 4)
    await request('POST', exception + '/revoke', 4)
    const second = await requester.page.request.post(base + '/exceptions', { data: { ...sample, versions: [`9.1.${rank}`] } })
    assert.equal(second.status(), 201)
    await request('POST', '/exceptions/' + (await second.json()).id + '/deny', 4, { reason: 'Test denial' })
    assert.deepEqual(requester.errors, [])
    await requester.page.context().close()
    await request('POST', '/rules/dry-run', 4, { add: rule })
    for (const action of ['block', 'block_hard']) {
      const min = action === 'block' ? 5 : 6
      const added = await request('POST', '/rules', min, { ...rule, action }, 201)
      if (rank >= min) await request('DELETE', '/rules/' + (await added.json()).id, min, undefined, 204)
      else if (rank < 5) await request('DELETE', '/rules/missing', 5, undefined, 204)
    }
    const settings = await request('GET', '/settings', 4)
    const data = rank >= 4 ? await settings.json() : {}
    if (rank === 5) {
      await request('PUT', '/settings', 6, { ...data, report_only: { 'npm-public': true } }, 200, { 'If-Match': settings.headers().etag })
    }
    await request('PUT', '/settings', 5, data, 200, { 'If-Match': settings.headers().etag ?? '*' })
    assert.deepEqual(errors, [])
    console.log(role, 'passed', allowed.length, 'screens and API checks')
    await page.context().close()
  }
})
