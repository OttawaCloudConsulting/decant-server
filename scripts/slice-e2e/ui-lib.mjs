// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

const { chromium } = createRequire(new URL('../../web/package.json', import.meta.url))('playwright-core')
export const origin = 'http://' + process.env.E2E_API
const secret = file => readFileSync(join(process.env.E2E_DIR, file), 'utf8').trim()

export async function browserRun(run) {
  const binary = process.env.E2E_CHROME
  const browser = await chromium.launch(binary ? { executablePath: binary } : { channel: 'chrome' })
  try {
    await run(browser)
  } finally {
    await browser.close()
  }
}

export async function session(browser, expected = []) {
  const page = await browser.newPage({ baseURL: origin, viewport: { width: 1440, height: 900 } })
  const calls = [], errors = []
  page.on('request', request => {
    const url = new URL(request.url())
    if (url.origin === origin && url.pathname.startsWith('/api/v1/')) {
      assert.equal(request.headers().authorization, undefined)
      calls.push(request.method() + ' ' + url.pathname.slice(7))
    }
  })
  page.on('pageerror', error => errors.push(error.message))
  page.on('console', msg => {
    if (msg.type() !== 'error') return
    const status = /^Failed to load resource: .*status of (\d{3})\b/.exec(msg.text())?.[1]
    const url = msg.location().url
    if (status && url.startsWith(origin + '/api/v1/')) {
      const path = new URL(url).pathname.slice(7)
      if (status === '401' && path === '/me') return
      if (expected.includes(status + ' ' + path)) return
    }
    errors.push(msg.text())
  })
  await page.exposeFunction('recordViolation', directive => errors.push('CSP ' + directive))
  await page.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', e => window.recordViolation(e.violatedDirective))
  })
  return { page, calls, errors }
}

export async function password(page, name) {
  if (name === 'admin') name = 'test-admin'
  await page.getByLabel('Account name').fill(name)
  await page.getByLabel('Password', { exact: true }).fill(secret('pw-' + name))
  await page.getByRole('button', { name: 'Sign in with password' }).click()
  await page.locator('.account').waitFor()
}

export async function dex(page, provider, user) {
  await page.getByRole('link', { name: 'Continue with ' + provider }).click()
  await page.locator('input[name=login]').fill(user + '@example.com')
  await page.locator('input[name=password]').fill(secret('dex-' + provider + '/password-' + user))
  await page.locator('button[type=submit]').click()
  await page.locator('.account').waitFor()
}

export async function idle(calls) {
  const start = calls.length
  await delay(60_000)
  assert.deepEqual(calls.slice(start), [])
  console.log('No API requests in 60 seconds at idle')
}

export async function shot(page, name) {
  if (process.env.E2E_SHOTS) await page.screenshot({ path: join(process.env.E2E_SHOTS, name + '.png'), fullPage: true })
}
