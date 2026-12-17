// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { browserRun, session, password, shot } from './ui-lib.mjs'

const [step, id] = process.argv.slice(2)
const request = { repository: 'charts', package: 'team/demo', versions: ['1.0.0'], request_id: id, reason: 'Release test' }

await browserRun(async browser => {
  const { page, errors } = await session(browser, step === 'pruned' ? ['404 /explain'] : [])
  const review = step === 'approve' || step === 'stale' || step === 'pruned'
  await page.goto('/')
  await password(page, review ? 'bob' : 'alice')
  if (step === 'pruned') {
    await page.locator('.queue-list a', { hasText: 'Past retention' }).click()
    await page.locator('#trace-body').getByText(/pull again and submit a new request/).waitFor()
    assert.equal(await page.locator('#trace a').getAttribute('href'), '/requests/' + id)
    assert.ok(await page.getByRole('button', { name: 'Approve' }).isDisabled())
    const x = new URL(page.url()).searchParams.get('id')
    const res = await page.request.post('/api/v1/exceptions/' + x + '/approve', { data: {} })
    assert.equal(res.status(), 404)
  } else if (review) {
    const foreign = await page.request.post('/api/v1/exceptions', { data: request })
    assert.equal(foreign.status(), 404)
    const trace = page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1/explain')
    await page.locator('.queue-list a', { hasText: request.reason }).click()
    const result = await (await trace).json()
    assert.equal(result.recorded.request_id, id)
    assert.equal(result.recorded.consumer.id, 'alice')
    assert.equal(result.decisions[0].digest, result.recorded.detail.coverage_digest)
    await page.locator('#trace-body .matched').waitFor()
    assert.equal(await page.locator('#trace a').getAttribute('href'), '/requests/' + id)
    assert.match(await page.locator('#trace-body').innerText(), /team\/tiny:v1/)
    const approve = page.getByRole('button', { name: 'Approve' })
    const x = new URL(page.url()).searchParams.get('id')
    if (step === 'stale') {
      assert.equal(result.decisions[0].data, 'stale')
      assert.ok(await approve.isDisabled())
      const res = await page.request.post('/api/v1/exceptions/' + x + '/approve', { data: {} })
      assert.equal(res.status(), 400)
      assert.match(await res.text(), /unverified_stale/)
    } else {
      assert.equal(result.decisions[0].data, 'complete')
      await shot(page, 'helm-queue')
      await approve.click()
      await page.getByText('Approved.', { exact: true }).waitFor()
      await page.locator('#trace-body').getByText('rule_allow').waitFor()
    }
  } else {
    await page.goto('/requests/' + id)
    await page.getByRole('heading', { name: 'At request time' }).waitFor()
    if (step === 'request') {
      await page.locator('#exception textarea').fill(request.reason)
      await shot(page, 'helm-refusal')
      await page.getByRole('button', { name: 'Request exception' }).click()
      await page.getByRole('link', { name: 'View my exceptions' }).click()
      await page.getByRole('link', { name: 'Helm refusal ' + id }).waitFor()
    } else {
      assert.equal(await page.locator('#exception').count(), 0)
      const res = await page.request.post('/api/v1/exceptions', { data: request })
      assert.equal(res.status(), 400)
      assert.match(await page.locator('#detail').innerText(), step === 'image' ? /Blocked by image/ : /Incomplete scan coverage/)
    }
  }
  await shot(page, 'helm-' + step)
  assert.deepEqual(errors, [])
  console.log('Browser checked', step, id)
})
