// SPDX-License-Identifier: AGPL-3.0-or-later

import assert from 'node:assert/strict'
import { browserRun, session, password, shot } from './ui-lib.mjs'

// Run from registry.sh before removing the image rule, with the role-matrix admin and developer.
const gateway = process.env.E2E_GW
await browserRun(async browser => {
  const admin = await session(browser)
  const { page } = admin
  await page.goto('/tokens')
  await password(page, 'admin')
  const audit = await page.request.fetch('/api/v1/audit?account=ci-a')
  assert.equal(audit.status(), 200)
  const { events } = await audit.json()
  function refusal(repo, reason, reference) {
    const event = events.find(e => e.kind === 'artifact_refused' && e.repository === repo &&
      e.decision.reason === reason && e.detail.reference === reference)
    assert.ok(event?.request_id, repo + ' ' + reason + ' ' + reference)
    return '/requests/' + event.request_id
  }
  const pending = refusal('images', 'unverified_pending', 'v1')
  const image = refusal('images', 'rule_block', 'v1')
  const chart = refusal('charts', 'rule_block', '1.0.0')
  const paths = [pending, image, chart]
  for (const path of paths) {
    admin.calls.length = 0
    await page.goto(path)
    await page.getByRole('heading', { name: 'At request time' }).waitFor()
    const detail = await page.locator('#detail').innerText()
    assert.match(detail, /artifact_refused · .* · ci-a/)
    if (path === chart) {
      assert.ok(!admin.calls.includes('GET /explain'), 'a chart version alone cannot reproduce the resolved images')
      assert.doesNotMatch(detail, /allow · unverified|policy or advisories changed since/)
      assert.match(detail, /team\/demo 1\.0\.0[\s\S]*block · rule[\s\S]*rule_block/)
      assert.match(detail, /Resolved digest sha256:[0-9a-f]{64}/)
      assert.match(detail, /Referenced images[\s\S]*\/team\/tiny:v1/)
    } else {
      assert.ok(detail.includes('Resolved digest ' + process.env.E2E_IMAGE_DIGEST))
      assert.match(detail, /team\/tiny[\s\S]*Requested v1/)
      assert.match(detail, /Current decision[\s\S]*block · rule[\s\S]*Scan complete\.[\s\S]*registry smoke test/)
      if (path === pending) assert.match(detail, /Scan pending\.[\s\S]*Current decision/)
      else assert.match(detail, /At request time[\s\S]*rule_block[\s\S]*Current decision/)
    }
    const ms = await page.evaluate(() => performance.now())
    const kind = path === chart ? 'chart' : path === image ? 'image' : 'pending'
    console.log(kind, path, 'rendered in', Math.round(ms), 'ms')
    await shot(page, 'registry-' + kind)
  }
  assert.deepEqual(admin.errors, [])

  const dev = await session(browser, paths.map(path => '404 ' + path))
  await dev.page.goto('/tokens')
  await password(dev.page, 'developer')
  for (const [eco, client, pull] of [
    ['oci', 'docker', 'docker pull "' + gateway + '/images/library/alpine:3.22"'],
    ['helm', 'helm registry', 'helm pull "oci://' + gateway + '/charts/my-chart" --version 1.2.3 --plain-http'],
  ]) {
    const snippet = await dev.page.locator('[data-ecosystem="' + eco + '"] pre').innerText()
    assert.ok(snippet.includes('"$DECANT_TOKEN" | ' + client + ' login "' + gateway + '" --username decant --password-stdin'))
    assert.ok(snippet.includes(pull))
  }
  await shot(dev.page, 'registry-setup')
  for (const path of paths) {
    const response = dev.page.waitForResponse(r => new URL(r.url()).pathname === '/api/v1' + path)
    await dev.page.goto(path)
    assert.equal((await response).status(), 404)
    await dev.page.getByRole('heading', { name: 'Request not found' }).waitFor()
    assert.doesNotMatch(await dev.page.locator('#detail').innerText(), /sha256:|team\/|registry smoke test/)
  }
  assert.deepEqual(dev.errors, [])
  console.log('Docker and Helm setup passed. Only the admin could inspect the three ci-a refusals.')
})
