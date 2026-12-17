// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError } from './api.ts'
import { auditSnapshot, exportFailure } from './audit-export.ts'
import { checkQuery, pageKinds, readQuery, trailPath, trailRows, trailView, type TrailPage } from './audit-trail.ts'
import { explainPath, type Explanation } from './decisions.ts'
import {
  decisionBody, isAction, queueHref, queueItems, queuePage, requestPane, traceView, type Action, type Queued,
} from './exception-queue.ts'
import { chartReviewable } from './exceptions.ts'
import { draw, field, type Page } from './request-page.ts'
import { banner } from './shell.ts'
import { h } from './tree.ts'

const done: Record<Action, string> = { approve: 'Approved.', deny: 'Denied.', revoke: 'Revoked. Its rule no longer applies.' }

function paneErrorOrRethrow(err: unknown, signal: AbortSignal): Error {
  if (signal.aborted || err instanceof ApiError && err.status === 401) throw err
  return err instanceof Error ? err : new Error('Request failed. Try again.')
}

export async function securityPage(page: Page, path: '/exceptions' | '/audit'): Promise<void> {
  const content = document.getElementById('content')!
  if (path === '/audit') await auditTrail(page, content)
  else await exceptionQueue(page, content)
}

async function exceptionQueue(page: Page, content: HTMLElement) {
  const { me, signal, fail, navigate } = page
  const params = new URLSearchParams(location.search)
  const state = params.get('state') ?? 'requested'
  const { exceptions } = await api<{ exceptions: Queued[] }>('/exceptions?state=' + encodeURIComponent(state), 'GET', undefined, signal)
  if (signal.aborted) return
  let items = exceptions
  let selected = -1
  let reading = 0
  draw(content, queuePage(items, state))
  const list = content.querySelector('#queue-items')!
  const detail = content.querySelector('#exception-detail')!
  const filter = content.querySelector<HTMLSelectElement>('#state')!
  filter.onchange = () => navigate(queueHref(filter.value))

  async function trace(x: Queued) {
    const mine = ++reading
    let result: Explanation | Error
    try {
      result = await api<Explanation>(explainPath(x.repository, x.package, x.versions, x.requester, x.request_id), 'GET', undefined, signal)
    } catch (err) {
      result = paneErrorOrRethrow(err, signal)
      if (x.request_id && err instanceof ApiError && err.status === 404) {
        result = new Error('The recorded refusal is unavailable. Ask the requester to pull again and submit a new request.')
      }
    }
    const body = detail.querySelector('#trace-body')
    if (mine !== reading || !body) return
    draw(body, traceView(result))
    const approve = detail.querySelector<HTMLButtonElement>('button[value=approve]')
    if (approve && x.request_id && x.requester !== me.name && !(result instanceof Error)) {
      approve.disabled = !chartReviewable(result, x.request_id)
    }
  }

  function show(index: number, x: Queued, message = '') {
    selected = index
    draw(list, queueItems(items, state, index))
    draw(detail, requestPane(me, x, message))
    if (list.scrollHeight > list.clientHeight) {
      list.querySelector('[aria-current="true"]')?.scrollIntoView({ block: 'nearest' })
    }
    history.replaceState(null, '', queueHref(state, x.id))
    const loading = trace(x)
    detail.querySelector<HTMLElement>('#request-title')?.focus()
    return loading
  }

  async function decide(form: HTMLFormElement, action: Action) {
    const index = selected
    const x = items[index]
    const status = form.querySelector('[role=status]')!
    if (!x) return
    let body: Record<string, string>
    try {
      const data = new FormData(form)
      body = decisionBody(action, field(data, 'reason'), field(data, 'hours'))
    } catch (err) {
      draw(status, banner(err instanceof Error ? err.message : 'Check the form and try again.'))
      return
    }
    const enabled = [...form.querySelectorAll('button')].filter(b => !b.disabled)
    for (const button of enabled) button.disabled = true
    draw(status, h('p', {}, 'Sending…'))
    try {
      const next = await api<Queued>(`/exceptions/${encodeURIComponent(x.id)}/${action}`, 'POST', body, signal)
      if (signal.aborted) return
      items = items.with(index, next)
      if (selected === index) await show(index, next, done[action])
      else draw(list, queueItems(items, state, selected))
    } catch (err) {
      const error = paneErrorOrRethrow(err, signal)
      for (const button of enabled) button.disabled = false
      draw(status, banner(error.message))
    }
  }

  content.addEventListener('click', event => {
    if (event.metaKey || event.ctrlKey || event.altKey || event.shiftKey || !(event.target instanceof Element)) return
    const link = event.target.closest('a[data-index]')
    const index = Number(link?.getAttribute('data-index'))
    const x = items[index]
    if (!link || !x) return
    event.preventDefault()
    void show(index, x).catch(fail)
  }, { signal })
  content.addEventListener('submit', event => {
    const form = event.target
    if (!(form instanceof HTMLFormElement) || form.id !== 'decide') return
    event.preventDefault()
    const action = event.submitter?.getAttribute('value')
    if (isAction(action)) void decide(form, action).catch(fail)
  }, { signal })

  const id = params.get('id')
  const index = items.findIndex(x => x.id === id)
  const x = items[index]
  if (x) await show(index, x)
}

async function auditTrail(page: Page, content: HTMLElement) {
  const { me, signal, navigate } = page
  const q = readQuery(new URLSearchParams(location.search), me)
  let result: TrailPage | Error
  try {
    const problem = checkQuery(q, me)
    if (problem) throw new Error(problem)
    result = await api<TrailPage>(trailPath(q), 'GET', undefined, signal)
  } catch (err) {
    result = paneErrorOrRethrow(err, signal)
  }
  draw(content, trailView(me, q, result))
  const kind = content.querySelector<HTMLSelectElement>('#kind')
  const rows = content.querySelector('#trail-rows')
  if (kind && rows && !(result instanceof Error)) {
    const { events } = result
    const kinds = pageKinds(events)
    kind.onchange = () => draw(rows, trailRows(events, kind.value === '' ? '' : kinds[Number(kind.value)] ?? ''))
  }
  const form = content.querySelector<HTMLFormElement>('#trail-filter')!
  const status = form.querySelector<HTMLElement>('[role=status]')!
  function filters() {
    const params = new URLSearchParams()
    for (const [name, value] of new FormData(form)) if (typeof value === 'string') params.set(name, value)
    return readQuery(params, me)
  }
  form.onsubmit = event => {
    event.preventDefault()
    const next = filters()
    const problem = checkQuery(next, me)
    if (problem) draw(status, banner(problem))
    else navigate(trailPath(next))
  }
  form.oninput = () => status.replaceChildren()
  const button = form.querySelector<HTMLButtonElement>('#export')
  if (!button) return
  let running: AbortController | undefined
  button.onclick = async () => {
    if (running) {
      running.abort()
      return
    }
    const query = filters()
    running = new AbortController()
    const exporting = AbortSignal.any([signal, running.signal])
    const controls = form.querySelectorAll<HTMLInputElement | HTMLSelectElement | HTMLButtonElement>('input, select, button.primary')
    for (const control of controls) control.disabled = true
    button.textContent = 'Cancel export'
    status.textContent = 'Preparing snapshot…'
    try {
      const { file, snapshot, count } = await auditSnapshot(query, exporting, total => {
        status.textContent = `Preparing snapshot… ${total.toLocaleString()} events so far.`
      })
      exporting.throwIfAborted()
      const link = document.createElement('a')
      link.download = `audit-${snapshot}.json`
      link.href = URL.createObjectURL(file)
      link.click()
      setTimeout(() => URL.revokeObjectURL(link.href), 0)
      status.textContent = `Download started for ${count.toLocaleString()} ${count === 1 ? 'event' : 'events'}.`
    } catch (err) {
      if (signal.aborted) return
      if (exporting.aborted) status.textContent = 'Export cancelled. No file downloaded.'
      else if (err instanceof ApiError && err.status === 401) page.fail(err)
      else draw(status, banner(`No file downloaded. ${exportFailure(err)}`))
    } finally {
      running = undefined
      button.textContent = 'Download snapshot'
      for (const control of controls) control.disabled = false
    }
  }
}
