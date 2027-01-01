// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError, type Account, type Health } from './api.ts'
import { explainPath, type AuditEvent, type AuditPage, type Explanation, type Repositories } from './decisions.ts'
import { duration, mine, type Exception } from './exceptions.ts'
import { chartRefusal, requiresPull, explained, notFound, packageForm, recordedVersions, refusalList, requestDetail, requestRule } from './requests.ts'
import { render } from './render.ts'
import { bindAddRule } from './rule-draft.ts'
import { banner } from './shell.ts'
import { h, type El } from './tree.ts'

export interface Page {
  me: Account
  signal: AbortSignal
  fail: (error: unknown) => void
  navigate: (path: string) => void
}

export async function imageScanningDisabled({ me, signal }: Page): Promise<boolean> {
  if (!me.desktop) return false
  const health = await api<Health>('/health', 'GET', undefined, signal).catch(() => null)
  return health?.ecosystems.oci?.state === 'disabled'
}

export function draw(target: Element, tree: El) {
  target.replaceChildren(render(document, tree))
}

export function field(data: FormData, name: string) {
  return String(data.get(name) ?? '').trim()
}

export async function myExceptions(page: Page) {
  const state = new URLSearchParams(location.search).get('state') ?? ''
  const { exceptions } = await api<{ exceptions: Exception[] }>('/exceptions?state=' + encodeURIComponent(state), 'GET', undefined, page.signal)
  if (page.signal.aborted) return
  draw(document.getElementById('content')!, mine(exceptions, page.me.name, state))
  const select = document.querySelector<HTMLSelectElement>('#state')!
  select.onchange = () => page.navigate('/exceptions/mine?state=' + select.value)
}

async function sendException(form: HTMLFormElement, page: Page) {
  const status = form.querySelector('[role=status]')!
  const button = form.querySelector('button')!
  const data = new FormData(form)
  button.disabled = true
  try {
    const x = await api<Exception>('/exceptions', 'POST', {
      package: form.dataset.name, repository: form.dataset.repo, versions: [form.dataset.version],
      request_id: form.dataset.requestId, reason: field(data, 'reason'), expires_in: duration(field(data, 'duration'), field(data, 'unit')),
    }, page.signal)
    draw(form, h('p', { role: 'status' }, 'Exception ', x.state, '. ',
      h('a', { href: '/exceptions/mine', 'data-route': '' }, 'View my exceptions')))
  } catch (err) {
    button.disabled = false
    if (err instanceof ApiError && err.status === 401) throw err
    draw(status, banner(err instanceof Error ? err.message : 'Request failed. Try again.'))
  }
}

export async function requests(page: Page) {
  const { me, signal, fail } = page
  const detail = document.getElementById('detail')!
  const manual = document.querySelector<HTMLDetailsElement>('#manual')!
  const read = <T>(path: string) => api<T>(path, 'GET', undefined, signal)
  const results = document.getElementById('results')!
  const search = document.querySelector<HTMLFormElement>('#search')!
  manual.ontoggle = async () => {
    if (!manual.open || manual.querySelector('form')) return
    try {
      draw(manual.querySelector('#package-form')!, packageForm(await read<Repositories>('/repositories')))
    } catch (err) {
      fail(err)
    }
  }
  const scanningDisabled = imageScanningDisabled(page)
  let lookup = 0
  async function submit(form: HTMLFormElement) {
    const data = new FormData(form)
    const name = field(data, 'package')
    if (form.id === 'exception') return sendException(form, page)
    if (form.id === 'search') {
      const query = new URLSearchParams({ account: me.desktop ? 'anonymous' : me.name, ecosystem: field(data, 'ecosystem'), package: name })
      const button = search.querySelector('button')!
      button.disabled = true
      try {
        const result = await read<AuditPage>('/audit?' + query)
        draw(results, refusalList(result.events, !!result.next))
      } finally {
        button.disabled = false
      }
    } else if (form.id === 'explain') {
      const repo = field(data, 'repository')
      const pending = ++lookup
      const answer = await read<Explanation>(explainPath(repo, name, [field(data, 'version')], me.name))
      const disabled = await scanningDisabled
      if (pending === lookup) draw(detail, explained(me, repo, answer, disabled))
    }
  }
  document.getElementById('content')!.addEventListener('submit', e => {
    if (e.target instanceof HTMLFormElement) void submit(e.target).catch(fail)
  }, { signal })
  bindAddRule(document.getElementById('content')!, page)

  const id = location.pathname.slice('/requests/'.length)
  if (!id) return
  let event: AuditEvent | undefined
  draw(detail, h('p', {}, 'Loading request…'))
  try {
    const response = await read<{ events: AuditEvent[] }>('/requests/' + id)
    event = response.events[0]
  } catch (err) {
    if (!(err instanceof ApiError && err.status === 404)) throw err
  }
  if (lookup) return
  if (!event) {
    draw(detail, notFound(me.desktop))
    return
  }
  const recorded = event
  async function inspect(index: number) {
    const pending = ++lookup
    const item = recordedVersions(recorded)[index]
    let answer: Explanation | undefined
    const requestID = chartRefusal(me, recorded)
    if (item && recorded.repository && recorded.package && recorded.consumer?.id && (requestID || !requiresPull(recorded))) {
      const path = explainPath(recorded.repository, recorded.package.name, [item.version], recorded.consumer.id, requestID)
      try {
        answer = await read<Explanation>(path)
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) throw err
        if (!signal.aborted && pending === lookup && !(requestID && err instanceof ApiError && err.status === 404)) fail(err)
      }
    }
    const disabled = await scanningDisabled
    if (pending !== lookup || signal.aborted) return
    draw(detail, requestDetail(me, recorded, answer, index, disabled))
    const select = detail.querySelector<HTMLSelectElement>('#version')
    if (select) select.onchange = () => {
      const selected = Number(select.value)
      // The new decision takes a moment to load. Add Rule and Report a bug must not describe the old version until then.
      const [rule] = requestRule(me, recorded, selected)
      if (rule) detail.querySelector('[data-add-rule]')?.replaceWith(render(document, rule))
      detail.querySelector('#report-decision')?.remove()
      void inspect(selected).catch(fail)
    }
  }
  await inspect(0)
}
