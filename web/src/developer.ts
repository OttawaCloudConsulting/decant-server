// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError } from './api.ts'
import type { Repositories } from './decisions.ts'
import { checkFile, checkView, denied, pager, problem, pulledView, reportView, rowsView, summary, tableBody, visible, type Kind, type Report } from './developer-report.ts'
import { bindPulledFilters, type Filter } from './pulled-filters.ts'
import { bindAddRule, mayAddRule } from './rule-draft.ts'
import { render } from './render.ts'
import { draw, field, imageScanningDisabled, type Page } from './request-page.ts'
import { banner } from './shell.ts'
import { secretBanner, tokenList, tokenRequest, tokensView, type Token } from './developer-tokens.ts'
import { h } from './tree.ts'

const views: Readonly<Record<string, readonly [string, string, (page: Page, content: HTMLElement) => Promise<void>]>> = {
  '/pulled': ['explain_own', 'Pulled packages', pulled],
  '/check': ['explain_own', 'Check a file', check],
  '/tokens': ['own_tokens', 'Personal tokens', tokens],
}

export async function developerPage(page: Page, path: string): Promise<void> {
  const view = Object.hasOwn(views, path) ? views[path] : undefined
  if (!view) return
  const [permission, title, open] = view
  const content = document.getElementById('content')!
  if (!page.me.permissions.includes(permission)) return draw(content, denied(title))
  await open(page, content)
}

function unlessSignedOut(error: unknown) {
  if (error instanceof ApiError && error.status === 401) throw error
}

function filters(content: HTMLElement, signal: AbortSignal, kind: Kind, shown: () => Report | null, filter: Filter) {
  function redraw(step?: string) {
    const current = shown()
    const rows = content.querySelector('#rows')
    const status = content.querySelector('#showing')
    if (!current || !rows || !status) return
    const v = visible(current, filter)
    filter.page = v.page
    draw(status, summary(v, current.versions.length))
    if (kind === 'pulled') {
      rows.querySelector('tbody')!.replaceWith(render(document, tableBody('pulled', v)))
      rows.querySelector('.pager')!.replaceWith(render(document, pager(v)))
    } else draw(rows, rowsView('check', v, filter))
    if (step) {
      (rows.querySelector<HTMLButtonElement>(`[data-page="${step}"]:not(:disabled)`) ??
        rows.querySelector<HTMLButtonElement>('[data-page]:not(:disabled)'))?.focus()
    }
  }
  content.addEventListener('click', event => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>('[data-page]') : null
    if (!button) return
    filter.page += button.dataset.page === 'next' ? 1 : -1
    redraw(button.dataset.page)
  }, { signal })
  return redraw
}

async function prepare(page: Page, report: Report) {
  report.addRule = mayAddRule(page.me)
  if (report.versions.some(r => r.package.ecosystem === 'oci' && r.decision.data === 'pending')) {
    report.imageScanningDisabled = await imageScanningDisabled(page)
  }
}

async function pulled(page: Page, content: HTMLElement) {
  const { signal } = page
  const filter: Filter = { severities: [], query: '', page: 0 }
  let report: Report | null = null
  const redraw = filters(content, signal, 'pulled', () => report, filter)
  bindAddRule(content, page)
  async function load() {
    try {
      const next = await api<Report>('/pulled', 'GET', undefined, signal)
      await prepare(page, next)
      if (signal.aborted) return
      report = next
      filter.page = 0
      draw(content, pulledView(next, filter))
      bindPulledFilters(content, next.versions, filter, redraw)
    } catch (error) {
      unlessSignedOut(error)
      if (!signal.aborted) draw(content, pulledView(null, filter, problem(error, 'pulled packages')))
    }
  }
  content.addEventListener('click', event => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>('#refresh') : null
    if (!button || button.disabled) return
    button.disabled = true
    content.setAttribute('aria-busy', 'true')
    void load()
      .then(() => content.querySelector<HTMLButtonElement>('#refresh')?.focus())
      .catch(page.fail)
      .finally(() => content.removeAttribute('aria-busy'))
  }, { signal })
  draw(content, pulledView(null, filter))
  await load()
}

async function check(page: Page, content: HTMLElement) {
  const { signal } = page
  let config: Repositories
  try {
    config = await api<Repositories>('/repositories', 'GET', undefined, signal)
  } catch (error) {
    unlessSignedOut(error)
    if (!signal.aborted) draw(content, h('section', { class: 'stack' }, h('h1', {}, 'Check a lockfile or SBOM'), banner(problem(error, 'file checks'))))
    return
  }
  if (signal.aborted) return
  draw(content, checkView(config))
  const filter: Filter = { severities: [], query: '', page: 0 }
  const results = content.querySelector('#report')!
  let report: Report | null = null
  const redraw = filters(content, signal, 'check', () => report, filter)
  bindAddRule(content, page)
  content.addEventListener('input', event => {
    if (!(event.target instanceof HTMLInputElement) || event.target.id !== 'filter-package') return
    filter.query = event.target.value
    filter.page = 0
    redraw()
  }, { signal })
  content.addEventListener('change', event => {
    if (!(event.target instanceof HTMLSelectElement) || event.target.id !== 'filter-severity') return
    filter.severities = event.target.value ? [event.target.value] : []
    filter.page = 0
    redraw()
  }, { signal })
  async function submit(form: HTMLFormElement) {
    const data = new FormData(form)
    const file = data.get('file')
    const status = form.querySelector('#check-status')!
    const button = form.querySelector<HTMLButtonElement>('button.primary')!
    if (!(file instanceof File) || !file.name) return draw(status, banner('Choose a lockfile or SBOM to check.'))
    button.disabled = true
    report = null
    results.replaceChildren()
    draw(status, h('span', {}, 'Checking ', file.name, '…'))
    try {
      const next = await checkFile(file, field(data, 'format'), data.getAll('repository').map(String).filter(Boolean), signal)
      await prepare(page, next)
      if (signal.aborted) return
      report = next
      Object.assign(filter, { severities: [], query: '', page: 0 })
      draw(results, reportView('check', next, filter))
      draw(status, h('span', {}, 'Checked ', file.name, '.'))
    } catch (error) {
      unlessSignedOut(error)
      if (!signal.aborted) draw(status, banner(problem(error, 'file checks')))
    } finally {
      button.disabled = false
    }
  }
  content.addEventListener('submit', event => {
    if (!(event.target instanceof HTMLFormElement) || event.target.id !== 'check-file') return
    event.preventDefault()
    void submit(event.target).catch(page.fail)
  }, { signal })
}

async function tokens(page: Page, content: HTMLElement) {
  const { signal } = page
  let loaded: [{ tokens: Token[] }, Repositories]
  try {
    loaded = await Promise.all([
      api<{ tokens: Token[] }>('/me/tokens', 'GET', undefined, signal),
      api<Repositories>('/repositories', 'GET', undefined, signal),
    ])
  } catch (error) {
    unlessSignedOut(error)
    if (!signal.aborted) draw(content, h('section', { class: 'stack' }, h('h1', {}, 'Personal tokens'), banner(problem(error, 'personal tokens'))))
    return
  }
  if (signal.aborted) return
  let list = loaded[0].tokens
  let confirm: string | undefined
  draw(content, tokensView(list, loaded[1], Date.now()))
  const box = content.querySelector('#token-list')!
  const notice = content.querySelector('#token-notice')!
  const secretBox = content.querySelector('#token-secret')!
  const repositories = content.querySelector<HTMLFieldSetElement>('#token-repositories')!

  function redraw(focus?: string) {
    draw(box, tokenList(list, Date.now(), confirm))
    if (focus) box.querySelector<HTMLElement>(focus)?.focus()
  }

  async function create(form: HTMLFormElement) {
    const data = new FormData(form)
    const status = form.querySelector('#token-status')!
    const button = form.querySelector<HTMLButtonElement>('button.primary')!
    let body: ReturnType<typeof tokenRequest>
    try {
      body = tokenRequest(field(data, 'purpose'), data.getAll('repository').map(String), field(data, 'days'), Date.now())
    } catch (error) {
      return draw(status, banner(problem(error, 'personal tokens')))
    }
    button.disabled = true
    status.replaceChildren()
    try {
      const { secret, ...token } = await api<Token>('/me/tokens', 'POST', body, signal)
      if (signal.aborted) return
      list = [...list, token]
      confirm = undefined
      form.reset()
      repositories.disabled = false
      redraw()
      draw(notice, h('span', {}, 'Created a ', token.purpose, ' token.'))
      if (secret) {
        draw(secretBox, secretBanner(secret))
        secretBox.querySelector<HTMLElement>('#secret-panel')?.focus()
      }
    } catch (error) {
      unlessSignedOut(error)
      if (!signal.aborted) draw(status, banner(problem(error, 'personal tokens')))
    } finally {
      button.disabled = false
    }
  }

  async function revoke(button: HTMLButtonElement, id: string) {
    button.disabled = true
    try {
      await api<void>('/tokens/' + encodeURIComponent(id), 'DELETE', undefined, signal)
    } catch (error) {
      unlessSignedOut(error)
      button.disabled = false
      if (!signal.aborted) draw(notice, banner(problem(error, 'token revocation')))
      return
    }
    if (signal.aborted) return
    const at = new Date().toISOString()
    list = list.map(t => t.id === id ? { ...t, revoked_at: at } : t)
    confirm = undefined
    redraw('#token-list-title')
    draw(notice, h('span', {}, 'Revoked token ', id, '.'))
  }

  function copy(button: HTMLButtonElement) {
    const source = content.querySelector('#' + CSS.escape(button.dataset.copy ?? ''))
    if (!source) return
    const text = source instanceof HTMLInputElement ? source.value : source.textContent ?? ''
    const write = navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject(new Error('no clipboard'))
    write.then(() => {
      button.textContent = 'Copied'
      draw(notice, h('span', {}, 'Copied to the clipboard.'))
    }, () => {
      if (source instanceof HTMLInputElement) source.select()
      else getSelection()?.selectAllChildren(source)
      draw(notice, h('span', {}, 'Copying is blocked here. The text is selected, so copy it with your keyboard.'))
    })
  }

  content.addEventListener('change', event => {
    if (event.target instanceof HTMLInputElement && event.target.name === 'purpose') {
      repositories.disabled = event.target.value !== 'pull'
    }
  }, { signal })
  content.addEventListener('submit', event => {
    if (!(event.target instanceof HTMLFormElement) || event.target.id !== 'token-create') return
    event.preventDefault()
    void create(event.target).catch(page.fail)
  }, { signal })
  content.addEventListener('click', event => {
    const button = event.target instanceof Element ? event.target.closest<HTMLButtonElement>('button') : null
    if (!button) return
    const { revoke: ask, revokeCancel: keep, revokeConfirm: sure } = button.dataset
    if (ask) {
      confirm = ask
      redraw(`[data-revoke-confirm="${CSS.escape(ask)}"]`)
    } else if (keep) {
      confirm = undefined
      redraw(`[data-revoke="${CSS.escape(keep)}"]`)
    } else if (sure) {
      void revoke(button, sure).catch(page.fail)
    } else if (button.dataset.copy) {
      copy(button)
    } else if (button.id === 'secret-done') {
      secretBox.replaceChildren()
      content.querySelector<HTMLElement>('#token-list-title')?.focus()
    }
  }, { signal })
}
