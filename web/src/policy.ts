// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, ApiError } from './api.ts'
import type { Repositories } from './decisions.ts'
import { ruleDraft } from './rule-draft.ts'
import { draw, field, type Page } from './request-page.ts'
import {
  deleteForm, draftHint, dryRunFailure, dryRunView, problem, ruleForm, ruleFrom, rulesView, ruleTable, targetFields, unresolvedFields,
  type DryRun, type Proposal, type Rule, type RuleList, type TargetField,
} from './rules.ts'
import { cacheControls, cacheSize, loadSettings, nextGenerationTag, rowsOf, saved, saveFailure, saveSettings, settingsFrom, settingsView, updateView, type SettingsForm, type UpdateStatus } from './settings.ts'
import { render } from './render.ts'
import { h } from './tree.ts'

export async function policyPage(page: Page, path: string) {
  if (path === '/settings') await settingsPage(page)
  else await rulesPage(page)
}

function expired(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401
}

function byId(id: string): HTMLElement {
  return document.getElementById(id)!
}

function repositories(signal: AbortSignal) {
  return api<Repositories>('/repositories', 'GET', undefined, signal)
}

async function rulesPage(page: Page) {
  const { me, signal, fail } = page
  const content = byId('content')
  let draft = ruleDraft(location.search)
  const [list, config] = await Promise.all([api<RuleList>('/rules', 'GET', undefined, signal), repositories(signal)])
  if (signal.aborted) return
  let rules = list.rules
  let removing: Rule | undefined
  let previewed: Proposal | undefined
  let previewRevision = 0
  let running = false
  draw(content, rulesView(me, rules, config, draft))
  if (draft) {
    const form = byId('rule-form')
    form.focus({ preventScroll: true })
    form.scrollIntoView({ block: 'start' })
  }

  function propose(rule?: Rule) {
    removing = rule
    if (draft) {
      draft = undefined
      history.replaceState(null, '', '/rules')
    }
    invalidate()
    draw(byId('proposal'), rule ? deleteForm(rule) : ruleForm(me, config))
    byId('rule-status').replaceChildren()
    if (rule) byId('proposal').querySelector('button')?.focus()
  }

  function invalidate() {
    previewRevision++
    previewed = undefined
    byId('dry-run').replaceChildren()
  }

  // checkDraft marks the target fields that a draft still needs, and allows Dry-run once there are none.
  function checkDraft(form: HTMLFormElement) {
    if (!draft) return
    const data = new FormData(form)
    const value = (name: string) => field(data, name)
    const missing = unresolvedFields(value, config)
    for (const name of Object.keys(targetFields) as TargetField[]) {
      const control = form.querySelector(`[name="${name}"]`)!
      if (missing.includes(name)) control.setAttribute('aria-invalid', 'true')
      else control.removeAttribute('aria-invalid')
    }
    const hint = draftHint(value, config)
    const box = byId('draft-hint')
    if (box.textContent !== hint) box.replaceChildren(...(hint ? [render(document, h('p', { class: 'warning' }, hint))] : []))
    form.querySelector<HTMLButtonElement>('button.primary')!.disabled = running || missing.length > 0
  }

  async function dryRun(form: HTMLFormElement) {
    const data = new FormData(form)
    let proposal: Proposal
    try {
      proposal = form.dataset.mode === 'delete' && removing?.id ? { delete: removing.id } : { add: ruleFrom(name => field(data, name), draft && config) }
    } catch (err) {
      draw(byId('dry-run'), dryRunFailure(err))
      return
    }
    const ticket = ++previewRevision
    const button = form.querySelector<HTMLButtonElement>('button.primary')!
    button.disabled = true
    running = true
    draw(byId('dry-run'), h('p', { class: 'panel' }, 'Running the dry-run…'))
    try {
      const run = await api<DryRun>('/rules/dry-run', 'POST', proposal, signal)
      if (signal.aborted || ticket !== previewRevision) return
      previewed = proposal
      draw(byId('dry-run'), dryRunView(me, run))
    } catch (err) {
      if (expired(err)) return fail(err)
      if (!signal.aborted && ticket === previewRevision) draw(byId('dry-run'), dryRunFailure(err))
    } finally {
      running = false
      button.disabled = false
      checkDraft(form)
    }
  }

  async function commit(button: HTMLButtonElement) {
    const proposal = previewed
    if (!proposal) return
    button.disabled = true
    try {
      if ('add' in proposal) {
        rules = [...rules, await api<Rule>('/rules', 'POST', proposal.add, signal)]
      } else {
        await api('/rules/' + encodeURIComponent(proposal.delete), 'DELETE', undefined, signal)
        rules = rules.filter(rule => rule.id !== proposal.delete)
      }
    } catch (err) {
      if (expired(err)) return fail(err)
      button.disabled = false
      if (!signal.aborted) draw(byId('commit-status'), h('p', { class: 'error', role: 'alert' }, problem(err)))
      return
    }
    if (signal.aborted) return
    draw(byId('rule-list'), ruleTable(me, rules))
    propose()
    draw(byId('rule-status'), h('p', { class: 'saved', role: 'status' }, 'add' in proposal ? 'Rule added.' : 'Rule deleted.'))
  }

  async function refresh(button: HTMLButtonElement) {
    button.disabled = true
    try {
      const next = await api<RuleList>('/rules', 'GET', undefined, signal)
      if (signal.aborted) return
      rules = next.rules
      draw(byId('rule-list'), ruleTable(me, rules))
      if (removing && !rules.some(rule => rule.id === removing?.id)) propose()
    } finally {
      button.disabled = false
    }
  }

  content.addEventListener('submit', event => {
    if (!(event.target instanceof HTMLFormElement) || event.target.id !== 'rule-form') return
    event.preventDefault()
    void dryRun(event.target).catch(fail)
  }, { signal })
  for (const type of ['input', 'change']) content.addEventListener(type, event => {
    const form = event.target instanceof Element ? event.target.closest<HTMLFormElement>('#rule-form') : null
    if (!form) return
    if (type === 'input') invalidate()
    checkDraft(form)
  }, { signal })
  content.addEventListener('click', event => {
    const button = event.target instanceof Element ? event.target.closest('button') : null
    if (!button) return
    if (button.dataset.delete !== undefined) propose(rules[Number(button.dataset.delete)])
    else if (button.id === 'new-rule') propose()
    else if (button.id === 'commit') void commit(button).catch(fail)
    else if (button.id === 'refresh-rules') void refresh(button).catch(fail)
  }, { signal })
}

async function settingsPage(page: Page) {
  const { me, signal, fail } = page
  const content = byId('content')
  const [loaded, config] = await Promise.all([loadSettings(signal), repositories(signal)])
  if (signal.aborted) return
  let settings = loaded.data
  let etag = loaded.etag
  let updates: UpdateStatus | undefined
  let poll: ReturnType<typeof setTimeout> | undefined
  let usageRead = 0
  signal.addEventListener('abort', () => clearTimeout(poll), { once: true })
  draw(content, settingsView(me, settings, config))
  if (me.desktop) {
    void updateStep('GET', '/update')
    void cacheUsage()
  }

  // cacheUsage reads the cache's size and shows it. Only the newest read's answer is shown.
  async function cacheUsage() {
    if (signal.aborted) return
    const read = ++usageRead
    const show = (usage?: number | 'failed') => { byId('cache-size').textContent = cacheSize(usage) }
    show()
    try {
      const { size_bytes } = await api<{ size_bytes: number }>('/cache/usage', 'GET', undefined, signal)
      if (!signal.aborted && read === usageRead) show(size_bytes)
    } catch (err) {
      if (signal.aborted || read !== usageRead) return
      if (expired(err)) return fail(err)
      show('failed')
    }
  }

  // updateStep asks the app about its update, and shows the answer. While a download runs it asks again.
  async function updateStep(method: 'GET' | 'POST', path: string) {
    clearTimeout(poll)
    try {
      updates = await api<UpdateStatus>(path, method, undefined, signal)
    } catch (err) {
      if (signal.aborted) return
      if (expired(err)) return fail(err)
      if (err instanceof ApiError && err.status === 404) return byId('update').replaceChildren()
      // The app refused a step. It keeps the reason with its own status.
      const reason = err instanceof ApiError ? err.message : 'Could not reach Decant. Restart it to try again.'
      try {
        updates = { ...await api<UpdateStatus>('/update', 'GET', undefined, signal), error: reason }
      } catch {
        updates = { current: updates?.current ?? '', state: 'unknown', error: reason }
      }
    }
    if (signal.aborted) return
    const panel = document.getElementById('update')
    if (!panel) return
    draw(panel, updateView(updates))
    if (updates?.state === 'downloading') poll = setTimeout(() => void updateStep('GET', '/update'), 500)
  }

  async function reload() {
    const next = await loadSettings(signal)
    if (signal.aborted) return
    settings = next.data
    etag = next.etag
    draw(content, settingsView(me, settings, config, updates))
    draw(byId('settings-status'), h('p', { class: 'saved', role: 'status' }, 'Settings reloaded.'))
    if (me.desktop) void cacheUsage()
  }

  async function save(form: HTMLFormElement) {
    const enabled = new Set(Array.from(form.querySelectorAll('fieldset:enabled'), group => group.id))
    const read: SettingsForm['read'] = name => {
      const control = form.elements.namedItem(name)
      if (!(control instanceof HTMLInputElement || control instanceof HTMLSelectElement) || control.matches(':disabled')) return undefined
      return control instanceof HTMLInputElement && control.type === 'checkbox' ? control.checked : control.value
    }
    const body = settingsFrom(settings, rowsOf(settings, config), { enabled, read })
    try {
      await saveSettings(body, etag, signal)
      if (signal.aborted) return
      settings = body
      etag = nextGenerationTag(etag)
      draw(byId('settings-status'), saved())
    } catch (err) {
      if (expired(err)) return fail(err)
      if (!signal.aborted) draw(byId('settings-status'), saveFailure(err, problem(err)))
    }
  }

  async function purge() {
    const controls = byId('cache-controls')
    const status = byId('cache-status')
    controls.replaceChildren()
    status.textContent = 'Clearing cache…'
    try {
      const { removed_bytes, skipped } = await api<{ removed_bytes: number; skipped: number }>('/cache/purge', 'POST', undefined, signal)
      const size = removed_bytes >= 1e9 ? (removed_bytes / 1e9).toFixed(2) + ' GB'
        : removed_bytes >= 1e6 ? (removed_bytes / 1e6).toFixed(2) + ' MB'
          : removed_bytes >= 1e3 ? (removed_bytes / 1e3).toFixed(1) + ' KB' : removed_bytes + ' bytes'
      status.textContent = skipped
        ? `Removed ${size}. Skipped ${skipped} cache ${skipped === 1 ? 'entry' : 'entries'} that Decant could not safely remove.`
        : removed_bytes ? 'Cache cleared. Removed ' + size + '.' : 'Cache is empty.'
    } catch (err) {
      status.textContent = err instanceof ApiError && err.status === 409
        ? 'A pull, scan or purge is in progress. Try again when it finishes.'
        : 'Could not clear the cache. Check that the cache folder is accessible and belongs to this installation.'
    } finally {
      draw(controls, cacheControls())
      void cacheUsage()
    }
  }

  let busy = false
  async function update(action: () => Promise<void>) {
    if (busy) return
    busy = true
    const buttons = content.querySelectorAll<HTMLButtonElement>('#save-settings, [data-reload], [data-cache]')
    buttons.forEach(button => { button.disabled = true })
    try {
      await action()
    } finally {
      buttons.forEach(button => { button.disabled = false })
      busy = false
    }
  }

  content.addEventListener('submit', event => {
    if (!(event.target instanceof HTMLFormElement) || event.target.id !== 'settings-form') return
    event.preventDefault()
    const form = event.target
    void update(() => save(form)).catch(fail)
  }, { signal })
  content.addEventListener('click', event => {
    const button = event.target instanceof Element ? event.target.closest('button') : null
    if (button?.hasAttribute('data-reload')) void update(reload).catch(fail)
    const step = button?.dataset.update
    if (me.desktop && step && !button?.disabled) {
      if (button) button.disabled = true
      void updateStep('POST', step === 'check' ? '/update/check' : '/update/' + step)
      return
    }
    const action = button?.dataset.cache
    if (!me.desktop || !action || busy) return
    if (action === 'confirm') return void update(purge).catch(fail)
    byId('cache-status').replaceChildren()
    const controls = byId('cache-controls')
    draw(controls, cacheControls(action === 'ask'))
    controls.querySelector('button')?.focus()
  }, { signal })
}
