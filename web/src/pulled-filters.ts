// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Row } from './developer-report.ts'
import { h, type El } from './tree.ts'

export const severityOrder = ['critical', 'high', 'medium', 'low', 'unrated', 'none'] as const
const effects = ['allow', 'warn', 'block']
const natural = new Intl.Collator('en', { numeric: true, sensitivity: 'base' })

export function fixes(r: Row): string {
  return [...new Set(r.decision.findings.flatMap(f => f.fixed_in ?? []))].join(', ')
}

const keys = {
  Package: (r: Row) => r.package.name,
  Version: (r: Row) => r.version,
  Severity: (r: Row) => -(severityOrder as readonly string[]).indexOf(r.severity),
  Decision: (r: Row) => r.decision.effect,
  Findings: (r: Row) => r.decision.findings.length,
  'Fixed in': fixes,
  'Last served': (r: Row) => r.last_served_at ? Date.parse(r.last_served_at) : 0,
  Served: (r: Row) => r.served ?? 0,
}

type Column = keyof typeof keys
export interface Filter {
  query: string
  exact?: boolean
  severities: string[]
  decisions?: string[]
  sort?: { column: Column; direction: 'ascending' | 'descending' }
  page: number
}

function matchesChoices(r: Row, filter: Filter): boolean {
  return (!filter.severities.length || filter.severities.includes(r.severity)) &&
    (!filter.decisions?.length || filter.decisions.includes(r.decision.effect))
}

export function matchingRows(versions: Row[], filter: Filter): Row[] {
  const query = filter.query.trim().toLowerCase()
  const rows = versions.filter(r => matchesChoices(r, filter) && (filter.exact ? r.package.name === filter.query
    : !query || (r.package.name + '@' + r.version).toLowerCase().includes(query)))
  if (filter.sort) {
    const key = keys[filter.sort.column]
    const sign = filter.sort.direction === 'ascending' ? 1 : -1
    rows.sort((a, b) => {
      const x = key(a), y = key(b)
      return sign * (typeof x === 'number' && typeof y === 'number' ? x - y : natural.compare(String(x), String(y)))
    })
  }
  return rows
}

export function suggestions(versions: Row[], filter: Filter): string[] {
  const query = filter.query.trim().toLowerCase()
  const names = new Set<string>()
  for (const r of versions) {
    if (matchesChoices(r, filter) && r.package.name.toLowerCase().includes(query)) names.add(r.package.name)
  }
  return [...names].sort(natural.compare).slice(0, 10)
}

function packageSearch(id: string, filter: Filter): El {
  return h('div', { class: 'package-search' },
    h('label', { for: id }, 'Package'),
    h('input', { id, type: 'search', value: filter.query, autocomplete: 'off', spellcheck: 'false',
      ...(id === 'column-package' ? { autofocus: '' } : {}),
      role: 'combobox', 'aria-autocomplete': 'list', 'aria-controls': id + '-options', 'aria-expanded': 'false' }),
    h('ul', { id: id + '-options', role: 'listbox', 'aria-label': 'Packages', hidden: '' }))
}

function choices(field: 'severities' | 'decisions', filter: Filter): El {
  const severity = field === 'severities'
  return h('fieldset', { class: 'report-choices' }, h('legend', {}, severity ? 'Severity' : 'Decision'),
    ...(severity ? severityOrder : effects).map(value => h('label', {},
      h('input', { type: 'checkbox', name: field, value, ...(filter[field]?.includes(value) ? { checked: '' } : {}) }),
      h('span', { class: severity ? 'severity ' + value : 'effect-' + value }, value))))
}

export function pulledControls(filter: Filter): El {
  return h('div', { class: 'line pulled-filters', role: 'search', 'aria-label': 'Filter versions' },
    packageSearch('filter-package', filter), choices('severities', filter))
}

export function pulledHeadings(filter: Filter): El[] {
  return Object.keys(keys).map(column => {
    const panel = column === 'Package' ? packageSearch('column-package', filter)
      : column === 'Severity' ? choices('severities', filter) : column === 'Decision' ? choices('decisions', filter) : null
    const id = 'options-' + column
    return h('th', { scope: 'col' },
      h('div', { class: 'column-tools' },
        h('button', { type: 'button', 'data-sort': column, 'aria-label': column, title: column === 'Findings' ? 'Sort by number of findings' : 'Sort by ' + column }, column),
        ...(panel ? [
          h('button', { type: 'button', popovertarget: id, 'aria-label': 'Filter by ' + column, title: 'Filter by ' + column }),
          h('div', { id, popover: 'auto', class: 'column-filter' }, panel),
        ] : [])))
  })
}

function autocomplete(input: HTMLInputElement, versions: Row[], filter: Filter, update: () => void) {
  const list = input.nextElementSibling as HTMLElement
  function close() {
    list.hidden = true
    input.setAttribute('aria-expanded', 'false')
    input.removeAttribute('aria-activedescendant')
  }
  function select(name: string) {
    filter.query = name
    filter.exact = true
    close()
    update()
    input.closest<HTMLElement>('[popover]')?.hidePopover()
  }
  function show() {
    close()
    const names = suggestions(versions, filter)
    if (!names.length) return
    list.replaceChildren(...names.map((name, i) => {
      const option = document.createElement('li')
      option.id = list.id + '-' + i
      option.setAttribute('role', 'option')
      option.textContent = name
      option.onmousedown = event => event.preventDefault()
      option.onclick = () => select(name)
      return option
    }))
    list.scrollTop = 0
    list.hidden = false
    input.setAttribute('aria-expanded', 'true')
  }
  input.oninput = () => {
    filter.query = input.value
    filter.exact = false
    update()
    if (input.value.trim() || input.closest('[popover]')) show()
    else close()
  }
  input.onblur = close
  input.onfocus = () => {
    if (input.value || input.closest('[popover]')) show()
  }
  input.onkeydown = event => {
    if (event.key === 'Escape' && !list.hidden) {
      event.preventDefault()
      close()
      return
    }
    const active = list.hidden ? null : list.querySelector('[aria-selected="true"]')
    if (event.key === 'Enter' && !list.hidden && active) {
      event.preventDefault()
      select(active.textContent)
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
    event.preventDefault()
    if (list.hidden) show()
    if (list.hidden) return
    const next = event.key === 'ArrowDown' ? active?.nextElementSibling ?? list.firstElementChild
      : active?.previousElementSibling ?? list.lastElementChild
    active?.removeAttribute('aria-selected')
    next!.setAttribute('aria-selected', 'true')
    input.setAttribute('aria-activedescendant', next!.id)
    next!.scrollIntoView({ block: 'nearest' })
  }
}

export function bindPulledFilters(content: HTMLElement, versions: Row[], filter: Filter, redraw: () => void) {
  const searches = content.querySelectorAll<HTMLInputElement>('.package-search input')
  const checks = content.querySelectorAll<HTMLInputElement>('.report-choices input')
  const bars = content.querySelectorAll<HTMLButtonElement>('[data-level]')
  const headings = content.querySelectorAll<HTMLButtonElement>('[data-sort]')
  function sync() {
    for (const input of searches) if (input.value !== filter.query) input.value = filter.query
    for (const input of checks) input.checked = !!filter[input.name as 'severities' | 'decisions']?.includes(input.value)
    for (const bar of bars) bar.setAttribute('aria-pressed', String(filter.severities.includes(bar.dataset.level!)))
    for (const button of headings) {
      const column = button.dataset.sort!
      const th = button.closest('th')!
      if (column === filter.sort?.column) th.setAttribute('aria-sort', filter.sort.direction)
      else th.removeAttribute('aria-sort')
      const trigger = th.querySelector('[popovertarget]')
      if (!trigger) continue
      const value = column === 'Package' ? filter.query.trim() : column === 'Severity' ? filter.severities.join(', ') : filter.decisions?.join(', ')
      trigger.classList.toggle('active', !!value)
      trigger.setAttribute('title', 'Filter by ' + column + (value ? ' (' + value + ')' : ''))
    }
  }
  function update() {
    filter.page = 0
    sync()
    redraw()
  }
  for (const input of searches) autocomplete(input, versions, filter, update)
  for (const input of checks) input.onchange = () => {
    const field = input.name as 'severities' | 'decisions'
    const selected = filter[field] ?? []
    filter[field] = input.checked ? [...selected, input.value] : selected.filter(v => v !== input.value)
    update()
  }
  for (const bar of bars) bar.onclick = () => {
    const level = bar.dataset.level!
    filter.severities = filter.severities.length === 1 && filter.severities[0] === level ? [] : [level]
    update()
  }
  for (const button of headings) button.onclick = () => {
    const column = button.dataset.sort as Column
    const descending = filter.sort?.column === column && filter.sort.direction === 'ascending'
    filter.sort = { column, direction: descending ? 'descending' : 'ascending' }
    update()
  }
  sync()
}
