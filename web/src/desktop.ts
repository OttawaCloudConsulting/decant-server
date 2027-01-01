// SPDX-License-Identifier: AGPL-3.0-or-later

import { api, type Health } from './api.ts'
import { ecosystemNames, type Repositories } from './decisions.ts'
import { icon } from './icons.ts'
import { draw, type Page } from './request-page.ts'
import { banner } from './shell.ts'
import { h } from './tree.ts'

declare global {
  interface Window {
    go?: { main: { AgentSkill: { Text(name: string): Promise<string> } } }
    runtime?: {
      ClipboardSetText(text: string): Promise<boolean>
      BrowserOpenURL(url: string): void
      EventsOn(event: string, callback: () => void): () => void
    }
  }
}

// The desktop account names the operating system, because only a Mac has a Command key.
let platform = 'darwin'

export function setPlatform(value = 'darwin') {
  platform = value
}

function keys(letter: string) {
  return (platform === 'darwin' ? 'Command-' : 'Ctrl+') + letter
}

// shortcut maps a key press to a desktop command. macOS uses Command-, for Settings and Command-[
// and Command-] for Back and Forward. Linux and Windows use Ctrl+, and Alt+Left and Alt+Right.
export function shortcut(event: KeyboardEvent): 'settings' | 'back' | 'forward' | undefined {
  if (event.shiftKey) return undefined
  if (platform !== 'darwin') {
    if (event.key === ',' && event.ctrlKey && !event.metaKey && !event.altKey) return 'settings'
    if ((event.key === 'ArrowLeft' || event.key === 'ArrowRight') && event.altKey && !event.ctrlKey && !event.metaKey)
      return event.key === 'ArrowLeft' ? 'back' : 'forward'
    return undefined
  }
  if (!event.metaKey || event.ctrlKey || event.altKey) return undefined
  if (event.key === ',') return 'settings'
  if (event.key === '[' || event.key === ']') return event.key === '[' ? 'back' : 'forward'
  return undefined
}

export async function copyText(value: string) {
  if (window.runtime) {
    if (!await window.runtime.ClipboardSetText(value)) throw new Error()
  } else await navigator.clipboard.writeText(value)
}

const agentSkills = [
  { name: 'decant', label: 'install skill', title: 'Install and pull through Decant',
    about: 'Use Decant for package installs and Docker pulls.' },
  { name: 'decant-vulnerabilities', label: 'vulnerability skill', title: 'Report and fix vulnerabilities',
    about: 'Report known vulnerabilities in this project’s dependencies and images, then fix them.' },
]

// texts holds each skill's text in the order of agentSkills.
export function agentSkillPanel(texts: string[]) {
  return h('section', { class: 'panel stack agent-skill' },
    h('h2', {}, icon('terminal'), 'Coding agent'),
    h('p', {}, 'Paste a skill into your agent’s chat.'),
    ...agentSkills.map(({ name, label, title, about }, i) => h('div', { class: 'stack', 'data-skill': name },
      h('div', { class: 'dash-head' }, h('h3', {}, title),
        h('button', { type: 'button', class: 'primary' }, 'Copy ' + label)),
      h('p', {}, about),
      h('details', {}, h('summary', {}, 'Preview ' + label), h('pre', { tabindex: '0' }, texts[i]!)))),
    h('small', { role: 'status' }))
}

export async function loadAgentSkill(panel: HTMLElement, signal: AbortSignal) {
  let texts: string[]
  try {
    texts = await Promise.all(agentSkills.map(skill => window.go!.main.AgentSkill.Text(skill.name)))
    if (!texts.every(Boolean)) throw new Error()
  } catch {
    if (!signal.aborted) draw(panel, banner('Could not load the built-in agent skills. Restart Decant to try again.'))
    return
  }
  if (signal.aborted) return
  draw(panel, agentSkillPanel(texts))
  const status = panel.querySelector<HTMLElement>('[role=status]')!
  panel.querySelectorAll<HTMLElement>('[data-skill]').forEach((skill, i) => {
    const label = agentSkills[i]!.label
    skill.querySelector('button')!.onclick = async () => {
      try {
        await copyText(texts[i]!)
        status.textContent = 'Copied the ' + label + '. Paste it into your coding agent with ' + keys('V') + '.'
      } catch {
        skill.querySelector('details')!.open = true
        window.getSelection()?.selectAllChildren(skill.querySelector('pre')!)
        status.textContent = 'Selected the ' + label + '. Press ' + keys('C') + ' to copy.'
      }
    }
  })
}

const clients: Record<string, [string, string]> = {
  oci: ['Docker Hub example', 'library/alpine:3.22'],
  npm: ['npm registry', ''],
  pypi: ['pip index', 'simple/'],
  maven: ['Maven mirror', ''],
  nuget: ['NuGet source', 'v3/index.json'],
  go: ['Go proxy', ''],
  rubygems: ['RubyGems source', ''],
  cargo: ['Cargo registry', ''],
  composer: ['Composer repository', ''],
}

function scannerStatus(state?: string) {
  switch (state) {
    case 'active': return h('small', { class: 'complete' }, 'Trivy active')
    case 'stale': return h('small', {}, 'Trivy database stale')
    case 'unavailable': return h('small', {}, 'Trivy unavailable')
    default: return h('small', {}, 'Scans require Trivy')
  }
}

export function gatewayPanel(config: Repositories, health: Health) {
  return h('section', { class: 'panel stack gateway' },
    h('div', { class: 'dash-head' }, h('h2', {}, icon('pulse'), 'Local gateway'),
      h('strong', { class: 'listening' }, 'Listening')),
    h('p', {}, 'While Decant is open, any app on this computer can pull packages and images without signing in.'),
    ...config.repositories.map(({ id, ecosystem }) => {
      const [label, suffix] = clients[ecosystem] ?? [ecosystemNames[ecosystem] ?? ecosystem, '']
      const image = ecosystem === 'oci'
      const base = image ? 'docker pull ' + new URL(config.gateway_url).host
        : ecosystem === 'cargo' ? 'sparse+' + config.gateway_url : config.gateway_url
      const value = base + '/' + id + '/' + suffix
      const feed = health.ecosystems[ecosystem]
      return h('div', { class: 'endpoint' },
        h('strong', {}, label),
        image ? scannerStatus(feed?.state)
          : h('small', { class: feed?.state ?? 'unavailable' }, 'Advisories ', feed?.state ?? 'unavailable'),
        h('code', { id: 'url-' + id }, value),
        h('button', { type: 'button', 'data-url': id, 'aria-label': 'Copy ' + label + (image ? ' command' : ' URL') }, 'Copy'))
    }),
    h('small', { role: 'status' }, 'Choose Refresh to check advisory coverage.'))
}

export async function loadGateway(panel: HTMLElement, { signal }: Page) {
  try {
    const [config, health] = await Promise.all([
      api<Repositories>('/repositories', 'GET', undefined, signal),
      api<Health>('/health', 'GET', undefined, signal),
    ])
    if (signal.aborted) return
    draw(panel, gatewayPanel(config, health))
  } catch {
    if (!signal.aborted) draw(panel, banner('Could not load local endpoints. Choose Refresh to try again.'))
    return
  }
  panel.onclick = async event => {
    const button = event.target instanceof Element && event.target.closest<HTMLButtonElement>('[data-url]')
    if (!button) return
    const field = panel.querySelector<HTMLElement>('#url-' + button.dataset.url)!
    const value = field.textContent!
    const status = panel.querySelector<HTMLElement>('[role=status]')!
    try {
      await copyText(value)
      status.textContent = field.parentElement?.querySelector('strong')?.textContent + ' copied.'
    } catch {
      window.getSelection()?.selectAllChildren(field)
      status.textContent = 'Text selected. Press ' + keys('C') + ' to copy.'
    }
  }
}
