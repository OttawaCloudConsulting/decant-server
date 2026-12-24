// SPDX-License-Identifier: AGPL-3.0-or-later

import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { agentSkillPanel, loadAgentSkill, setPlatform, shortcut } from './desktop.ts'
import type { Child, El } from './tree.ts'

function nodes(child: Child): El[] {
  return typeof child === 'string' ? [] : [child, ...child.kids.flatMap(nodes)]
}

function text(child: Child): string {
  return typeof child === 'string' ? child : child.kids.map(text).join('')
}

// The part of the DOM that the panel uses. A selector is a tag, [name] or [name=value].
class FakeElement {
  readonly attrs: Record<string, string> = {}
  kids: (FakeElement | string)[] = []
  open = false
  onclick: (() => Promise<void>) | null = null
  readonly tag: string
  constructor(tag: string) {
    this.tag = tag
  }
  setAttribute(name: string, value: string) {
    this.attrs[name] = value
  }
  append(...kids: (FakeElement | string)[]) {
    this.kids.push(...kids)
  }
  replaceChildren(...kids: (FakeElement | string)[]) {
    this.kids = kids
  }
  get textContent(): string {
    return this.kids.map(kid => typeof kid === 'string' ? kid : kid.textContent).join('')
  }
  set textContent(value: string) {
    this.kids = [value]
  }
  querySelectorAll(selector: string): FakeElement[] {
    const [, name, value] = /^\[([\w-]+)(?:=(\w+))?\]$/.exec(selector) ?? []
    const match = (el: FakeElement) => name ? name in el.attrs && (value === undefined || el.attrs[name] === value) : el.tag === selector
    return this.kids.flatMap(kid => typeof kid === 'string' ? [] : [...(match(kid) ? [kid] : []), ...kid.querySelectorAll(selector)])
  }
  querySelector(selector: string): FakeElement | null {
    return this.querySelectorAll(selector)[0] ?? null
  }
}

// copies is what ClipboardSetText answers; without it the app has no native clipboard.
async function open(t: TestContext, skillText: (name: string) => Promise<string>, copies?: boolean, signal = new AbortController().signal) {
  const copied: string[] = []
  const selected: FakeElement[] = []
  const saved = { document: globalThis.document, window: globalThis.window, clipboard: Object.getOwnPropertyDescriptor(navigator, 'clipboard') }
  globalThis.document = {
    createElement: (tag: string) => new FakeElement(tag),
    createElementNS: (_: string, tag: string) => new FakeElement(tag),
    createTextNode: (value: string) => value,
  } as unknown as Document
  globalThis.window = {
    go: { main: { AgentSkill: { Text: skillText } } },
    ...(copies === undefined ? {} : { runtime: { ClipboardSetText: async (value: string) => (copied.push(value), copies) } }),
    getSelection: () => ({ selectAllChildren: (el: FakeElement) => selected.push(el) }),
  } as unknown as Window & typeof globalThis
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async () => { throw new Error('denied') } } })
  t.after(() => {
    globalThis.document = saved.document
    globalThis.window = saved.window
    if (saved.clipboard) Object.defineProperty(navigator, 'clipboard', saved.clipboard)
    else Reflect.deleteProperty(navigator, 'clipboard')
  })
  const panel = new FakeElement('div')
  await loadAgentSkill(panel as unknown as HTMLElement, signal)
  return { panel, copied, selected }
}

const names = ['decant', 'decant-vulnerabilities']
const labels = ['install skill', 'vulnerability skill']
const skillText = async (name: string) => `# ${name}\nhttp://127.0.0.1:15432/`

test('Coding agent offers both skills, each with its own preview and Copy button', () => {
  const panel = agentSkillPanel(['first text', 'second text'])
  assert.match(text(panel), /^Coding agent/)
  const skills = nodes(panel).filter(n => 'data-skill' in n.attrs)
  assert.deepEqual(skills.map(s => s.attrs['data-skill']), names)
  assert.deepEqual(skills.map(s => nodes(s).filter(n => n.tag === 'button').map(text)), [['Copy install skill'], ['Copy vulnerability skill']])
  assert.ok(nodes(panel).filter(n => n.tag === 'button').every(b => b.attrs.type === 'button' && !('aria-label' in b.attrs)))
  assert.deepEqual(skills.map(s => nodes(s).filter(n => n.tag === 'summary').map(text)), [['Preview install skill'], ['Preview vulnerability skill']])
  assert.deepEqual(skills.map(s => nodes(s).filter(n => n.tag === 'details').map(d => text(nodes(d).find(n => n.tag === 'pre')!))), [['first text'], ['second text']])
  assert.deepEqual(skills.map(s => text(nodes(s).find(n => n.tag === 'h3')!)), ['Install and pull through Decant', 'Report and fix vulnerabilities'])
  assert.equal(nodes(panel).filter(n => n.attrs.role === 'status').length, 1)
})

test('each Copy button copies its own skill with the gateway port from the app', async t => {
  const asked: string[] = []
  const { panel, copied, selected } = await open(t, name => (asked.push(name), skillText(name)), true)
  assert.deepEqual(asked, names)
  const skills = panel.querySelectorAll('[data-skill]')
  assert.deepEqual(skills.map(s => s.querySelector('pre')!.textContent), await Promise.all(names.map(skillText)))
  for (const i of [1, 0]) {
    await skills[i]!.querySelector('button')!.onclick!()
    assert.equal(copied.at(-1), await skillText(names[i]!))
    assert.equal(panel.querySelector('[role=status]')!.textContent, `Copied the ${labels[i]}. Paste it into your coding agent with Command-V.`)
  }
  assert.equal(copied.length, 2)
  assert.deepEqual([skills.map(s => s.querySelector('details')!.open), selected], [[false, false], []])
})

test('a failed copy opens and selects only the preview of the skill that was chosen', async t => {
  for (const copies of [false, undefined]) {
    for (const i of [0, 1]) {
      const { panel, selected } = await open(t, skillText, copies)
      const skills = panel.querySelectorAll('[data-skill]')
      await skills[i]!.querySelector('button')!.onclick!()
      assert.deepEqual(skills.map(s => s.querySelector('details')!.open), [i === 0, i === 1])
      assert.deepEqual(selected, [skills[i]!.querySelector('pre')])
      assert.equal(selected[0]!.textContent, await skillText(names[i]!))
      assert.equal(panel.querySelector('[role=status]')!.textContent, `Selected the ${labels[i]}. Press Command-C to copy.`)
    }
  }
})

test('a skill that does not load replaces the panel with one error', async t => {
  const failures: ((name: string) => Promise<string>)[] = [
    async () => { throw new Error('unknown agent skill') },
    async name => name === 'decant' ? skillText(name) : Promise.reject(new Error('unknown agent skill')),
    async name => name === 'decant' ? '' : skillText(name),
  ]
  for (const failure of failures) {
    const { panel } = await open(t, failure, true)
    assert.equal(panel.querySelector('[role=alert]')?.textContent, 'Could not load the built-in agent skills. Restart Decant to try again.')
    assert.deepEqual(panel.querySelectorAll('button'), [])
  }
  const left = new AbortController()
  left.abort()
  for (const answer of [skillText, failures[0]!]) {
    assert.deepEqual((await open(t, answer, true, left.signal)).panel.kids, [])
  }
})

for (const platform of ['linux', 'windows']) test(platform + ' names Ctrl in copy hints', async t => {
  setPlatform(platform)
  t.after(() => setPlatform())
  const { panel } = await open(t, skillText, true)
  await panel.querySelectorAll('[data-skill]')[0]!.querySelector('button')!.onclick!()
  assert.equal(panel.querySelector('[role=status]')!.textContent, `Copied the ${labels[0]}. Paste it into your coding agent with Ctrl+V.`)
  const failed = await open(t, skillText, false)
  await failed.panel.querySelectorAll('[data-skill]')[0]!.querySelector('button')!.onclick!()
  assert.equal(failed.panel.querySelector('[role=status]')!.textContent, `Selected the ${labels[0]}. Press Ctrl+C to copy.`)
})

test('desktop shortcuts follow the platform', t => {
  t.after(() => setPlatform())
  const press = (key: string, mods: Partial<KeyboardEvent> = {}) =>
    shortcut({ key, metaKey: false, ctrlKey: false, altKey: false, shiftKey: false, ...mods } as KeyboardEvent)
  for (const platform of [undefined, 'darwin']) {
    setPlatform(platform)
    assert.deepEqual([press(',', { metaKey: true }), press('[', { metaKey: true }), press(']', { metaKey: true })], ['settings', 'back', 'forward'])
    assert.deepEqual([press(',', { ctrlKey: true }), press('ArrowLeft', { altKey: true }), press(',', { metaKey: true, shiftKey: true }), press(',')], [undefined, undefined, undefined, undefined])
  }
  for (const platform of ['linux', 'windows']) {
    setPlatform(platform)
    assert.deepEqual([press(',', { ctrlKey: true }), press('ArrowLeft', { altKey: true }), press('ArrowRight', { altKey: true })], ['settings', 'back', 'forward'])
    assert.deepEqual([press(',', { metaKey: true }), press('[', { metaKey: true }), press(',', { ctrlKey: true, altKey: true }), press('ArrowLeft', { altKey: true, shiftKey: true }), press('ArrowLeft')], [undefined, undefined, undefined, undefined, undefined])
  }
})
