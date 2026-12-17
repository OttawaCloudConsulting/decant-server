// SPDX-License-Identifier: AGPL-3.0-or-later

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render, type Doc } from './render.ts';
import { h } from './tree.ts';

class FakeElement {
  readonly tag: string;
  readonly attrs: [string, string][] = [];
  readonly kids: unknown[] = [];
  constructor(tag: string) {
    this.tag = tag;
  }
  setAttribute(name: string, value: string): void {
    this.attrs.push([name, value]);
  }
  append(...kids: unknown[]): void {
    this.kids.push(...kids);
  }
}
const frozenDoc = {
  createElement: (tag: string) => Object.freeze(new FakeElement(tag)),
  createTextNode: (text: string) => ({ text }),
} as unknown as Doc;

test('text and attribute values stay strings, however much markup they hold', () => {
  const text = '<img src=x onerror=alert(1)>';
  const value = '"><svg onload=alert(1)>';
  const el = render(frozenDoc, h('p', { title: value }, text, h('b', {}, 'bold'))) as unknown as FakeElement;
  assert.equal(el.tag, 'p');
  assert.deepEqual(el.attrs, [['title', value]]);
  assert.deepEqual(el.kids[0], { text });
  assert.equal((el.kids[1] as FakeElement).tag, 'b');
  assert.deepEqual((el.kids[1] as FakeElement).kids, [{ text: 'bold' }]);
});

test('event handler and style attributes are refused', () => {
  for (const name of ['onclick', 'ONERROR', 'onLoad', 'style', 'Style']) {
    assert.throws(() => render(frozenDoc, h('div', { [name]: 'x' })), new RegExp(`attribute ${name}$`));
  }
});

test('the SVG namespace stops at the chart boundary', () => {
  const ns = 'http://www.w3.org/2000/svg';
  const doc = { ...frozenDoc, createElementNS: (space: string, name: string) => new FakeElement(space + ':' + name) } as unknown as Doc;
  const view = h('section', {}, h('svg', { viewBox: '0 0 10 10' }, h('g', {}, h('title', {}, 'Count'))), h('p'));
  const section = render(doc, view) as unknown as FakeElement;
  const [svg, p] = section.kids as FakeElement[];
  assert.equal(svg?.tag, ns + ':svg');
  assert.deepEqual(svg.attrs, [['viewBox', '0 0 10 10']]);
  const group = svg.kids[0] as FakeElement;
  assert.equal((group.kids[0] as FakeElement).tag, ns + ':title');
  assert.equal(p?.tag, 'p');
});
