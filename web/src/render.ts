// SPDX-License-Identifier: AGPL-3.0-or-later

import type { Child } from './tree.ts';

const inlineBlockedByCSP = /^(on|style$)/i;

export type Doc = Pick<Document, 'createElement' | 'createElementNS' | 'createTextNode'>;

export function render(doc: Doc, node: Child, inSvg = false): Node {
  if (typeof node === 'string') return doc.createTextNode(node);
  const svg = inSvg || node.tag === 'svg';
  const el = svg ? doc.createElementNS('http://www.w3.org/2000/svg', node.tag) : doc.createElement(node.tag);
  for (const [name, value] of Object.entries(node.attrs)) {
    if (inlineBlockedByCSP.test(name)) throw new Error(`render: <${node.tag}> may not have the attribute ${name}`);
    el.setAttribute(name, value);
  }
  el.append(...node.kids.map((kid) => render(doc, kid, svg)));
  return el;
}
