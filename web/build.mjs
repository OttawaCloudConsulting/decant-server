// SPDX-License-Identifier: AGPL-3.0-or-later

import { build } from 'esbuild';
import { cpSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { fileURLToPath } from 'node:url';

const web = fileURLToPath(new URL('.', import.meta.url));
const dist = fileURLToPath(new URL('../internal/ui/dist/', import.meta.url));
rmSync(dist, { recursive: true, force: true });
const result = await build({
  absWorkingDir: web,
  entryPoints: ['src/main.ts', 'src/style.css'],
  bundle: true,
  minify: true,
  format: 'esm',
  target: 'es2022',
  outdir: `${dist}assets`,
  entryNames: '[name]-[hash]',
  metafile: true,
  legalComments: 'none',
  logLevel: 'warning',
});
cpSync(`${web}public`, dist, { recursive: true });
const built = Object.keys(result.metafile.outputs).map((p) => basename(p));
const asset = (ext) => {
  const names = built.filter((f) => f.endsWith(ext));
  if (names.length !== 1) throw new Error(`want one ${ext} output, got ${names.join(', ') || 'none'}`);
  return `/assets/${names[0]}`;
};
const html = readFileSync(`${web}index.html`, 'utf8')
  .replace('%JS%', () => asset('.js'))
  .replace('%CSS%', () => asset('.css'));
writeFileSync(`${dist}index.html`, html);
