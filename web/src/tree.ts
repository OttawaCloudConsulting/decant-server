// SPDX-License-Identifier: AGPL-3.0-or-later

export type Child = El | string;

export interface El {
  readonly tag: string;
  readonly attrs: Readonly<Record<string, string>>;
  readonly kids: readonly Child[];
}

export function h(tag: string, attrs: Readonly<Record<string, string>> = {}, ...kids: Child[]): El {
  return { tag, attrs, kids };
}
