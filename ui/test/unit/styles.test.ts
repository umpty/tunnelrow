import { expect, test } from 'vitest';
import base from '../../src/base.css?raw';
import page from '../../src/page.css?raw';

const sources = import.meta.glob('../../src/*.ts', {
  query: '?raw',
  import: 'default',
  eager: true,
});

test('every class in the styles is used', () => {
  const code = Object.values(sources).join('\n');
  const names = new Set(
    [...`${base}${page}`.matchAll(/\.([a-z][a-z-]*)/g)].map(([, name]) => name ?? ''),
  );
  const unused = [...names].filter((name) => !new RegExp(`['\` ]${name}['\` ]`).test(code));
  expect(unused).toEqual([]);
});
