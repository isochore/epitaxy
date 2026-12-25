// SPDX-License-Identifier: Apache-2.0
// Fails when the built site has a link or an anchor without a target, or loads a file from another host.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { base, site } from './sync.mjs';

const unescape = (text) => text.replace(/&#(\d+);|&#x([\da-f]+);/gi, (_, dec, hex) => String.fromCodePoint(dec ?? parseInt(hex, 16))).replaceAll('&quot;', '"').replaceAll('&amp;', '&');

export function check(dist) {
  const errors = new Set();
  const ids = new Map();
  const files = readdirSync(dist, { recursive: true });
  const pages = files.filter((file) => file.endsWith('.html'));
  for (const page of pages) {
    ids.set(page, new Set(Array.from(readFileSync(join(dist, page), 'utf8').matchAll(/<[a-z][^<]*?\sid="([^"]*)"/gi), ([, id]) => unescape(id))));
  }
  for (const page of pages) {
    const url = new URL(`${base}/${page.replace(/index\.html$/, '')}`, site);
    const html = readFileSync(join(dist, page), 'utf8');
    for (const [, tag, name, value] of html.matchAll(/<(?=([a-z][\w-]*))[^<]*?\s(href|src)="([^"]*)"/gi)) {
      const target = new URL(unescape(value), url);
      // The canonical address of 404.html, which GitHub Pages serves for each unknown address.
      if (page === '404.html' && target.pathname === `${base}/404/`) continue;
      if (target.origin !== site) {
        if (name === 'src' || tag === 'link') errors.add(`${page}: loads ${value}`);
        continue;
      }
      let file = target.pathname.startsWith(`${base}/`) ? decodeURIComponent(target.pathname.slice(base.length + 1)) : '..';
      if (file === '' || file.endsWith('/')) file += 'index.html';
      if (file === '..' || !existsSync(join(dist, file)) || !statSync(join(dist, file)).isFile()) errors.add(`${page}: no page or file for ${value}`);
      else if (target.hash && !ids.get(file)?.has(decodeURIComponent(target.hash.slice(1)))) errors.add(`${page}: no anchor for ${value}`);
    }
  }
  for (const file of files.filter((file) => file.endsWith('.css'))) {
    if (/(@import|url\()\s*['"]?(https?:)?\/\//i.test(readFileSync(join(dist, file), 'utf8'))) errors.add(`${file}: loads a file from another host`);
  }
  if (!pages.length) errors.add(`${dist}: no pages`);
  return [...errors];
}

if (import.meta.main) {
  const errors = check(join(import.meta.dirname, 'dist'));
  errors.forEach((error) => console.error(error));
  process.exitCode = errors.length ? 1 : 0;
}
