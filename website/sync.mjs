// SPDX-License-Identifier: Apache-2.0
// Generates the Starlight content from docs/, which stays readable on GitHub.
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { dirname, normalize } from 'node:path/posix';

export const site = 'https://isochore.github.io';
export const base = '/epitaxy';
export const repository = 'https://github.com/isochore/epitaxy';

export const root = join(import.meta.dirname, '..');
const out = join(import.meta.dirname, 'src/content/docs');
const landing = 'website/index.md';
const index = 'docs/README.md';

function slug(file) {
  if (file === landing) return '';
  if (file === index) return 'docs';
  return file.replace(/^docs\//, '').replace(/(\/README)?\.md$/, '');
}

function rewrite(from, target, image) {
  if (/^([a-z][a-z\d+.-]*:|\/\/|#)/i.test(target)) return target;
  const [path, hash] = target.split(/(?=#)/);
  const file = normalize(join(dirname(from), decodeURIComponent(path))).replace(/\/$/, '');
  const stat = file.startsWith('..') ? undefined : statSync(join(root, file), { throwIfNoEntry: false });
  if (!stat) throw new Error(`${from}: the target of the link "${target}" does not exist`);
  if (image) return target;
  if (file.startsWith('docs/') && file.endsWith('.md')) return `${base}/${slug(file)}/${hash ?? ''}`;
  return `${repository}/${stat.isDirectory() ? 'tree' : 'blob'}/main/${file}${hash ?? ''}`;
}

// The first two alternatives skip fenced code and inline code. The others are an inline link or image, and a link definition.
const links =
  /^[ \t]*(`{3,}|~{3,}).*\n[^]*?^[ \t]*\1|(`+)(?!`)(?:(?!\n\n)[^])*?(?<!`)\2(?!`)|((!\[[^\]]*)?\]\(\s*<?|^ {0,3}\[(?!\^)[^\]]+\]:\s*<?)([^\s<>)]+)/gm;

export function convert(file, markdown) {
  const heading = /^(?:<!--(?:(?!-->)[^])*-->\s*)*# (.+)\n/.exec(markdown);
  if (!heading) throw new Error(`${file}: the page does not start with an H1`);
  const body = markdown
    .slice(heading[0].length)
    .replace(links, (match, _fence, _code, prefix, image, target) => (target ? prefix + rewrite(file, target, image) : match));
  const title = JSON.stringify(heading[1].replaceAll('`', ''));
  return `---\ntitle: ${title}\neditUrl: ${repository}/edit/main/${file}\n---\n${body}`;
}

// The sidebar has the links before the first section of docs/README.md, and one group for each section with a table of pages.
export function sidebar(readme, pages) {
  const [intro, ...sections] = readme.split(/^## /m);
  const items = [...intro.matchAll(/\]\(([^)#:]+\.md)\)/g)].map(([, target]) => slug(`docs/${target}`));
  const groups = sections.map((section) => ({
    label: section.split('\n', 1)[0],
    items: [...section.matchAll(/^\| \[([^\]]+)\]\(([^)#:]+\.md)\)/gm)].map(([, label, target]) => ({ label, slug: slug(`docs/${target}`) })),
  }));
  const listed = new Set([slug(index), ...items, ...groups.flatMap((group) => group.items.map((item) => item.slug))]);
  const missing = pages.filter((page) => !listed.has(slug(page)));
  if (missing.length) throw new Error(`${index}: no table has a link to ${missing.join(', ')}`);
  return [{ label: 'Documentation index', slug: slug(index) }, ...items, ...groups.filter((group) => group.items.length)];
}

export function write(file) {
  // An index page stays in its directory, so the relative links to images stay correct.
  const target = join(out, file.replace(/^(docs|website)\//, '').replace(/^README\.md$/, 'docs.md').replace(/README\.md$/, 'index.md'));
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, convert(file, readFileSync(join(root, file), 'utf8')));
}

export function sync() {
  const files = readdirSync(join(root, 'docs'), { recursive: true }).map((file) => `docs/${file}`);
  const pages = files.filter((file) => file.endsWith('.md'));
  rmSync(out, { recursive: true, force: true });
  [landing, ...pages].forEach(write);
  for (const file of files.filter((file) => /\.(avif|gif|jpe?g|png|svg|webp)$/i.test(file))) {
    const target = join(out, file.slice('docs/'.length));
    mkdirSync(dirname(target), { recursive: true });
    copyFileSync(join(root, file), target);
  }
  return sidebar(readFileSync(join(root, index), 'utf8'), pages);
}
