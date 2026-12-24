// SPDX-License-Identifier: Apache-2.0
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { check } from './check.mjs';
import { convert, sidebar } from './sync.mjs';

const page = 'docs/concepts/rollout.md';
const body = (markdown) => convert(page, `# Title\n${markdown}`).split('---\n')[2];

test('the page gets its title and the link to its source', () => {
  assert.equal(
    convert(page, '<!-- Generated. -->\n\n# The `probe`: "one"\n\nText\n'),
    '---\ntitle: "The probe: \\"one\\""\neditUrl: https://github.com/isochore/valence/edit/main/docs/concepts/rollout.md\n---\n\nText\n',
  );
  assert.throws(() => convert(page, 'Text\n'), /does not start with an H1/);
});

test('links go to the site or to the repository', () => {
  for (const [source, target] of [
    ['sensor.md', '/valence/concepts/sensor/'],
    ['sensor.md#outcomes', '/valence/concepts/sensor/#outcomes'],
    ['../README.md#reference', '/valence/docs/#reference'],
    ['../contributing/design/README.md', '/valence/contributing/design/'],
    ['../../SECURITY.md', 'https://github.com/isochore/valence/blob/main/SECURITY.md'],
    ['../../config/samples/', 'https://github.com/isochore/valence/tree/main/config/samples'],
    ['#stages', '#stages'],
    ['https://example.com/a.md', 'https://example.com/a.md'],
  ]) {
    assert.equal(body(`See [a \`b\`](${source}).\n`), `See [a \`b\`](${target}).\n`);
    assert.equal(body(`[a]: ${source}\n`), `[a]: ${target}\n`);
  }
});

test('code stays as it is', () => {
  for (const code of ['`[a](none.md)`\n', '```sh\n[a](none.md)\n```\n', '- a\n\n  ```sh\n  [a](none.md)\n  ```\n']) assert.equal(body(code), code);
});

test('a link without a target stops the build', () => {
  for (const target of ['none.md', '../../none.go', '../../../outside.md']) {
    assert.throws(() => body(`[a](${target})\n`), new RegExp(`${page}: the target of the link "${target}" does not exist`));
  }
  assert.throws(() => body('![a](none.svg)\n'), /does not exist/);
});

test('the sidebar has each page', () => {
  const readme = '# Docs\n\n[Overview](overview.md)\n\n## Paths\n\n| A | [B](b.md) |\n\n## Concepts\n\n| [Sensor](concepts/sensor.md) | [B](b.md) |\n';
  assert.deepEqual(sidebar(readme, ['docs/README.md', 'docs/overview.md', 'docs/concepts/sensor.md']), [
    { label: 'Documentation index', slug: 'docs' },
    'overview',
    { label: 'Concepts', items: [{ label: 'Sensor', slug: 'concepts/sensor' }] },
  ]);
  assert.throws(() => sidebar(readme, ['docs/new.md']), /no table has a link to docs\/new\.md/);
});

test('the check finds broken links, broken anchors and external files', (t) => {
  const dist = mkdtempSync(join(tmpdir(), 'website-'));
  t.after(() => rmSync(dist, { recursive: true }));
  mkdirSync(join(dist, 'a'));
  writeFileSync(join(dist, 'a/index.html'), '<h2 id="one">One</h2>');
  const run = (html) => {
    writeFileSync(join(dist, 'index.html'), html);
    return check(dist);
  };
  assert.deepEqual(run('<a href="/valence/a/#one">a</a> <a class="x" href="https://example.com/">b</a> &lt;a href="/none">'), []);
  for (const html of [
    '<a href="/valence/b/">a</a>',
    '<a href="/a/">a</a>',
    '<a href="a.md">a</a>',
    '<a href="/valence/a/#two">a</a>',
    '<script type="module" src="https://example.com/a.js"></script>',
    '<link rel="stylesheet" href="https://example.com/a.css">',
  ]) assert.equal(run(html).length, 1, html);
});
