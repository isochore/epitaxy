// SPDX-License-Identifier: Apache-2.0
import { join, relative } from 'node:path';
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import mermaid from 'mermaid';
import { base, repository, root, site, sync, write } from './sync.mjs';

// This theme has no fixed colors, so src/diagrams.css can set them.
mermaid.initialize({ theme: 'redux' });
let diagrams = 0;
const docs = {
  name: 'valence-docs',
  hooks: {
    'astro:config:setup': ({ config }) => {
      config.markdown.processor.options.mdastPlugins.push({
        name: 'mermaid',
        async code(node) {
          if (node.lang !== 'mermaid') return;
          const { svg, width } = await mermaid.render(`diagram-${diagrams++}`, node.value);
          return { type: 'html', value: `<div class="diagram" style="--diagram-width: ${width}px">${svg}</div>` };
        },
      });
    },
    'astro:server:setup': ({ server, logger }) => {
      server.watcher.add(join(root, 'docs'));
      server.watcher.on('change', (path) => {
        const file = relative(root, path);
        if (!/^docs\/.*\.md$/.test(file)) return;
        try {
          write(file);
        } catch (error) {
          logger.error(error.message);
        }
      });
    },
  },
};

export default defineConfig({
  site,
  base,
  trailingSlash: 'always',
  integrations: [
    docs,
    starlight({
      title: 'Valence',
      description: 'Find the clients that still need classical TLS, and enforce post-quantum TLS on Kubernetes.',
      social: [{ icon: 'github', label: 'GitHub', href: repository }],
      customCss: ['./src/diagrams.css'],
      sidebar: sync(),
      expressiveCode: { shiki: { langAlias: { promql: 'txt' } } },
    }),
  ],
});
