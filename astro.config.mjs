import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';
import { validatePosts } from './scripts/validate-posts.mjs';
import { unified } from '@astrojs/markdown-remark';
import { glossaryLinks } from './scripts/glossary-links.mjs';

export default defineConfig({
  site: 'https://g0xlden.github.io',
  base: '/zerodayradar',
  trailingSlash: 'always',
  output: 'static',
  compressHTML: true,
  markdown: { processor: unified({ remarkPlugins: [glossaryLinks] }) },
  integrations: [
    sitemap({ filter: (page) => !page.endsWith('/404/') }),
    {
      name: 'post-publication-policy',
      hooks: {
        'astro:build:start': async () => {
          await validatePosts();
        },
      },
    },
  ],
});
