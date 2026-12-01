import rss from '@astrojs/rss';
import type { APIContext } from 'astro';
import { getPosts, postPath, path } from '../lib/posts';
import { site } from '../config';

export async function GET(context: APIContext) {
  return rss({
    title: site.name,
    description: site.description,
    site: new URL(path(), context.site!),
    items: (await getPosts()).map((post) => ({
      title: post.data.title,
      pubDate: post.data.date,
      description: post.data.summary,
      link: postPath(post.id),
      categories: [post.data.format, ...post.data.vendors],
    })),
    customData: '<language>es-419</language>',
  });
}
