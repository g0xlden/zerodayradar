import { readdir, readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { isIP } from 'node:net';
import { decodeHTML } from 'entities';
import LinkifyIt from 'linkify-it';
import tlds from 'tlds' with { type: 'json' };
import { unified } from 'unified';
import remarkParse from 'remark-parse';
import { parse } from 'yaml';
import { postSchema } from '../src/lib/post-schema.mjs';

const linkify = new LinkifyIt()
  .tlds([...tlds, 'local', 'internal', 'invalid', 'test', 'example', 'onion'])
  .set({ fuzzyIP: true });
const PROSE_PRODUCT_NAMES = new Set(['ASP.NET', 'Node.js', 'Vue.js']);

export function assertNoIndicators(input, location) {
  let text = String(input)
    .normalize('NFKC')
    .replace(/[\u200B-\u200D\uFEFF]/g, '');
  for (let pass = 0; pass < 3; pass++) {
    text = decodeHTML(text);
    try {
      text = decodeURIComponent(text);
    } catch {
      /* Also inspect malformed encodings as plain text. */
    }
  }
  const hasDefang = /\[\.\]|\(\.\)|\[:\]|\bhxxps?:/i.test(text);
  text = text
    .replace(/\[\.\]|\(\.\)/g, '.')
    .replace(/\[:\]/g, ':')
    .replace(/hxxps?:/gi, 'https:');
  const matches = linkify.match(text) ?? [];
  const hasDisallowedMatch = matches.some(
    (m) =>
      hasDefang ||
      m.schema !== '' ||
      !PROSE_PRODUCT_NAMES.has(m.raw) ||
      text[m.index - 1] === '@' ||
      /^[/#?]|^:\d/.test(text.slice(m.lastIndex)),
  );
  if (hasDisallowedMatch || /(?:[a-z][\w+.-]*:\/\/|www\.)/i.test(text)) {
    throw new Error(
      `${location}: IPs, domains, URLs and email addresses are allowed only in sources.url.`,
    );
  }
  // Catch IPv6 (including compressed addresses) and bare IPv4 independent of linkification.
  for (const token of text.match(/[\da-f:.]+(?:%[\w]+)?/gi) ?? []) {
    if (isIP(token.replace(/\.+$/g, '')))
      throw new Error(`${location}: raw IP address is not publishable.`);
  }
  if (
    /\b(?:[a-f\d]{32}|[a-f\d]{40}|[a-f\d]{56}|[a-f\d]{64}|[a-f\d]{96}|[a-f\d]{128})\b/i.test(
      text,
    )
  ) {
    throw new Error(`${location}: raw IOC hashes are not publishable.`);
  }
}

function scanFields(value, location) {
  if (value instanceof Date || value === null) return;
  if (Array.isArray(value))
    return value.forEach((item, index) =>
      scanFields(item, `${location}[${index}]`),
    );
  if (typeof value === 'object') {
    for (const [key, item] of Object.entries(value))
      scanFields(item, `${location}.${key}`);
  } else if (typeof value === 'string') assertNoIndicators(value, location);
}

export function validatePost(text, filename) {
  const match = text.match(/^---\r?\n([\s\S]*?)\r?\n---(?:\r?\n|$)([\s\S]*)$/);
  if (!match) throw new Error(`${filename}: missing YAML frontmatter.`);
  const data = postSchema.parse(parse(match[1]));
  const { sources, ...publicFields } = data;
  delete publicFields.image;
  scanFields(publicFields, filename);
  sources.forEach((source, index) =>
    assertNoIndicators(source.name, `${filename}:sources[${index}].name`),
  );
  const body = match[2];
  // Parse Markdown too: HTML entities, autolinks, link definitions and embedded HTML
  // must not bypass a plaintext scan or create executable content.
  const tree = unified().use(remarkParse).parse(body);
  function visit(node) {
    if (
      node.type === 'html' ||
      node.type === 'image' ||
      node.type === 'imageReference'
    ) {
      throw new Error(
        `${filename}: raw HTML and embedded images are not allowed in posts.`,
      );
    }
    if (node.value) assertNoIndicators(node.value, filename);
    if (node.url) {
      if (
        !node.url.startsWith('#') ||
        !/^[\p{L}\p{N}][\p{L}\p{N}_-]*$/u.test(
          decodeURIComponent(node.url.slice(1)),
        )
      )
        throw new Error(
          `${filename}: use sources for external links; only local fragment links are allowed in Markdown.`,
        );
    }
    node.children?.forEach(visit);
  }
  visit(tree);
  assertNoIndicators(body, filename);
  return data;
}

export async function validatePosts(
  directory = new URL('../src/content/posts/', import.meta.url),
) {
  const entries = await readdir(directory, { withFileTypes: true });
  let count = 0;
  for (const entry of entries) {
    if (entry.isDirectory())
      throw new Error(
        'Post subdirectories are not supported: use src/content/posts/<slug>.md.',
      );
    if (!entry.name.endsWith('.md'))
      throw new Error(
        `Unexpected post file: ${entry.name}. Only Markdown is supported.`,
      );
    if (!/^[a-z0-9]+(?:-[a-z0-9]+)*\.md$/.test(entry.name))
      throw new Error(`Invalid post slug: ${entry.name}`);
    const file = new URL(entry.name, directory);
    validatePost(await readFile(file, 'utf8'), entry.name);
    count++;
  }
  return count;
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  const count = await validatePosts();
  console.log(`Publication policy passed for ${count} posts.`);
}
