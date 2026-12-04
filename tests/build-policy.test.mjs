import test from 'node:test';
import assert from 'node:assert/strict';
import {
  writeFile,
  readFile,
  mkdtemp,
  mkdir,
  cp,
  rm,
  symlink,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

// Isolate fixtures from the real collection and concurrent unit/UI tests.
async function createSandbox() {
  const sandbox = await mkdtemp(join(tmpdir(), 'zerodayradar-build-'));
  for (const entry of [
    'src',
    'scripts',
    'public',
    'astro.config.mjs',
    'package.json',
    'tsconfig.json',
  ]) {
    await cp(new URL(`../${entry}`, import.meta.url), join(sandbox, entry), {
      recursive: true,
    });
  }
  await symlink(
    new URL('../node_modules', import.meta.url),
    join(sandbox, 'node_modules'),
    'dir',
  );
  const postsDirectory = join(sandbox, 'src/content/posts');
  await rm(postsDirectory, { recursive: true });
  await mkdir(postsDirectory);
  return { sandbox, postsDirectory };
}

const build = (cwd) =>
  spawnSync('npm', ['run', 'build'], { cwd, encoding: 'utf8' });

test('builds work without editorial samples and reject invalid or unsafe posts', async () => {
  const { sandbox, postsDirectory } = await createSandbox();
  try {
    const fixture = join(postsDirectory, 'contract-fixture.md');
    const sample = await readFile(
      new URL('./fixtures/valid-post.md', import.meta.url),
      'utf8',
    );
    await writeFile(fixture, sample);
    const valid = build(sandbox);
    assert.equal(valid.status, 0, valid.stderr + valid.stdout);
    const rendered = await readFile(
      join(sandbox, 'dist/posts/contract-fixture/index.html'),
      'utf8',
    );
    assert.match(rendered, /id="qué-hacer"/u);
    assert.match(rendered, /href="#(?:qué|qu%C3%A9)-hacer"/u);
    await writeFile(
      fixture,
      sample.replace('format: alerta', 'format: unsupported'),
    );
    const invalid = build(sandbox);
    assert.notEqual(invalid.status, 0);
    assert.match(invalid.stderr + invalid.stdout, /format/);
    await writeFile(fixture, sample + '\nA raw indicator: 192.0.2.1\n');
    const unsafe = spawnSync('npx', ['--no-install', 'astro', 'build'], {
      cwd: sandbox,
      encoding: 'utf8',
    });
    assert.notEqual(unsafe.status, 0);
    assert.match(unsafe.stderr + unsafe.stdout, /allowed only|not publishable/);
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});

test('home leads with the three latest news and keeps them out of recent posts', async () => {
  const { sandbox, postsDirectory } = await createSandbox();
  const sample = await readFile(
    new URL('./fixtures/valid-post.md', import.meta.url),
    'utf8',
  );
  const home = async () => {
    const result = build(sandbox);
    assert.equal(result.status, 0, result.stderr + result.stdout);
    const html = await readFile(join(sandbox, 'dist/index.html'), 'utf8');
    const section = (id) =>
      html
        .slice(html.indexOf(`aria-labelledby="${id}"`))
        .split('</section>')[0];
    return {
      news: section('news-title'),
      featured: section('featured-title'),
      recent: section('recent-title'),
    };
  };
  try {
    await writeFile(join(postsDirectory, 'alert.md'), sample);
    const empty = await home();
    assert.match(empty.news, /Todavía no hay noticias publicadas/);
    assert.match(empty.news, /href="\/zerodayradar\/alerta\/"/);
    assert.match(empty.news, /href="\/zerodayradar\/rss.xml"/);
    assert.doesNotMatch(empty.news, /Ver todas las noticias/);

    for (const day of ['10', '11', '12', '13']) {
      await writeFile(
        join(postsDirectory, `news-${day}.md`),
        sample
          .replace('format: alerta', 'format: noticia')
          .replace("date: '2025-01-14'", `date: '2025-02-${day}'`),
      );
    }
    const withNews = await home();
    const cards = [...withNews.news.matchAll(/posts\/(news-\d+)\/"/g)];
    assert.deepEqual(
      [...new Set(cards.map((match) => match[1]))],
      ['news-13', 'news-12', 'news-11'],
    );
    assert.match(withNews.news, /href="\/zerodayradar\/noticia\/"/);
    assert.doesNotMatch(withNews.news, /Todavía no hay noticias/);
    assert.match(withNews.featured, /posts\/alert\//);
    assert.match(withNews.recent, /posts\/alert\//);
    assert.doesNotMatch(withNews.recent, /posts\/news-/);
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});
