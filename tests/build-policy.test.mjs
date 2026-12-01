import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, readFile, mkdtemp, mkdir, cp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

test('builds work without editorial samples and reject invalid or unsafe posts', async () => {
  // Isolate fixtures from the real collection and concurrent unit/UI tests.
  const sandbox = await mkdtemp(join(tmpdir(), 'zerodayradar-build-'));
  const { symlink } = await import('node:fs/promises');
  try {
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
    const fixture = join(postsDirectory, 'contract-fixture.md');
    const sample = await readFile(
      new URL('./fixtures/valid-post.md', import.meta.url),
      'utf8',
    );
    await writeFile(fixture, sample);
    const valid = spawnSync('npm', ['run', 'build'], {
      cwd: sandbox,
      encoding: 'utf8',
    });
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
    const invalid = spawnSync('npm', ['run', 'build'], {
      cwd: sandbox,
      encoding: 'utf8',
    });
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
