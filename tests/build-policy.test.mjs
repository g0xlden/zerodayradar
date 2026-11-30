import test from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, unlink, readFile, mkdtemp, cp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

test('real builds reject an invalid contract and direct Astro builds cannot bypass the IOC guard', async () => {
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
    const fixture = join(sandbox, 'src/content/posts/invalid-fixture.md');
    const sample = await readFile(
      new URL(
        '../src/content/posts/fortios-cve-2024-55591.md',
        import.meta.url,
      ),
      'utf8',
    );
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
    await unlink(fixture);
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
