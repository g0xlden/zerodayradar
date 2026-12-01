import test from 'node:test';
import assert from 'node:assert/strict';
import {
  cp,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  symlink,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { validatePost } from '../scripts/validate-posts.mjs';

test('valid BOT Markdown is publishable without a whitespace-only formatting commit', async () => {
  const sandbox = await mkdtemp(join(tmpdir(), 'zerodayradar-editorial-'));
  try {
    for (const config of ['.prettierignore', '.prettierrc.json'])
      await cp(new URL(`../${config}`, import.meta.url), join(sandbox, config));
    await symlink(
      new URL('../node_modules', import.meta.url),
      join(sandbox, 'node_modules'),
      'dir',
    );
    await mkdir(join(sandbox, 'src/content/posts'), { recursive: true });
    const file = 'src/content/posts/bot-fixture.md';
    const markdown =
      (await readFile(
        new URL('./fixtures/valid-post.md', import.meta.url),
        'utf8',
      )) + '\n| Acción |Estado|\n|-|-|\n| Revisar | Pendiente |\n';
    assert.doesNotThrow(() => validatePost(markdown, file));
    await writeFile(join(sandbox, file), markdown);
    const check = spawnSync(
      process.execPath,
      [
        fileURLToPath(
          new URL('../node_modules/prettier/bin/prettier.cjs', import.meta.url),
        ),
        '--check',
        file,
      ],
      { cwd: sandbox, encoding: 'utf8' },
    );
    assert.equal(check.status, 0, check.stderr + check.stdout);
  } finally {
    await rm(sandbox, { recursive: true, force: true });
  }
});
