import assert from 'node:assert/strict';
import { copyFile, mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';

test('MCP fixture reports the failing CLI stage and its stderr', async t => {
  const root = await mkdtemp(join(tmpdir(), 'darkband-failure-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const dir of ['scripts', 'relay', 'cli']) await mkdir(join(root, dir));
  const fixture = join(root, 'scripts/mcp-fixture.mjs');
  await copyFile('scripts/mcp-fixture.mjs', fixture);
  await writeFile(join(root, 'relay/serve.mjs'), `
    console.log('Darkband relay listening on http://127.0.0.1:1234');
    setInterval(() => {}, 1000);
  `);
  await writeFile(join(root, 'cli/darkband.ts'), "console.error('synthetic init failure'); process.exitCode = 1;");
  const { startFixture } = await import(pathToFileURL(fixture).href);
  await assert.rejects(startFixture(t.signal, () => assert.fail()), /admin init failed.*synthetic init failure/);
});
