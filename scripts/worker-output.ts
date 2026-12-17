import { execFile } from 'node:child_process';
import { cp, mkdtemp, readdir, readFile, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import type { WorkerOutput } from '../cli/worker-output.ts';

const repo = fileURLToPath(new URL('../', import.meta.url));
const pin = '0'.repeat(64);

export async function buildWorkerOutput(version = 'dev'): Promise<string> {
  const cwd = await mkdtemp(join(tmpdir(), 'darkband-worker-'));
  try {
    // Vite writes Build Output under its project root.
    for (const name of ['cloudflare.config.ts', 'vite.config.ts', 'package.json', 'tsconfig.json', 'relay', 'src', 'web', 'scripts', 'cli/version.ts']) {
      await cp(join(repo, name), join(cwd, name), { recursive: true });
    }
    await symlink(join(repo, 'node_modules'), join(cwd, 'node_modules'), 'junction');
    await promisify(execFile)(process.execPath, [
      'node_modules/vite/bin/vite.js', 'build', '--configLoader', 'native', '--sourcemap', 'false', '--minify', 'oxc',
    ], { cwd, env: { DARKBAND_MASTER_SHA256: pin, DARKBAND_BUILD_VERSION: version } });

    const output = join(cwd, '.cloudflare', 'output', 'v1');
    const files = (await readdir(output, { recursive: true, withFileTypes: true }))
      .filter((entry) => !entry.isDirectory());
    if (files.length !== 3 || files.some((entry) => !entry.isFile())) {
      throw new Error('Expected a single-module Darkband relay build');
    }
    const worker = join(output, 'workers', 'default');
    const config: WorkerOutput['config'] = JSON.parse(await readFile(join(worker, 'worker.config.json'), 'utf8'));
    const bundle = await readFile(join(worker, 'bundle', 'index.js'), 'utf8');
    if (Object.keys(config.env).length !== 2 || config.env.DARKBAND_MASTER_SHA256?.value !== pin
      || config.env.DARKBAND_MASTER_SHA256.type !== 'text' || config.env.ROOMS?.type !== 'durable-object'
      || config.env.ROOMS.worker !== config.name || config.env.ROOMS.exportName !== 'Room'
      || Object.keys(config.exports).length !== 1 || config.exports.Room?.type !== 'durable-object'
      || config.exports.Room.storage !== 'sqlite' || config.manifest.type !== 'partial'
      || config.manifest.mainModule !== 'index.js' || Object.keys(config.manifest.modules).length !== 0) {
      throw new Error('Unexpected Darkband relay bindings or modules');
    }
    return JSON.stringify({ config, bundle });
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}
