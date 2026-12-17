import { execFileSync } from 'node:child_process';
import { copyFile, lstat, mkdir, mkdtemp, open, rename, rm } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { isReleaseVersion } from '../cli/version.ts';
import { buildWebAssets } from './web-assets.ts';

const root = fileURLToPath(new URL('../', import.meta.url));

export async function buildRelay(dist, version = 'dev') {
  if (version !== 'dev' && !isReleaseVersion(version)) throw new Error('Invalid Darkband build version');
  await mkdir(dist, { recursive: true });
  if (!(await lstat(dist)).isDirectory()) throw new Error('dist must be a directory, without a symlink');
  const temporary = await mkdtemp(join(dist, '.relay-'));
  try {
    const config = join(temporary, 'standalone.capnp');
    const output = join(temporary, 'darkband-relay');
    await copyFile(join(root, 'relay/standalone.capnp'), config);
    await build({
      entryPoints: [join(root, 'relay/worker.mjs')],
      outfile: join(temporary, 'worker.mjs'),
      bundle: true, format: 'esm', external: ['cloudflare:workers'],
      define: {
        DARKBAND_STANDALONE_RELAY: 'true',
        DARKBAND_BUILD_VERSION: JSON.stringify(version),
        DARKBAND_WEB_ASSETS: await buildWebAssets(),
      },
    });
    const file = await open(output, 'wx', 0o755);
    try {
      execFileSync(join(root, 'node_modules/.bin/workerd'), ['compile', config], {
        stdio: ['ignore', file.fd, 'inherit'], env: {},
      });
    } finally {
      await file.close();
    }
    await rename(output, join(dist, 'darkband-relay'));
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

if (import.meta.main) {
  const [tag, ...extra] = process.argv.slice(2);
  if (extra.length) throw new Error('Usage: npm run build:relay -- [vX.Y.Z[-PRERELEASE]]');
  await buildRelay(join(root, 'dist'), tag);
  console.log('Built dist/darkband-relay');
}
