import { execFileSync } from 'node:child_process';
import { lstat, mkdir, mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { isReleaseVersion } from '../cli/version.ts';
import { buildWorkerOutput } from './worker-output.ts';

const [tag, ...extra] = process.argv.slice(2);
if (extra.length || (tag !== undefined && !isReleaseVersion(tag))) {
  throw new Error('Usage: npm run build:cli -- [vX.Y.Z[-PRERELEASE]]');
}
const version = tag ?? 'dev';

const macOS = process.platform === 'darwin' && process.arch === 'arm64';
const linux = process.platform === 'linux' && ['x64', 'arm64'].includes(process.arch)
  && process.report.getReport().header.glibcVersionRuntime;
if (!macOS && !linux) throw new Error('Build on macOS arm64 or glibc Linux x64/arm64');

const shared = Object.entries(process.config.variables).some(([name, value]) =>
  name.startsWith('node_shared') && (value === true || value === 'true'));
if (Number(process.versions.node.split('.')[0]) < 26 || shared) {
  throw new Error('Building the executable requires an official Node.js 26+ binary without shared Node libraries');
}

const dist = fileURLToPath(new URL('../dist', import.meta.url));
await mkdir(dist, { recursive: true });
if (!(await lstat(dist)).isDirectory()) throw new Error('dist must be a directory, without a symlink');
const temporary = await mkdtemp(join(dist, '.build-'));

try {
  const main = join(temporary, 'cli.mjs');
  const output = join(temporary, 'darkband');
  const config = join(temporary, 'sea.json');
  const workerOutput = join(temporary, 'worker-output.json');
  await writeFile(workerOutput, await buildWorkerOutput(version));
  await build({
    entryPoints: [fileURLToPath(new URL('../cli/darkband.ts', import.meta.url))],
    outfile: main,
    bundle: true,
    platform: 'node',
    format: 'esm',
    define: { DARKBAND_EMBED_WORKER: 'true', DARKBAND_BUILD_VERSION: JSON.stringify(version) },
    logOverride: { 'import-is-undefined': 'error' },
  });
  await writeFile(config, JSON.stringify({
    main, mainFormat: 'module', output, disableExperimentalSEAWarning: true,
    assets: { 'worker-output': workerOutput, ...Object.fromEntries(['index.html', 'app.js', 'task-format.js', 'style.css', 'favicon.svg', 'approvals.html', 'approvals.js', 'approvals.css',
      'admin.html', 'admin.css', 'admin.js', 'admin-view.js', 'setup.js', 'setup.css'].map((file) =>
      [`web/${file}`, fileURLToPath(new URL(`../web/${file}`, import.meta.url))])) },
  }));
  execFileSync(process.execPath, ['--build-sea', config], { stdio: 'inherit' });
  if (macOS) execFileSync('/usr/bin/codesign', ['--force', '--sign', '-', output], { stdio: 'inherit' });
  await rename(output, join(dist, 'darkband'));
  console.log('Built dist/darkband');
} finally {
  await rm(temporary, { recursive: true, force: true });
}
