import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { update, updateRelease } from '../cli/update.ts';

const repo = 'AaronFaby/darkband';
const commit = 'a'.repeat(40);
const oldTag = 'v1.2.3-alpha.1';
const newTag = 'v1.2.3';
const platform = `${process.platform === 'darwin' ? 'macos' : process.platform}-${process.arch}`;
const supported = ['linux-x64', 'linux-arm64', 'macos-arm64'].includes(platform);

function shellQuote(path: string): string {
  return `'${path.replaceAll("'", "'\\''")}'`;
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'darkband-update-test-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const log = join(dir, 'gh-args.jsonl');
  const probe = join(dir, 'probed');
  const config = join(dir, 'config.json');
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  const target = join(bin, 'darkband');

  function configure(values: Record<string, unknown> = {}) {
    writeFileSync(config, JSON.stringify({ release: { tag_name: newTag, draft: false, prerelease: false }, ...values }));
  }

  function artifact(tag: string, metadata: Record<string, unknown> = { version: tag, compatibility: 1 }) {
    const release = join(dir, tag);
    mkdirSync(release, { recursive: true });
    const executable = join(release, 'darkband');
    writeFileSync(executable, `#!/bin/sh
test "$*" = '--version --json' || exit 2
test -z "\${GH_TOKEN:-}\${DARKBAND_MONITOR_TOKEN:-}" || exit 3
printf '%s\\n' ${shellQuote(tag)} >> ${shellQuote(probe)}
printf '%s\\n' ${shellQuote(JSON.stringify(metadata))}
`, { mode: 0o755 });
    const archive = `darkband-${tag}-${platform}.tar.gz`;
    const path = join(release, archive);
    execFileSync('tar', ['-czf', path, '-C', release, 'darkband']);
    const digest = createHash('sha256').update(readFileSync(path)).digest('hex');
    writeFileSync(join(release, 'SHA256SUMS'), `${digest}  ${archive}\n`);
    return executable;
  }

  const stub = join(dir, 'gh.mjs');
  writeFileSync(stub, `import { appendFileSync, copyFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
const fixture = ${JSON.stringify(dir)};
const config = JSON.parse(readFileSync(join(fixture, 'config.json'), 'utf8'));
const args = process.argv.slice(2);
appendFileSync(join(fixture, 'gh-args.jsonl'), JSON.stringify(args) + '\\n');
if (process.env.GH_HOST !== 'github.com') process.exit(2);
if (args[0] === 'api') {
  const endpoint = args[3];
  if (endpoint.endsWith('/latest')) {
    if (config.unavailable) process.exit(1);
    console.log(JSON.stringify(config.release));
  } else if (endpoint.includes('/releases/tags/')) {
    const tag = endpoint.split('/').at(-1);
    console.log(JSON.stringify({ tag_name: tag, draft: false, prerelease: tag.includes('-') }));
  } else if (endpoint.includes('/commits/refs/tags/')) {
    console.log(config.invalidDigest ? 'invalid' : ${JSON.stringify(commit)});
  } else process.exit(2);
} else if (args[0] === 'release' && args[1] === 'download') {
  const output = args[args.indexOf('--dir') + 1];
  for (const [index, arg] of args.entries()) {
    if (arg === '--pattern') copyFileSync(join(fixture, args[2], args[index + 1]), join(output, args[index + 1]));
  }
} else if (args[0] === 'attestation' && args[1] === 'verify') {
  if (config.denyAttestation) {
    console.error(process.env.GH_TOKEN);
    process.exit(1);
  }
} else process.exit(2);
`);
  writeFileSync(join(bin, 'gh'), `#!/bin/sh\nexec ${shellQuote(process.execPath)} ${shellQuote(stub)} "$@"\n`, { mode: 0o755 });
  const env = { PATH: `${bin}:${process.env.PATH}`, GH_HOST: 'untrusted.invalid', GH_TOKEN: 'test-secret', DARKBAND_MONITOR_TOKEN: 'state-secret' };
  for (const [key, value] of Object.entries(env)) {
    const previous = process.env[key];
    process.env[key] = value;
    t.after(() => {
      if (previous === undefined) delete process.env[key];
      else process.env[key] = previous;
    });
  }
  configure();
  copyFileSync(artifact(oldTag), target);
  artifact(newTag);
  return { target, bin, probe, dir, configure, artifact, calls: () => readFileSync(log, 'utf8').trim().split('\n').map((line) => JSON.parse(line)) };
}

test('manual release verification rejects malformed commit IDs before download', () => {
  const guide = readFileSync(join(import.meta.dirname, '..', 'docs/releases.md'), 'utf8');
  const guard = guide.match(/^commit=\$\(gh api .+ --jq \.sha\) &&\n([\s\S]*?)^gh release download /m)?.[1];
  assert.ok(guard, 'expected commit validation between tag lookup and download');
  const script = guard + 'true';
  const sha = '012345abcd'.repeat(4);
  const invalid = [
    '', 'null', sha.slice(1), sha + 'a', sha.toUpperCase(), 'z' + sha.slice(1),
    `${sha}\nother`, `other\n${sha}`, 'a'.repeat(19) + '\n' + 'a'.repeat(20),
  ];
  for (const value of [sha, ...invalid]) {
    const env = { PATH: '/usr/bin:/bin', commit: value };
    const { error, status } = spawnSync('/bin/sh', ['-c', script], { env });
    assert.ifError(error);
    assert.equal(status, value === sha ? 0 : 1, JSON.stringify(value));
  }
});

test('manual relay download verifies before extraction and checks the installed files', { skip: !supported }, (t) => {
  const guide = readFileSync(join(import.meta.dirname, '..', 'docs/releases.md'), 'utf8');
  const recipe = guide.split('```sh\n')[1]?.split('\n```')[0];
  assert.ok(recipe);
  const script = recipe.replace(/^tag=.*$/m, `tag=${oldTag}`)
    .replace(/^archive=.*$/m, 'archive="darkband-relay-$tag-linux-x64.tar.gz"');
  const stub = `
    gh() {
      case "$1 $2" in
        "api "*) echo '${commit}' ;;
        "attestation verify") printf '%s\\n' "$@"; test "$failure" != attestation ;;
        "release download")
          mkdir -p package/dist package/relay
          touch package/dist/darkband-relay package/relay/darkband-relay.service package/LICENSE package/WORKERD-NOTICE.txt
          chmod +x package/dist/darkband-relay
          if test "$failure" = permissions; then chmod -x package/dist/darkband-relay; fi
          if test -f "package/$failure"; then rm "package/$failure"; fi
          tar -czf "$archive" -C package .
          shasum -a 256 "$archive" > SHA256SUMS
          if test "$failure" = checksum; then echo invalid > SHA256SUMS; fi ;;
        *) return 1 ;;
      esac
    }
  `;
  for (const failure of ['', 'attestation', 'checksum', 'permissions', 'relay/darkband-relay.service', 'LICENSE', 'WORKERD-NOTICE.txt']) {
    const cwd = mkdtempSync(join(tmpdir(), 'darkband-download-'));
    t.after(() => rmSync(cwd, { recursive: true, force: true }));
    const result = spawnSync('/bin/sh', ['-c', stub + script], {
      cwd, encoding: 'utf8', env: { PATH: '/usr/bin:/bin', failure },
    });
    assert.ifError(result.error);
    assert.equal(result.status, failure ? 1 : 0, `${failure}: ${result.stderr}`);
    if (!failure) {
      assert.deepEqual(result.stdout.trimEnd().split('\n'), [
        'attestation', 'verify', `darkband-relay-${oldTag}-linux-x64.tar.gz`, '--repo', repo,
        '--signer-workflow', `${repo}/.github/workflows/release.yml`, '--source-ref', `refs/tags/${oldTag}`,
        '--source-digest', commit, '--deny-self-hosted-runners',
      ]);
    }
    assert.equal(existsSync(join(cwd, 'dist')), !['attestation', 'checksum'].includes(failure), failure);
  }
});

test('development source rejects replacing Node', async () => {
  await assert.rejects(update('install'), /versioned standalone/);
  await assert.rejects(update('rollback'), /versioned standalone/);
});

test('checks the latest verified stable release and reports compatibility without touching the install directory', { skip: !supported }, async (t) => {
  const { target, bin, calls, artifact } = fixture(t);
  artifact(newTag, { version: newTag, compatibility: 2 });
  const before = readFileSync(target);
  const messages = t.mock.method(console, 'log', () => {});
  await updateRelease('check', oldTag);
  assert.match(messages.mock.calls[0].arguments[0], /compatibility generation 2, installed generation 1/);
  await assert.rejects(updateRelease('install', oldTag, target), /compatibility generation 2/);
  assert.deepEqual(readFileSync(target), before);
  assert.deepEqual(readdirSync(bin).sort(), ['darkband', 'gh']);
  assert.deepEqual(calls()[0], ['api', '--hostname', 'github.com', `repos/${repo}/releases/latest`, '--jq', '{tag_name, draft, prerelease}']);
  assert.deepEqual(calls()[2].slice(0, 5), ['release', 'download', newTag, '--repo', `github.com/${repo}`]);
  assert.deepEqual(calls()[3].slice(3), ['--hostname', 'github.com', '--repo', repo,
    '--signer-workflow', `github.com/${repo}/.github/workflows/release.yml`, '--source-ref', `refs/tags/${newTag}`,
    '--source-digest', commit, '--deny-self-hosted-runners']);
});

test('installs and rolls back exactly once using verified same-generation releases', { skip: !supported }, async (t) => {
  const { target, bin, artifact, calls } = fixture(t);
  const original = readFileSync(target);
  const candidate = readFileSync(artifact(newTag));
  await updateRelease('install', oldTag, target);
  assert.deepEqual(readFileSync(target), candidate);
  assert.equal(readdirSync(bin).filter((name) => name.endsWith('.json')).length, 1);
  await updateRelease('rollback', newTag, target);
  assert.deepEqual(readFileSync(target), original);
  assert.ok(calls().some((args) => args[3] === `repos/${repo}/releases/tags/${oldTag}`));
  await assert.rejects(updateRelease('rollback', oldTag, target), /No previous Darkband release/);
});

test('rejects bad metadata, attestations, and checksums before probing downloaded code', { skip: !supported }, async (t) => {
  const { target, dir, probe, configure } = fixture(t);
  const original = readFileSync(target);
  configure({ unavailable: true });
  await assert.rejects(update('check'), /Could not find a published stable Darkband release/);
  configure({ release: { tag_name: 'v1.2.4-alpha.1', draft: false, prerelease: true } });
  await assert.rejects(updateRelease('install', oldTag, target), /expected published Darkband release/);
  configure({ invalidDigest: true });
  await assert.rejects(updateRelease('install', oldTag, target), /Invalid commit digest/);
  configure({ denyAttestation: true });
  await assert.rejects(updateRelease('install', oldTag, target), (error: Error) => {
    assert.match(error.message, /Could not verify the GitHub attestation/);
    assert.ok(!error.message.includes('test-secret'));
    return true;
  });
  configure();
  writeFileSync(join(dir, newTag, 'SHA256SUMS'), `${'0'.repeat(64)}  darkband-${newTag}-${platform}.tar.gz\n`);
  await assert.rejects(updateRelease('install', oldTag, target), /SHA-256 mismatch/);
  await updateRelease('install', 'v1.2.4', target);
  assert.ok(!existsSync(probe));
  assert.deepEqual(readFileSync(target), original);
});

test('rejects a re-published rollback executable with different bytes', { skip: !supported }, async (t) => {
  const { target, probe, artifact } = fixture(t);
  await updateRelease('install', oldTag, target);
  const installed = readFileSync(target);
  const probes = readFileSync(probe, 'utf8');
  artifact(oldTag, { version: oldTag, compatibility: 1, changed: true });
  await assert.rejects(updateRelease('rollback', newTag, target), /executable digest differs/);
  assert.deepEqual(readFileSync(target), installed);
  assert.equal(readFileSync(probe, 'utf8'), probes);
});

test('rejects a differently versioned executable and preserves a locked installation', { skip: !supported }, async (t) => {
  const { target, bin, artifact } = fixture(t);
  const original = readFileSync(target);
  artifact(newTag, { version: 'v1.2.2', compatibility: 1 });
  await assert.rejects(updateRelease('install', oldTag, target), /does not match release/);
  artifact(newTag);
  mkdirSync(join(bin, '.darkband.update-lock'));
  await assert.rejects(updateRelease('install', oldTag, target), /Darkband update is locked/);
  assert.deepEqual(readFileSync(target), original);
  assert.deepEqual(readdirSync(bin).sort(), ['.darkband.update-lock', 'darkband', 'gh']);
});
