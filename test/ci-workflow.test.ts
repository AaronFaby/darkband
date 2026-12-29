import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

const root = join(import.meta.dirname, '..');
const workflowsDir = join(root, '.github/workflows');
const workflow = readFileSync(join(workflowsDir, 'test.yml'), 'utf8');
const release = readFileSync(join(workflowsDir, 'release.yml'), 'utf8');
const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as { scripts: Record<string, string> };

function expand(token: string): string[] {
  if (!token.includes('*')) return [token];
  const slash = token.lastIndexOf('/');
  const dir = slash === -1 ? '.' : token.slice(0, slash);
  const base = slash === -1 ? token : token.slice(slash + 1);
  const re = new RegExp(`^${base.replace(/\./g, '\\.').replace(/\*/g, '.*')}$`);
  return readdirSync(join(root, dir)).filter((name) => re.test(name)).map((name) => join(dir, name).replaceAll('\\', '/'));
}

function localJob(): string {
  const start = workflow.search(/^\s+local:\s*$/m);
  const end = workflow.search(/^\s+packaged(?:-build)?:\s*$/m);
  assert.ok(start >= 0 && end > start, 'local job missing from workflow');
  return workflow.slice(start, end);
}

function topLevelNames(file: string): string[] {
  const source = readFileSync(join(root, file), 'utf8');
  return [...source.matchAll(/^test\(\s*(['"])([^'"]+)\1(?:\s*\+\s*transport)?/gm)].map((match) => match[2]);
}

test('GitHub Actions workflows run only on manual dispatch', () => {
  for (const name of readdirSync(workflowsDir).filter((name) => /\.ya?ml$/.test(name))) {
    const lines = readFileSync(join(workflowsDir, name), 'utf8')
      .split(/\r?\n/)
      .filter((line) => line.trim() && !line.trimStart().startsWith('#'));
    const index = lines.findIndex((line) => /^on:/.test(line));
    assert.ok(index >= 0, `${name} must declare manual dispatch`);
    assert.equal(lines[index].trimEnd(), 'on:', name);
    assert.equal(lines[index + 1]?.trimEnd(), '  workflow_dispatch:', name);
    assert.doesNotMatch(lines[index + 2] ?? '', /^\s/, `${name} must not add other triggers`);
  }
});

test('release packaging includes the standalone relay only on Linux', { skip: process.platform === 'win32' }, (t) => {
  const build = release.split('  build:\n')[1]?.split('  draft:\n')[0];
  assert.ok(build);
  const script = build.split('        run: |\n')[1]?.split('          cd "$extracted"')[0];
  const inventory = release.split('      - name: Check platform archive inventory\n')[1]
    ?.split('        run: |\n')[1]?.split('      - uses: actions/attest@')[0];
  assert.ok(script);
  assert.ok(inventory);
  const suffixTemplate = '${{ github.ref_name }}-${{ matrix.platform }}.tar.gz';
  const archiveEnv = build.split('    env:\n')[1]?.split('    steps:\n')[0];
  assert.ok(archiveEnv);
  const cliTemplate = archiveEnv.match(/^      CLI_ARCHIVE: (.+)$/m)?.[1];
  const relayTemplate = archiveEnv.match(/^      RELAY_ARCHIVE: (.+)$/m)?.[1];
  assert.equal(cliTemplate, `dist/release/darkband-${suffixTemplate}`);
  assert.equal(relayTemplate, `dist/release/darkband-relay-${suffixTemplate}`);
  assert.doesNotMatch(release, /dist\/release\/\*\.tar\.gz/);
  assert.match(release, /^ +subject-path: \$\{\{ env\.CLI_ARCHIVE \}\}$/m);
  assert.match(release, /^ +subject-path: \$\{\{ env\.RELAY_ARCHIVE \}\}$/m);
  assert.match(release, /^ +path: \|\n +\$\{\{ env\.CLI_ARCHIVE \}\}\n +\$\{\{ env\.RELAY_ARCHIVE \}\}$/m);
  assert.match(release, /^ +path: \$\{\{ env\.CLI_ARCHIVE \}\}$/m);
  const integrations = topLevelNames('test/send.test.mjs').filter(name => /^(MCP |OpenClaw )/.test(name));
  const tap = integrations.map((name, i) => `ok ${i + 1} - ${name}`);
  const missing = integrations.find(name => name.startsWith('OpenClaw '));
  assert.ok(missing);
  const substituted = tap.join('\n').replace(missing, 'MCP unrelated test');
  // Run the workflow's real tar commands with stand-ins for the toolchain and executables.
  const setup = `
    mkdir -p dist relay scripts test-vectors bin node_modules/cborg
    touch dist/darkband LICENSE relay/darkband-relay.service scripts/verify-release.sh test-vectors/NOTICE
    echo 'cborg license fixture' > node_modules/cborg/LICENSE
    for package in ciphers curves hashes post-quantum; do
      mkdir -p "node_modules/@noble/$package"
      touch "node_modules/@noble/$package/LICENSE"
    done
    npm() { [[ "$*" == "run build:relay -- $GITHUB_REF_NAME" ]] && install -m 755 dist/darkband dist/darkband-relay; }
    node() {
      case "$2" in
        process.execPath) echo "$PWD/bin/node" ;;
        "require('workerd').version") echo 1.2.3 ;;
        --test-reporter=tap)
          [[ "$DARKBAND_BIN" == "$extracted/darkband" && -x "$DARKBAND_BIN" ]] || return 1
          [[ "$3" == '--test-name-pattern=^(MCP |OpenClaw )' && "$4" == test/send.test.mjs ]] || return 1
          touch integrations-ran
          printf '%s\\n' "$INTEGRATION_TAP" ;;
        test/hosted-standalone.test.mjs) test -x "$DARKBAND_RELAY_RELEASE/dist/darkband-relay" && test -x "$DARKBAND_BIN" ;;
        *) return 1 ;;
      esac
    }
  `;
  const platforms = [...release.matchAll(/^ +platform: (\S+)$/gm)].map(match => match[1]);
  assert.deepEqual(platforms.sort(), ['linux-arm64', 'linux-x64', 'macos-arm64']);
  for (const platform of platforms) {
    const cwd = mkdtempSync(join(tmpdir(), 'darkband-package-'));
    t.after(() => rmSync(cwd, { recursive: true, force: true }));
    const linux = platform.startsWith('linux-');
    assert.ok(build.includes(`platform: ${platform}\n            relay: ${linux}\n`), platform);
    const suffix = `v1.2.3-${platform}.tar.gz`;
    const env: NodeJS.ProcessEnv = { PATH: '/usr/bin:/bin', TMPDIR: cwd, COPYFILE_DISABLE: '1', RUNNER_OS: linux ? 'Linux' : 'macOS',
      GITHUB_REF_NAME: 'v1.2.3', INTEGRATION_TAP: tap.join('\n'),
      CLI_ARCHIVE: cliTemplate.replace(suffixTemplate, suffix), RELAY_ARCHIVE: relayTemplate.replace(suffixTemplate, suffix) };
    const args = ['-eo', 'pipefail', '-c', setup + script];
    execFileSync('bash', args, { cwd, env });
    assert.ok(readdirSync(cwd).includes('integrations-ran'), platform);
    const dir = join(cwd, 'dist/release');
    const cli = `darkband-${suffix}`;
    const relay = `darkband-relay-${suffix}`;
    assert.deepEqual(readdirSync(dir).sort(), linux ? [relay, cli] : [cli]);
    const cborgLicense = execFileSync('tar', ['-xOf', join(dir, cli), 'licenses/cborg.txt'], { encoding: 'utf8' });
    assert.equal(cborgLicense, 'cborg license fixture\n', platform);
    const inventoryScript = inventory.replace('${{ matrix.relay }}', String(linux))
      .replace('${{ matrix.platform }}', platform);
    const inventoryArgs = ['-eo', 'pipefail', '-c', inventoryScript];
    execFileSync('bash', inventoryArgs, { cwd, env });
    writeFileSync(join(dir, `darkband-v1.2.3-${linux ? 'macos-arm64' : 'linux-x64'}.tar.gz`), 'foreign');
    const unexpected = spawnSync('bash', inventoryArgs, { cwd, encoding: 'utf8', env });
    assert.equal(unexpected.status, 1, platform);
    assert.match(unexpected.stdout, /created an unexpected release archive inventory/, platform);
    // Keep the pass count unchanged while replacing the OpenClaw case.
    const incomplete = mkdtempSync(join(cwd, 'incomplete-'));
    const result = spawnSync('bash', args, { cwd: incomplete, encoding: 'utf8',
      env: { ...env, INTEGRATION_TAP: substituted } });
    assert.equal(result.status, 1, platform);
    assert.ok(result.stdout.includes('Missing packaged test: ' + missing), platform);
    if (!linux) continue;
    const members = execFileSync('tar', ['-tzf', join(dir, relay)], { encoding: 'utf8' }).trim().split('\n');
    assert.deepEqual(members.sort(), [
      'dist/darkband-relay', 'relay/darkband-relay.service', 'LICENSE', 'WORKERD-NOTICE.txt', 'licenses/',
      'licenses/cborg.txt',
      ...['ciphers', 'curves', 'hashes', 'post-quantum'].map(name => `licenses/noble-${name}.txt`),
    ].sort());
    const notice = execFileSync('tar', ['-xOf', join(dir, relay), 'WORKERD-NOTICE.txt'], { encoding: 'utf8' });
    assert.match(notice, /\bworkerd\b.*Apache License 2\.0 terms in the LICENSE file included in this archive/, platform);
  }
});

test('release draft requires verified CLI and relay archives', { skip: process.platform === 'win32' }, (t) => {
  const script = release.split('  draft:\n')[1]?.split('        run: |\n')[1];
  assert.ok(script);
  assert.doesNotMatch(release, /pattern: release-|merge-multiple:/);
  for (const platform of ['linux-arm64', 'linux-x64', 'macos-arm64']) {
    assert.match(release, new RegExp(`name: release-${platform}\\n +path: artifacts/${platform}`));
  }
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-draft-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const tag = 'v1.2.3';
  const archives = [
    ...['linux-arm64', 'linux-x64', 'macos-arm64'].map(platform => `darkband-${tag}-${platform}.tar.gz`),
    ...['linux-arm64', 'linux-x64'].map(platform => `darkband-relay-${tag}-${platform}.tar.gz`),
  ];
  for (const platform of ['linux-arm64', 'linux-x64', 'macos-arm64']) {
    const artifact = join(cwd, 'artifacts', platform);
    mkdirSync(artifact, { recursive: true });
    writeFileSync(join(artifact, `darkband-${tag}-${platform}.tar.gz`), platform);
    if (platform.startsWith('linux-')) {
      writeFileSync(join(artifact, `darkband-relay-${tag}-${platform}.tar.gz`), platform);
    }
  }
  const stubs = `
    gh() {
      case "$1 $2" in
        "attestation verify") printf '%s\\n' "$@"; [[ "$3" != "$reject" ]] ;;
        "api --paginate") return 0 ;;
        "api repos/"*) echo "$GITHUB_SHA" ;;
        "release create") echo "$*" ;;
        *) return 1 ;;
      esac
    }
    sha256sum() { printf '%s\\n' "$@"; }
  `;
  function draft(reject: string) {
    rmSync(join(cwd, 'release'), { recursive: true, force: true });
    return spawnSync('bash', ['-eo', 'pipefail', '-c', stubs + script], {
      cwd, encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin', GITHUB_REPOSITORY: 'example/darkband', GITHUB_REF_NAME: tag,
        GITHUB_REF: `refs/tags/${tag}`, GITHUB_SHA: 'a'.repeat(40), reject },
    });
  }
  const macos = join(cwd, 'artifacts/macos-arm64');
  const macosArchive = join(macos, `darkband-${tag}-macos-arm64.tar.gz`);
  const substitutedArchive = join(macos, `darkband-${tag}-linux-x64.tar.gz`);
  rmSync(macosArchive);
  writeFileSync(substitutedArchive, 'foreign');
  const substituted = draft('');
  assert.equal(substituted.status, 1);
  assert.doesNotMatch(substituted.stdout, /release create/);
  rmSync(substitutedArchive);
  writeFileSync(macosArchive, 'macos-arm64');
  const failed = draft(archives.at(-1)!);
  assert.equal(failed.status, 1);
  assert.doesNotMatch(failed.stdout, /release create/);
  const result = draft('');
  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.trim().split('\n');
  assert.deepEqual(lines.slice(0, -1), archives.flatMap(name => [
    'attestation', 'verify', name, '--repo', 'example/darkband',
    '--signer-workflow', 'example/darkband/.github/workflows/release.yml',
    '--source-ref', `refs/tags/${tag}`, '--source-digest', 'a'.repeat(40), '--deny-self-hosted-runners',
  ]));
  assert.deepEqual(readFileSync(join(cwd, 'release/SHA256SUMS'), 'utf8').trim().split('\n'), archives);
  assert.ok(result.stdout.includes(`release create ${tag} ${archives.join(' ')} SHA256SUMS `));
  assert.match(result.stdout, / --draft /);
});

test('CI local matrix covers every npm run test:local file', () => {
  const script = pkg.scripts['test:local'];
  assert.ok(script, 'test:local script');
  const tokens = script.replace(/^node --test\s+/, '').split(/\s+/).filter(Boolean);
  const expected = new Set(tokens.flatMap(expand));
  const listed = new Set([...localJob().matchAll(/test\/[\w.-]+\.test\.mjs/g)].map((match) => match[0]));
  assert.deepEqual([...listed].sort(), [...expected].sort());
});

test('local browser groups cover the npm browser entrypoint', () => {
  assert.equal(pkg.scripts['test:web'], 'node --test test/web-browser.test.mjs');
  const names = topLevelNames('test/web-browser.test.mjs');
  assert.equal(names.filter(name => name.startsWith('hosted browser resumes ')).length, 1);
  assert.ok(names.length > 1);
});

test('hosted-cli name-pattern shards partition every top-level case', () => {
  const patterns = [...localJob().matchAll(/^\s+pattern:\s*(.+)\s*$/gm)].map((match) => match[1].trim());
  assert.equal(patterns.length, 3);
  const names = topLevelNames('test/hosted-cli.test.mjs');
  assert.ok(names.length >= 3, 'hosted-cli tests');
  const hits = names.map((name) => patterns.filter((pattern) => new RegExp(pattern).test(name)));
  for (const [index, matched] of hits.entries()) {
    assert.equal(matched.length, 1, `${names[index]} matched ${matched.length} shards`);
  }
});

test('unit job still runs the package test scripts', () => {
  const unit = workflow.slice(workflow.search(/^\s+unit:\s*$/m), workflow.search(/^\s+local:\s*$/m));
  assert.match(unit, /if ! command -v shellcheck\b[\s\S]*?sudo apt-get install -y shellcheck\b[\s\S]*?- run: npm test\b/);
  assert.match(unit, /npm run test:interop\b/);
  assert.match(pkg.scripts['test:node'] ?? '', /--test-concurrency=/);
  assert.match(pkg.scripts['test:interop'] ?? '', /--test-concurrency=/);
});

test('Cursor cloud environments provision ShellCheck and npm dependencies', () => {
  const environment = JSON.parse(readFileSync(join(root, '.cursor/environment.json'), 'utf8'));
  assert.match(environment.install, /command -v shellcheck\b.*\|\|.*apt-get update && sudo apt-get install -y shellcheck\b.*&& npm ci\b/);
});

test('local and packaged empty-shard guards read TAP', () => {
  const local = localJob();
  const packaged = workflow.slice(workflow.search(/^\s+packaged:\s*$/m));
  assert.equal([...local.matchAll(/--test-reporter=tap/g)].length, 2);
  assert.match(local, /\^# tests /);
  assert.match(packaged, /--test-reporter=tap/);
  assert.match(packaged, /\^# tests /);
});

test('packaged shards install Python and exercise CLI interoperability and onboarding', () => {
  const packaged = workflow.slice(workflow.search(/^\s+packaged:\s*$/m), workflow.search(/^\s+test:\s*$/m));
  assert.match(packaged, /setup-python@/);
  assert.match(packaged, /python -m pip install -r python\/requirements\.txt/);
  assert.match(packaged, /cli-interop\.test\.mjs/);
  assert.match(packaged, /test\/hosted-connect\.test\.mjs/);
});
