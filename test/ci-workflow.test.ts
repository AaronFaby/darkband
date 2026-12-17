import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';

const root = join(import.meta.dirname, '..');
const workflowsDir = join(root, '.github/workflows');
const workflow = readFileSync(join(workflowsDir, 'test.yml'), 'utf8');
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

function topLevelHostedCliNames(): string[] {
  const source = readFileSync(join(root, 'test/hosted-cli.test.mjs'), 'utf8');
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

test('release draft requires verified CLI and relay archives', { skip: process.platform === 'win32' }, (t) => {
  const release = readFileSync(join(workflowsDir, 'release.yml'), 'utf8');
  const script = release.split('  draft:\n')[1]?.split('        run: |\n')[1];
  assert.ok(script);
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-draft-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const tag = 'v1.2.3';
  const archives = [
    ...['linux-arm64', 'linux-x64', 'macos-arm64'].map(platform => `darkband-${tag}-${platform}.tar.gz`),
    ...['linux-arm64', 'linux-x64'].map(platform => `darkband-relay-${tag}-${platform}.tar.gz`),
  ];
  const stubs = `
    gh() {
      case "$1 $2" in
        "attestation verify") echo "verify $3"; [[ "$3" != "$reject" ]] ;;
        "api --paginate") return 0 ;;
        "api repos/"*) echo "$GITHUB_SHA" ;;
        "release create") echo "$*" ;;
        *) return 1 ;;
      esac
    }
    sha256sum() { printf '%s\\n' "$@"; }
  `;
  function draft(reject: string) {
    return spawnSync('bash', ['-eo', 'pipefail', '-c', stubs + script], {
      cwd, encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin', GITHUB_REPOSITORY: 'example/darkband', GITHUB_REF_NAME: tag,
        GITHUB_REF: `refs/tags/${tag}`, GITHUB_SHA: 'a'.repeat(40), reject },
    });
  }
  const failed = draft(archives.at(-1)!);
  assert.equal(failed.status, 1);
  assert.doesNotMatch(failed.stdout, /release create/);
  const result = draft('');
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(result.stdout.trim().split('\n').slice(0, 5), archives.map(name => `verify ${name}`));
  assert.deepEqual(readFileSync(join(cwd, 'SHA256SUMS'), 'utf8').trim().split('\n'), archives);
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

test('hosted-cli name-pattern shards partition every top-level case', () => {
  const patterns = [...localJob().matchAll(/^\s+pattern:\s*(.+)\s*$/gm)].map((match) => match[1].trim());
  assert.equal(patterns.length, 3);
  const names = topLevelHostedCliNames();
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

test('packaged shards install Python for cli-interop', () => {
  const packaged = workflow.slice(workflow.search(/^\s+packaged:\s*$/m), workflow.search(/^\s+test:\s*$/m));
  assert.match(packaged, /setup-python@/);
  assert.match(packaged, /python -m pip install -r python\/requirements\.txt/);
  assert.match(packaged, /cli-interop\.test\.mjs/);
});
