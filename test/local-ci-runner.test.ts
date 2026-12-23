import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

test('documentation CI runs only the docs and reference tests and propagates failure', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'db-docs-ci-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const node24 = join(cwd, 'node24/bin/node');
  mkdirSync(dirname(node24), { recursive: true });
  writeFileSync(node24, `#!/bin/bash
set -eu
if [[ $1 == -p ]]; then echo 24; exit; fi
[[ $# == 2 && $1 == --test-reporter=tap ]]
echo "$2" >> calls
if [[ $2 == "$EMPTY_FILE" ]]; then echo '# tests 0'; else echo '# tests 1'; fi
exit "$DOCS_TEST_STATUS"
`, { mode: 0o755 });

  const runner = join(import.meta.dirname, '../scripts/local-ci.sh');
  const files = ['test/docs.test.ts', 'test/wire-freeze.test.ts'];
  for (const [status, empty] of [[0, ''], [19, ''], [0, files[0]], [0, files[1]]] as const) {
    writeFileSync(join(cwd, 'calls'), '');
    const result = spawnSync('/bin/bash', [runner, 'docs'], {
      cwd, encoding: 'utf8', timeout: 10_000,
      // Only Node 24 exists in this fixture, so entering the full suite fails.
      env: { PATH: '/usr/bin:/bin', HOME: cwd, DARKBAND_CI_HOME: cwd, DOCS_TEST_STATUS: String(status), EMPTY_FILE: empty },
    });
    assert.ifError(result.error);
    assert.equal(result.status, empty ? 1 : status, result.stdout + result.stderr);
    assert.deepEqual(readFileSync(join(cwd, 'calls'), 'utf8').trim().split('\n'),
      status || empty === files[0] ? files.slice(0, 1) : files);
    assert.equal(result.stdout.includes('documentation checks passed'), !empty && status === 0);
  }
});

test('local CI isolates source workers and waits for them before packaging', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'db-ci-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const scratch = join(cwd, 'tmp');
  mkdirSync(scratch);
  function write(name: string, contents: string, mode = 0o644) {
    const path = join(cwd, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, contents, { mode });
  }
  function script(path: string, body: string) {
    write(path, `#!/bin/bash\nset -eu\n${body}\n`, 0o755);
  }
  write('.github/workflows/test.yml', `jobs:
  local:
    matrix:
      - name: shard-a
        pattern: first
      - name: shard-b
        pattern: second
      - name: shard-c
        pattern: third
  packaged:
`);
  write('test/hosted-cli.test.mjs', '');
  // Record actual waits so a fast source stub cannot hide a missing wait.
  write('stub-functions', `
wait() {
  builtin wait "$@" || return
  echo wait >> "$CI_TEST_ROOT/events"
}
source_done() {
  [[ -d "$HOME" && -d "$TMPDIR" && "$HOME" != "$TMPDIR" ]]
  [[ "$npm_config_cache" == "$CI_TEST_ROOT/npm-cache" ]]
  [[ "$PLAYWRIGHT_BROWSERS_PATH" == "$CI_TEST_ROOT/browsers" ]]
  printf 'source\\t%s\\t%s\\t%s\\n' "$1" "$HOME" "$TMPDIR" >> "$CI_TEST_ROOT/events"
}
`);
  script('tools/python/bin/python', 'exit 0');
  script('tools/node24/bin/node', `
if [[ $1 == -p ]]; then echo 24; exit; fi
source_done "$3"
echo '# tests 1'
`);
  script('tools/node26/bin/node', `
if [[ $1 == -p ]]; then echo 26; exit; fi
[[ -x "$DARKBAND_BIN" && -f "$DARKBAND_WORKER_BUNDLE" ]]
[[ " $* " == *" test/hosted-connect.test.mjs "* ]]
echo test >> "$CI_TEST_ROOT/events"
echo '# tests 1'
`);
  script('tools/node26/bin/npm', `
case "$*" in
  'run test:interop') source_done unit ;;
  'run build:cli')
    mkdir dist
    printf '#!/bin/bash\\nexit 0\\n' > dist/darkband
    chmod +x dist/darkband ;;
esac
`);
  script('node_modules/.bin/vite', `
echo build >> "$CI_TEST_ROOT/events"
mkdir -p .cloudflare/output/v1/workers/default/bundle
touch .cloudflare/output/v1/workers/default/bundle/index.js
`);
  script('node_modules/.bin/cf', 'exit 0');

  const runner = join(import.meta.dirname, '../scripts/local-ci.sh');
  const result = spawnSync('/bin/bash', [runner], {
    // The nested runner starts multiple processes while the full suite is busy.
    cwd, encoding: 'utf8', timeout: 60_000,
    env: {
      PATH: '/usr/bin:/bin', HOME: cwd, TMPDIR: scratch,
      BASH_ENV: join(cwd, 'stub-functions'), CI_TEST_ROOT: cwd,
      DARKBAND_CI_HOME: join(cwd, 'tools'),
      npm_config_cache: join(cwd, 'npm-cache'),
      PLAYWRIGHT_BROWSERS_PATH: join(cwd, 'browsers'),
    },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  const events = readFileSync(join(cwd, 'events'), 'utf8').trim().split('\n').map((line) => line.split('\t'));
  assert.deepEqual(events.slice(-2), [['build'], ['test']]);
  const sourcePhase = events.slice(0, -2);
  assert.deepEqual(sourcePhase[0]?.slice(0, 2), ['source', 'unit']);
  assert.equal(sourcePhase.filter(([event]) => event === 'wait').length, 4);
  const sources = sourcePhase.filter(([event]) => event === 'source');
  assert.deepEqual(sources.map(([, name]) => name).sort(), [
    '--test-name-pattern=first', '--test-name-pattern=second', '--test-name-pattern=third', 'test/relay.test.mjs', 'unit',
  ]);
  const directories = sources.flatMap(([, , home, temp]) => [home, temp]);
  assert.equal(new Set(directories).size, 10);
  for (const directory of directories) assert.ok(directory.startsWith(`${scratch}/`), directory);
});
