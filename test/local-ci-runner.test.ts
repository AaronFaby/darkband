import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

const runner = join(import.meta.dirname, '../scripts/local-ci.sh');
const browserFile = 'test/web-browser.test.mjs';
const browserInclude = '--test-name-pattern=^hosted browser resumes ';
const browserExclude = '--test-skip-pattern=^hosted browser resumes ';

function assertTimed(output: string, message: string) {
  assert.ok(output.split('\n').some((line) =>
    line.startsWith(`Darkband CI: ${message} in `) && / \d+s$/.test(line)), output);
}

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
    const output = result.stdout + result.stderr;
    assertTimed(output, 'docs finished');
    const failedFile = empty || (status ? files[0] : '');
    if (failedFile) assertTimed(output, `${failedFile} failed (${result.status})`);
    else for (const file of files) assertTimed(output, `${file} passed`);
  }
});

test('documentation CI reports slow tests from Node TAP output', {
  skip: !process.versions.node.startsWith('24.') && 'The local CI runner requires Node 24',
}, (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'db-docs-tap-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const node24 = join(cwd, 'node24/bin/node');
  mkdirSync(dirname(node24), { recursive: true });
  symlinkSync(process.execPath, node24);
  mkdirSync(join(cwd, 'test'));
  for (const file of ['docs', 'wire-freeze']) {
    writeFileSync(join(cwd, `test/${file}.test.ts`), `import test from 'node:test';\ntest('${file} fixture', () => {});\n`);
  }
  const result = spawnSync('/bin/bash', [runner, 'docs'], {
    cwd, encoding: 'utf8', timeout: 10_000,
    env: { PATH: '/usr/bin:/bin', HOME: cwd, TMPDIR: cwd, DARKBAND_CI_HOME: cwd },
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /^Darkband CI: test\/docs\.test\.ts slow test \d+\.\d ms - docs fixture$/m);
});

test('reduced CI installs, typechecks, and runs distinct selected tests in order', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'db-ci-reduced-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const scratch = join(cwd, 'tmp');
  mkdirSync(scratch);
  function script(name: string, contents: string) {
    const path = join(cwd, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, `#!/bin/bash\nset -eu\n${contents}\n`, { mode: 0o755 });
  }
  script('node26/bin/node', '[[ $1 == -p ]] && echo 26');
  script('node26/bin/npm', `
[[ "$npm_config_cache" == "$PWD/npm-cache" ]]
case "$*" in
  'ci --prefer-offline --no-audit --no-fund') step=install ;;
  'run typecheck') step=typecheck ;;
  *) exit 2 ;;
esac
printf '%s\t%s\t%s\n' "$step" "$HOME" "$TMPDIR" >> calls
if [[ $step == "$FAIL_STEP" ]]; then exit 19; fi
`);
  script('node24/bin/node', `
if [[ $1 == -p ]]; then echo 24; exit; fi
[[ $1 == --test-reporter=tap ]]
if [[ $2 == '${browserInclude}' || $2 == '${browserExclude}' ]]; then
  [[ $# == 3 && $3 == '${browserFile}' ]]
else
  [[ $# == 2 && $2 != '${browserFile}' ]]
fi
[[ -d "$HOME" && -d "$TMPDIR" && "$HOME" != "$TMPDIR" ]]
printf '%s\t%s\t%s\n' "$2" "$HOME" "$TMPDIR" >> calls
if [[ $2 == "$EMPTY_FILE" ]]; then echo '# tests 0'; exit; fi
echo '# tests 2'
if [[ $2 == "$FAIL_STEP" ]]; then
  echo '# pass 1'
  echo '# fail 1'
  exit 19
fi
echo '# pass 2'
`);

  function run(args: string[], failStep = '', emptyFile = '') {
    writeFileSync(join(cwd, 'calls'), '');
    const result = spawnSync('/bin/bash', [runner, ...args], {
      cwd, encoding: 'utf8', timeout: 10_000,
      // Python and the packaged build tools are deliberately absent.
      env: {
        PATH: '/usr/bin:/bin', HOME: cwd, TMPDIR: scratch, DARKBAND_CI_HOME: cwd,
        npm_config_cache: join(cwd, 'npm-cache'), FAIL_STEP: failStep, EMPTY_FILE: emptyFile,
      },
    });
    assert.ifError(result.error);
    const events = readFileSync(join(cwd, 'calls'), 'utf8').split('\n').filter(Boolean).map((line) => line.split('\t'));
    return { status: result.status, output: result.stdout + result.stderr, events };
  }

  const docs = 'test/docs.test.ts';
  const wire = 'test/wire-freeze.test.ts';
  const ts = 'test/client-delivery.test.ts';
  const mjs = 'test/cli.test.mjs';
  const plugin = 'plugins/openclaw/test/entry.test.mjs';
  for (const suite of ['quick', 'standard']) {
    const result = run([suite, docs, ts, mjs, docs, plugin, ts]);
    assert.equal(result.status, 0, result.output);
    const stages = ['install', 'typecheck', docs, ts, mjs, plugin, wire];
    assert.deepEqual(result.events.map(([stage]) => stage), stages);
    const directories = result.events.slice(1).flatMap(([, home, temp]) => [home, temp]);
    assert.equal(new Set(directories).size, directories.length);
    for (const directory of directories) assert.ok(directory?.startsWith(`${scratch}/`), directory);
    for (const stage of stages) assertTimed(result.output, `${stage} passed`);
    assertTimed(result.output, `${suite} finished`);

    const browser = run([suite, mjs, browserFile, browserFile, plugin]);
    assert.equal(browser.status, 0, browser.output);
    const browserStages = browser.events.map(([stage]) => stage);
    assert.deepEqual(browserStages.filter((stage) => !stage.startsWith('--test-')),
      ['install', 'typecheck', mjs, plugin, docs, wire]);
    assert.deepEqual(browserStages.filter((stage) => stage.startsWith('--test-')).sort(), [browserInclude, browserExclude]);
    const browserDirectories = browser.events.slice(1).flatMap(([, home, temp]) => [home, temp]);
    assert.equal(new Set(browserDirectories).size, browserDirectories.length);
    for (const stage of ['browser-hosted', 'browser-rest']) assertTimed(browser.output, `${stage} passed`);
  }

  for (const [failStep, emptyFile, stages] of [
    ['install', '', ['install']],
    ['typecheck', '', ['install', 'typecheck']],
    [mjs, '', ['install', 'typecheck', mjs]],
    ['', mjs, ['install', 'typecheck', mjs]],
  ] as const) {
    const result = run(['quick', mjs, plugin], failStep, emptyFile);
    assert.equal(result.status, emptyFile ? 1 : 19, result.output);
    assert.deepEqual(result.events.map(([stage]) => stage), stages);
    assertTimed(result.output, `${failStep || emptyFile} failed (${result.status})`);
    assertTimed(result.output, 'quick finished');
    if (emptyFile) assert.match(result.output, /ran no tests/);
  }

  for (const args of [
    ['quick'], ['standard', '--test'], ['quick', 'test/../bad.test.ts'],
    ['quick', 'test/Uppercase.test.ts'], ['standard', 'plugins/openclaw/test/under_score.test.mjs'],
    ['standard', 'plugins/openclaw/test/bad.test.ts'], ['full', ts], ['unknown'],
  ]) {
    const result = run(args);
    assert.equal(result.status, 1, result.output);
    assert.deepEqual(result.events, []);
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
  write('test/hosted-connect.test.mjs', '');
  write('test/hosted-lifecycle.test.mjs', '');
  // Record actual waits so a fast source stub cannot hide a missing wait.
  write('stub-functions', `
wait() {
  local status=0
  builtin wait "$@" || status=$?
  echo wait >> "$CI_TEST_ROOT/events"
  return "$status"
}
source_done() {
  [[ -d "$HOME" && -d "$TMPDIR" && "$HOME" != "$TMPDIR" ]]
  [[ "$npm_config_cache" == "$CI_TEST_ROOT/npm-cache" ]]
  [[ "$PLAYWRIGHT_BROWSERS_PATH" == "$CI_TEST_ROOT/browsers" ]]
  printf 'source\\t%s\\t%s\\t%s\\n' "$1" "$HOME" "$TMPDIR" >> "$CI_TEST_ROOT/events"
}
tap_result() {
  local indent="\${4:-}"
  printf "%s%s 1 - %s\\n%s  ---\\n%s  duration_ms: %s\\n%s  type: '%s'\\n%s  ...\\n" \
    "$indent" "$1" "$2" "$indent" "$indent" "$3" "$indent" "\${5:-test}" "$indent"
}
`);
  script('tools/python/bin/python', `
if [[ $1 != -I ]]; then
  [[ $PYTHONPATH == python && "$*" == '-m unittest discover -s python/tests -v' ]]
  printf 'unit-step\tpython\n' >> "$CI_TEST_ROOT/events"
fi
`);
  script('tools/node24/bin/node', `
if [[ $1 == -p ]]; then echo 24; exit; fi
if [[ $1 == --test-reporter=tap ]]; then
  [[ $# == 3 && $3 == '${browserFile}' ]]
  [[ $2 == '${browserInclude}' || $2 == '${browserExclude}' ]]
  name=$2
else
  [[ $1 == --test && $2 == --test-reporter=tap ]]
  if [[ $3 == --test-concurrency=3 ]]; then
    [[ "$*" == '--test --test-reporter=tap --test-concurrency=3 test/relay.test.mjs test/cli.test.mjs test/send.test.mjs test/hosted-connect.test.mjs test/hosted-lifecycle.test.mjs' ]]
  else
    [[ $# == 4 && $4 == test/hosted-cli.test.mjs ]]
  fi
  name=$3
fi
source_done "$name"
echo 'TAP version 13'
if [[ $name == "$EMPTY_SOURCE" ]]; then echo '# tests 0'; exit; fi
if [[ $name == "$FAIL_SOURCE" ]]; then
  tap_result 'not ok' "$name" 42.1
  echo '# tests 1'
  exit 19
fi
tap_result ok "$name" 42.1
echo '# tests 1'
`);
  script('tools/node26/bin/node', `
if [[ $1 == -p ]]; then echo 26; exit; fi
[[ -x "$DARKBAND_BIN" && -f "$DARKBAND_WORKER_BUNDLE" ]]
[[ "$*" == '--test --test-reporter=tap test/cli.test.mjs test/hosted-cli.test.mjs test/hosted-connect.test.mjs test/cli-interop.test.mjs' ]]
echo test >> "$CI_TEST_ROOT/events"
echo 'TAP version 13'
tap_result ok 'packaged test' 33.4
echo '# tests 1'
`);
  script('tools/node26/bin/npm', `
case "$*" in
  test|'run test:interop')
    [[ $NODE_OPTIONS == '--test-reporter=tap' ]]
    printf 'unit-step\t%s\n' "$*" >> "$CI_TEST_ROOT/events"
    echo 'TAP version 13'
    tap_result ok "$*" 11.2
    if [[ $* == test ]]; then
      tap_result ok 'slowest' 101.8
      tap_result ok $'invalid \\033[31m\\t${'x'.repeat(130)}' 81.7
      tap_result ok 'nested' 41.3 '    '
      tap_result ok 'fourth' 11.5
      tap_result ok 'fastest' 1
      tap_result ok 'skipped # SKIP diagnostic' 333
      tap_result ok 'aggregate suite' 500 '' suite
    fi
    if [[ $* == 'run test:interop' ]]; then source_done unit; fi ;;
  'run build:cli')
    [[ -z \${NODE_OPTIONS:-} ]]
    mkdir dist
    printf '#!/bin/bash\\nexit 0\\n' > dist/darkband
    chmod +x dist/darkband ;;
  *)
    [[ -z \${NODE_OPTIONS:-} ]]
    printf 'unit-step\t%s\n' "$*" >> "$CI_TEST_ROOT/events" ;;
esac
`);
  script('node_modules/.bin/vite', `
echo build >> "$CI_TEST_ROOT/events"
mkdir -p .cloudflare/output/v1/workers/default/bundle
touch .cloudflare/output/v1/workers/default/bundle/index.js
`);
  script('node_modules/.bin/cf', 'exit 0');

  function run(failSource = '', emptySource = '') {
    writeFileSync(join(cwd, 'events'), '');
    const result = spawnSync('/bin/bash', [runner], {
      // The nested runner starts multiple processes while the full suite is busy.
      cwd, encoding: 'utf8', timeout: 60_000,
      env: {
        PATH: '/usr/bin:/bin', HOME: cwd, TMPDIR: scratch,
        BASH_ENV: join(cwd, 'stub-functions'), CI_TEST_ROOT: cwd, FAIL_SOURCE: failSource, EMPTY_SOURCE: emptySource,
        DARKBAND_CI_HOME: join(cwd, 'tools'),
        npm_config_cache: join(cwd, 'npm-cache'),
        PLAYWRIGHT_BROWSERS_PATH: join(cwd, 'browsers'),
      },
    });
    assert.ifError(result.error);
    const events = readFileSync(join(cwd, 'events'), 'utf8').trim().split('\n').map((line) => line.split('\t'));
    return { status: result.status, output: result.stdout + result.stderr, events };
  }
  const failure = run('--test-name-pattern=second');
  assert.equal(failure.status, 1, failure.output);
  assert.equal(failure.events.filter(([event]) => event === 'wait').length, 6);
  assert.ok(!failure.events.some(([event]) => event === 'build' || event === 'test'));
  assert.ok(!failure.output.includes('all checks passed'));
  assertTimed(failure.output, 'hosted-cli-1 failed (19)');
  assert.match(failure.output, /^Darkband CI: hosted-cli-1 slow test 42\.1 ms - --test-name-pattern=second$/m);
  assertTimed(failure.output, 'full finished');

  for (const [failSource, emptySource, stage, status] of [
    [browserInclude, '', 'browser-hosted', 19],
    [browserExclude, '', 'browser-rest', 19],
    ['', browserInclude, 'browser-hosted', 1],
    ['', browserExclude, 'browser-rest', 1],
  ] as const) {
    const browserFailure = run(failSource, emptySource);
    assert.equal(browserFailure.status, 1, browserFailure.output);
    assert.deepEqual(browserFailure.events.filter(([event]) => event === 'source').map(([, name]) => name).sort(),
      ['--test-concurrency=3', browserInclude, browserExclude, 'unit']);
    assert.equal(browserFailure.events.filter(([event]) => event === 'wait').length, 3);
    assert.ok(!browserFailure.events.some(([event]) => event === 'build' || event === 'test'));
    assert.ok(!browserFailure.output.includes('all checks passed'));
    assertTimed(browserFailure.output, `${stage} failed (${status})`);
    if (emptySource) assert.match(browserFailure.output, /ran no tests/);
    assertTimed(browserFailure.output, 'full finished');
  }

  const { status, output, events } = run();
  assert.equal(status, 0, output);
  assert.deepEqual(events.slice(-2), [['build'], ['test']]);
  const sourcePhase = events.slice(0, -2);
  assert.deepEqual(sourcePhase.filter(([event]) => event === 'unit-step').map(([, step]) => step), [
    'ci --prefer-offline --no-audit --no-fund', 'run typecheck', 'test', 'run demo', 'python', 'run test:interop',
  ]);
  assert.equal(sourcePhase.filter(([event]) => event === 'wait').length, 6);
  const firstHosted = output.search(/^Darkband CI: hosted-cli-\d started$/m);
  assert.ok(firstHosted >= 0, output);
  for (const stage of ['browser-hosted', 'browser-rest']) {
    assertTimed(output.slice(0, firstHosted), `${stage} passed`);
  }
  const sources = sourcePhase.filter(([event]) => event === 'source');
  assert.deepEqual(sources[0]?.slice(0, 2), ['source', 'unit']);
  assert.deepEqual(sources.map(([, name]) => name).sort(), [
    '--test-concurrency=3', browserInclude, '--test-name-pattern=first', '--test-name-pattern=second',
    '--test-name-pattern=third', browserExclude, 'unit',
  ]);
  const directories = sources.flatMap(([, , home, temp]) => [home, temp]);
  assert.equal(new Set(directories).size, directories.length);
  for (const directory of directories) assert.ok(directory.startsWith(`${scratch}/`), directory);
  for (const stage of [
    'install', 'typecheck', 'unit', 'demo', 'python', 'interop', 'local', 'browser-hosted', 'browser-rest',
    'hosted-cli-0', 'hosted-cli-1', 'hosted-cli-2', 'packaged-build', 'packaged-cli',
  ]) assertTimed(output, `${stage} passed`);
  const unitPrefix = 'Darkband CI: unit slow test ';
  assert.deepEqual(output.split('\n').filter((line) => line.startsWith(unitPrefix))
    .map((line) => line.slice(unitPrefix.length)), [
    '101.8 ms - slowest', `81.7 ms - invalid ?[31m?${'x'.repeat(106)}`,
    '41.3 ms - nested', '11.5 ms - fourth', '11.2 ms - test',
  ]);
  for (const [stage, summary] of [
    ['browser-hosted', `42.1 ms - ${browserInclude}`], ['browser-rest', `42.1 ms - ${browserExclude}`],
    ['interop', '11.2 ms - run test:interop'],
    ['local', '42.1 ms - --test-concurrency=3'], ['hosted-cli-0', '42.1 ms - --test-name-pattern=first'],
    ['hosted-cli-1', '42.1 ms - --test-name-pattern=second'], ['hosted-cli-2', '42.1 ms - --test-name-pattern=third'],
    ['packaged-cli', '33.4 ms - packaged test'],
  ]) assert.ok(output.split('\n').includes(`Darkband CI: ${stage} slow test ${summary}`), output);
  assertTimed(output, 'full finished');
});
