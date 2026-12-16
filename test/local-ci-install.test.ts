import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

const root = join(import.meta.dirname, '..');
const installer = 'scripts/install-local-ci.sh';
const runner = 'scripts/local-ci.sh';
const hooks = readdirSync(join(root, 'scripts/ci-hooks')).map((name) => join('scripts/ci-hooks', name));

test('local CI scripts pass ShellCheck', () => {
  const result = spawnSync('shellcheck', ['-s', 'bash', runner, installer, ...hooks], {
    cwd: root,
    encoding: 'utf8',
    timeout: 10_000,
  });
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + result.stderr);
});

test('installer protects unrelated hooks and installs or refreshes owned scripts', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-install-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const bin = join(cwd, 'bin');
  const env = {
    HOME: cwd,
    PATH: `${bin}:${process.env.PATH}`,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    PLAYWRIGHT_BROWSERS_PATH: join(cwd, 'chromium'),
  };
  function run(command: string, args: string[], failure?: RegExp, path = env.PATH) {
    const result = spawnSync(command, args, { cwd, env: { ...env, PATH: path }, encoding: 'utf8', timeout: 10_000 });
    assert.ifError(result.error);
    if (failure) {
      assert.equal(result.status, 1, result.stderr);
      assert.match(result.stderr, failure);
    } else {
      assert.equal(result.status, 0, result.stderr);
    }
    return result.stdout.trim();
  }
  const install = (failure?: RegExp, path?: string) => run('/bin/bash', [installer], failure, path);
  function put(path: string, text: string, mode = 0o644) {
    const file = join(cwd, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text, { mode });
    chmodSync(file, mode);
  }
  const copy = (path: string) => copyFileSync(join(root, path), join(cwd, path));

  run('git', ['init', '-q', '--template=']);
  mkdirSync(join(cwd, 'scripts/ci-hooks'), { recursive: true });
  for (const path of [installer, runner, ...hooks]) copy(path);
  const installedRunner = '.git/darkband-ci/local-ci.sh';
  const prePush = '.git/hooks/pre-push';
  run('git', ['config', 'core.hooksPath', 'existing-hooks']);
  install(/core\.hooksPath is set/);
  run('git', ['config', '--unset', 'core.hooksPath']);
  put(prePush, '#!/bin/bash\nexit 0\n', 0o755);
  install(/Refusing to replace existing file: .*pre-push/);
  assert.equal(readFileSync(join(cwd, prePush), 'utf8'), '#!/bin/bash\nexit 0\n');
  rmSync(join(cwd, prePush));

  put(runner, '#!/bin/bash\nexit 0\n');
  install(/Missing local CI script or ownership marker: scripts\/local-ci.sh/);
  copy(runner);
  put('bin/gh', '#!/bin/bash\nexit 0\n', 0o755);
  for (const tool of ['dirname', 'git', 'sed']) {
    const executable = run('/bin/bash', ['-c', 'type -P "$1"', 'bash', tool]);
    symlinkSync(executable, join(bin, tool));
  }
  install(/Install ShellCheck/, bin);
  put('bin/shellcheck', '#!/bin/bash\nexit 0\n', 0o755);
  const node24 = '.git/darkband-ci/node24/bin/node';
  put(node24, '#!/bin/bash\necho v23.0.0\n', 0o755);
  install(/Provision Node 24/);
  assert.equal(existsSync(join(cwd, installedRunner)), false);
  assert.equal(existsSync(join(cwd, prePush)), false);

  put(node24, `#!/bin/bash
if [[ $# == 1 && $1 == --version ]]; then
  echo v24.7.0
else
  [[ $# == 3 && $1 == --input-type=module && $2 == -e && $3 == *chromium.launch* &&
    -d "$PLAYWRIGHT_BROWSERS_PATH" ]]
fi
`, 0o755);
  put('.git/darkband-ci/node26/bin/node', '#!/bin/bash\n[[ $# == 2 && $1 == -e && $2 == *node_shared* ]]\n', 0o755);
  put('.git/darkband-ci/node26/bin/npm', '#!/bin/bash\n[[ $1 == --version ]]\n', 0o755);
  put('.git/darkband-ci/python/bin/python', `#!/bin/bash
if [[ $# == 1 && $1 == --version ]]; then
  echo Python 3.13.0
else
  [[ $# == 3 && $1 == -I && $2 == -c && $3 == 'import cryptography' ]]
fi
`, 0o755);

  install(/playwright-core install chromium --only-shell/);
  assert.equal(existsSync(join(cwd, installedRunner)), false);
  assert.deepEqual(readdirSync(join(cwd, '.git/hooks')), []);
  mkdirSync(env.PLAYWRIGHT_BROWSERS_PATH);

  function checkInstalled() {
    for (const path of [runner, ...hooks]) {
      const installed = join(cwd, path === runner ? installedRunner : path.replace('scripts/ci-hooks', '.git/hooks'));
      const contents = readFileSync(installed);
      assert.equal(statSync(installed).mode & 0o777, 0o755, path);
      assert.equal(contents.toString().split('\n')[1], '# darkband local CI', path);
      assert.deepEqual(contents, readFileSync(join(root, path)), path);
    }
  }
  install();
  checkInstalled();
  put(prePush, '#!/bin/bash\n# darkband local CI\nexit 1\n', 0o600);
  install();
  checkInstalled();
});
