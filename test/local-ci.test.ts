import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

test('Git ignores local credentials and documented invitation names but keeps project JSON visible', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-ignore-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const env = { PATH: process.env.PATH, HOME: cwd, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' };
  execFileSync('git', ['init', '-q'], { cwd, env });
  copyFileSync(join(import.meta.dirname, '..', '.gitignore'), join(cwd, '.gitignore'));
  const ignored = [
    'invite.json', 'room-invite.json', 'local/alex-invite.json', 'planning.invite',
    'tester-invite.json', '.darkband-invites/tester.json', 'invites/author.json',
    'grants/reviewer.json', '.env.example', '.dev.vars.example', 'local/darkband-relay.env',
  ];
  const matches = execFileSync('git', ['check-ignore', '--', ...ignored, 'package.json', 'test-vectors/pairwise-v1.json'],
    { cwd, env, encoding: 'utf8' });
  assert.deepEqual(matches.trim().split('\n'), ignored);
});

test('local CI gates committed branch tips and reports only verified GitHub updates', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-hooks-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const bin = join(cwd, 'bin');
  mkdirSync(bin);
  const env = {
    PATH: `${bin}:${process.env.PATH}`,
    HOME: cwd,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GH_TOKEN: 'test-token',
    MOCK_CI: join(cwd, '.git/darkband-ci'),
  };
  function run(command: string, args: string[], input = '', succeeds = true) {
    const result = spawnSync(command, args, { cwd, env, input, encoding: 'utf8', timeout: 10_000 });
    assert.ifError(result.error);
    assert.equal(result.status === 0, succeeds, `${command} ${args.join(' ')}\n${result.stderr}`);
    return result;
  }
  function git(...args: string[]) {
    return run('git', args).stdout.trim();
  }
  const origin = 'https://github.com/AaronFaby/darkband.git';
  const credentials = 'ci-user:dummy%40token';
  const rewrittenBase = `https://${credentials}@github.com/`;
  const url = `${rewrittenBase}AaronFaby/darkband.git`;
  git('init', '-q', '--object-format=sha1');
  git('config', 'user.name', 'Local CI test');
  git('config', 'user.email', 'test@example.invalid');
  git('remote', 'add', 'origin', origin);
  git('config', `url.${rewrittenBase}.insteadOf`, 'https://github.com/');
  assert.equal(git('remote', 'get-url', '--push', 'origin'), url);
  writeFileSync(join(cwd, 'snapshot'), 'first\n');
  mkdirSync(join(cwd, 'test'));
  const releasePin = "  assert.equal(tag, 'v0.1.0-alpha.13', 'The verification recipe must use the current public release');";
  const docsImports = `import assert from 'node:assert/strict';
import test from 'node:test';
`;
  const releaseDocsTest = `
test('fixture docs check', () => {
  const tag = 'v0.1.0-alpha.13';
  assert.ok(tag.startsWith('v0.1.0-'));
${releasePin}
});
`;
  const existingDocsTest = `
test('existing assertion', () => {
  assert.equal(1, 1);
});
`;
  const docsTest = docsImports + releaseDocsTest + existingDocsTest;
  writeFileSync(join(cwd, 'test/docs.test.ts'), docsTest);
  git('add', 'snapshot', 'test/docs.test.ts');
  git('commit', '-qm', 'First');
  const first = git('rev-parse', 'HEAD');
  writeFileSync(join(cwd, 'snapshot'), 'second\n');
  git('commit', '-qam', 'Second');
  const second = git('rev-parse', 'HEAD');
  writeFileSync(join(cwd, 'snapshot'), 'uncommitted\n');

  mkdirSync(join(env.MOCK_CI, 'node24/bin'), { recursive: true });
  symlinkSync(process.execPath, join(env.MOCK_CI, 'node24/bin/node'));
  const mock = (name: string, body: string) => writeFileSync(join(env.MOCK_CI, name), body);
  const log = (name: string) => readFileSync(join(env.MOCK_CI, name), 'utf8').trim().split('\n').filter(Boolean);
  mock('suite-log', '');
  mock('gh-log', '');
  mock('status-log', '');
  mock('local-ci.sh', `set -eu
case $1 in
  docs|full) [[ $# == 1 ]] ;;
  quick|standard) [[ $# -gt 1 ]] ;;
  *) exit 1 ;;
esac
printf '%s\n' "$@" > "$DARKBAND_CI_HOME/arguments"
[[ ! -d .git && -z \${GH_TOKEN:-} && -z \${GIT_CONFIG_GLOBAL:-} ]] || exit 1
[[ $HOME != "$DARKBAND_CI_HOME" && -d $HOME && -d $TMPDIR ]]
if read -r unexpected; then exit 1; fi
printf '%s\n' "$TMPDIR" > "$DARKBAND_CI_HOME/suite-temp"
file=snapshot
[[ ! -f docs/moved.md ]] || file=docs/moved.md
printf '%s %s\n' "$1" "$(cat "$file")" >> "$DARKBAND_CI_HOME/suite-log"
[[ ! -f $DARKBAND_CI_HOME/fail-suite ]]
`);
  writeFileSync(join(bin, 'gh'), `#!/bin/bash
set -eu
[[ $1 == api && $GH_TOKEN == test-token ]]
if [[ $2 == graphql ]]; then
  [[ $3 == --hostname && $4 == github.com && $6 == *AaronFaby*darkband* ]]
  printf '%s\n' "$8" >> "$MOCK_CI/gh-log"
  cat "$MOCK_CI/tip"
else
  [[ $2 == --hostname && $3 == github.com && $4 == --method && $5 == POST ]]
  [[ $* == *'state=success'* && $* == *'context=ci/local-macos'* ]]
  [[ ! -f $MOCK_CI/fail-gh ]] || exit 1
  printf '%s\n' "$6" >> "$MOCK_CI/gh-log"
  printf '%s\n' "\${@: -1}" >> "$MOCK_CI/status-log"
fi
`, { mode: 0o755 });
  for (const name of ['pre-push', 'reference-transaction', 'darkband-ci']) {
    const hook = join(cwd, '.git/hooks', name);
    copyFileSync(join(import.meta.dirname, '..', 'scripts/ci-hooks', name), hook);
    chmodSync(hook, 0o755);
  }
  const prePush = '.git/hooks/pre-push';
  const helper = '.git/hooks/darkband-ci';
  const zero = '0'.repeat(40);
  const feature = `refs/heads/main ${first} refs/heads/feature ${zero}\n`;
  const secondBranch = `refs/heads/main ${second} refs/heads/second ${zero}\n`;
  const checkedPush = run(prePush, ['origin', url], feature + secondBranch + feature.replace('feature', 'duplicate') +
    `(delete) ${zero} refs/heads/delete ${first}\nrefs/tags/test ${second} refs/tags/test ${zero}\n`);
  assert.ok(!(checkedPush.stdout + checkedPush.stderr).includes(credentials));
  assert.deepEqual(log('suite-log'), ['full first', 'full second']);
  assert.deepEqual(log('gh-log'), []);
  assert.equal(readFileSync(join(cwd, 'snapshot'), 'utf8'), 'uncommitted\n');

  // The real committed hook runs for local ref updates. The mock models GitHub's independent view.
  git('update-ref', 'refs/remotes/upstream/feature', first);
  git('update-ref', 'refs/remotes/origin/unrelated', first);
  assert.deepEqual(log('gh-log'), []);
  mock('tip', second);
  git('update-ref', 'refs/remotes/origin/feature', first);
  assert.deepEqual(log('gh-log'), ['ref=refs/heads/feature']);
  mock('tip', first);
  mock('fail-gh', '');
  run(helper, ['report', 'origin', 'feature', first], '', false);
  rmSync(join(env.MOCK_CI, 'fail-gh'));
  run(helper, ['report', 'origin', 'feature', first]);
  assert.equal(log('gh-log').at(-1), `repos/AaronFaby/darkband/statuses/${first}`);
  assert.equal(log('status-log').at(-1), 'description=Passed local macOS CI (full)');
  mock('tip', second);
  git('update-ref', 'refs/remotes/origin/second', second);
  assert.equal(log('gh-log').at(-1), `repos/AaronFaby/darkband/statuses/${second}`);
  run(helper, ['report', 'origin', 'second', second], '', false);
  git('remote', 'set-url', 'origin', url);
  run(helper, ['verify', 'origin', 'second', second]);
  assert.deepEqual(log('suite-log'), ['full first', 'full second', 'full second']);

  const ghLog = log('gh-log');
  const wrongHost = 'https://github.com@elsewhere.invalid/AaronFaby/darkband.git';
  for (const invalid of [
    wrongHost,
    `${rewrittenBase}someone-else/darkband.git`,
    `${url}?key=value`,
    `${url}#fragment`,
    'https://ci@user@github.com/AaronFaby/darkband',
    'https://ci%xx@github.com/AaronFaby/darkband',
  ]) {
    git('remote', 'set-url', 'origin', invalid);
    assert.match(run(helper, ['verify', 'origin', 'feature', first], '', false).stderr, /Status reporting requires origin/);
  }
  git('remote', 'set-url', 'origin', origin);
  mock('tip', first);
  run(prePush, ['origin', wrongHost], feature);
  run(helper, ['report', 'origin', 'feature', first], '', false);

  git('config', '--add', 'remote.origin.url', '');
  run(prePush, ['origin', url], feature);
  git('config', '--unset-all', 'remote.origin.url', '^$');
  run(helper, ['report', 'origin', 'feature', first], '', false);
  assert.deepEqual(log('gh-log'), ghLog);

  // Exercise an actual rejected push with the trusted hook and a disposable local remote.
  const remote = join(cwd, 'upstream');
  git('init', '-q', '--bare', remote);
  git('remote', 'add', 'upstream', remote);
  mock('fail-suite', '');
  assert.match(run('git', ['push', 'upstream', 'HEAD:refs/heads/feature'], '', false).stderr, /Checks failed/);
  assert.equal(git('ls-remote', 'upstream'), '');
  rmSync(join(env.MOCK_CI, 'fail-suite'));
  git('push', 'upstream', 'HEAD:refs/heads/feature');
  assert.equal(git('ls-remote', 'upstream'), `${second}\trefs/heads/feature`);

  function commitFiles(files: Record<string, string>) {
    for (const [path, content] of Object.entries(files)) {
      mkdirSync(dirname(join(cwd, path)), { recursive: true });
      writeFileSync(join(cwd, path), content);
      git('add', '--', path);
    }
    git('commit', '-qm', 'Change fixture files');
    return git('rev-parse', 'HEAD');
  }
  function pushCandidate(sha: string, branch: string, succeeds = true) {
    return run(prePush, ['origin', url], `HEAD ${sha} refs/heads/${branch} ${zero}\n`, succeeds);
  }
  git('restore', 'snapshot');
  git('update-ref', 'refs/remotes/origin/main', second);
  const beforeEmptyDiff = log('suite-log');
  pushCandidate(second, 'empty-diff');
  assert.deepEqual(log('suite-log'), [...beforeEmptyDiff, 'full second']);

  const docs = commitFiles({
    'README.md': '# Darkband\n',
    'CONTRIBUTING.md': '# Contributing\n',
    'docs/README.md': '# Docs\n',
    'plugins/openclaw/README.md': '# OpenClaw\n',
    'skills/darkband/SKILL.md': '# Skill\n',
  });
  mock('tip', docs);
  git('update-ref', '-d', 'refs/remotes/origin/main');
  pushCandidate(docs, 'unknown-base');
  assert.equal(log('suite-log').at(-1), 'full second');
  git('update-ref', 'refs/remotes/origin/main', second);
  mock('fail-suite', '');
  assert.match(pushCandidate(docs, 'docs-only', false).stderr, /Checks failed/);
  assert.equal(log('suite-log').at(-1), 'docs second');
  assert.equal(existsSync(dirname(log('suite-temp')[0])), false, 'failed suite must clean up the isolated checkout');
  run(helper, ['report', 'origin', 'docs-only', docs], '', false);
  rmSync(join(env.MOCK_CI, 'fail-suite'));
  pushCandidate(docs, 'docs-only');
  mock('fail-gh', '');
  git('update-ref', 'refs/remotes/origin/docs-only', docs);
  rmSync(join(env.MOCK_CI, 'fail-gh'));
  run(helper, ['report', 'origin', 'docs-only', docs]);
  assert.equal(log('gh-log').at(-1), `repos/AaronFaby/darkband/statuses/${docs}`);
  assert.equal(log('status-log').at(-1), 'description=Passed local macOS CI (docs)');
  run(helper, ['verify', 'origin', 'docs-only', docs]);
  assert.equal(log('suite-log').at(-1), 'docs second');
  assert.equal(log('status-log').at(-1), 'description=Passed local macOS CI (docs)');

  const whitespace = commitFiles({ 'docs/README.md': '# Docs \n' });
  const beforeWhitespace = log('suite-log');
  assert.match(pushCandidate(whitespace, 'bad-whitespace', false).stderr, /trailing whitespace/i);
  assert.deepEqual(log('suite-log'), beforeWhitespace);

  const newDocsTest = `
test('new docs assertion', () => {
  assert.equal(2, 2);
});
`;
  const appendedTests = newDocsTest + `
test('another new docs assertion', () => {
  assert.equal(3, 3);
});
`;
  const bumpedDocsTest = docsTest.replace(releasePin, releasePin.replace('alpha.13', 'alpha.14'));
  for (const [branch, content, suite] of [
    ['docs-test-append', docsTest + appendedTests, 'docs'],
    ['docs-test-insert', docsTest.replace("\ntest('existing assertion'", `${newDocsTest}\ntest('existing assertion'`), 'docs'],
    ['docs-test-insert-in-body', docsTest.replace('  assert.equal(1, 1);', '  assert.equal(2, 2);\n  assert.equal(1, 1);'), 'full'],
    ['docs-test-release-pin', bumpedDocsTest, 'docs'],
    ['docs-test-release-pin-and-append', bumpedDocsTest + appendedTests, 'docs'],
    ['docs-test-release-pin-downgrade', docsTest.replace(releasePin, releasePin.replace('alpha.13', 'alpha.12')), 'full'],
    ['docs-test-release-pin-and-edited-assertion', bumpedDocsTest.replace("startsWith('v0.1.0-')", "startsWith('v0.')"), 'full'],
    ['docs-test-changed-assertion', docsTest.replace('assert.equal(1, 1)', 'assert.equal(1, 2)') + appendedTests, 'full'],
    ['docs-test-removed-case', docsTest.slice(0, docsTest.indexOf("\ntest('existing assertion'")), 'full'],
    ['docs-test-reordered-cases', docsImports + existingDocsTest + releaseDocsTest, 'full'],
  ]) {
    git('switch', '--detach', docs);
    pushCandidate(commitFiles({ 'test/docs.test.ts': content, 'docs/README.md': '# More docs\n' }), branch);
    assert.deepEqual(log('arguments'), [suite], branch);
  }

  git('switch', '--detach', docs);
  commitFiles({ 'snapshot': 'changed code\n' });
  const mixed = commitFiles({ 'docs/README.md': '# More docs\n' });
  pushCandidate(mixed, 'mixed');
  assert.equal(log('suite-log').at(-1), 'full changed code');

  git('switch', '--detach', docs);
  const docsWithDelivery = commitFiles({
    'docs/README.md': '# More docs\n',
    'test/docs.test.ts': bumpedDocsTest + appendedTests,
    'src/mentions.ts': '// shared delivery',
  });
  pushCandidate(docsWithDelivery, 'docs-with-delivery');
  assert.deepEqual(log('arguments'), ['full']);

  git('switch', '--detach', docs);
  git('mv', 'snapshot', 'docs/moved.md');
  git('commit', '-qm', 'Move tracked content to docs');
  pushCandidate(git('rev-parse', 'HEAD'), 'rename');
  assert.equal(log('suite-log').at(-1), 'full second');

  git('switch', '--detach', docs);
  git('update-index', '--chmod=+x', 'README.md');
  git('commit', '-qm', 'Make a docs path executable');
  pushCandidate(git('rev-parse', 'HEAD'), 'executable');
  assert.equal(log('suite-log').at(-1), 'full second');

  git('restore', 'README.md');
  const styleTests = ['test/web-client.test.ts', 'test/web-server.test.ts', 'test/web-browser.test.mjs'];
  const uiTests = [...styleTests, 'test/web-icons.test.ts'];
  for (const [path, ...expected] of [
    ['cli/tasks.ts', 'test/task-coordination.test.ts', 'test/send.test.mjs'],
    ['cli/connect-output.ts', 'test/connect-output.test.ts', 'test/hosted-connect.test.mjs'],
    ['web/task-format.js', 'test/task-coordination.test.ts', 'test/send.test.mjs',
      'test/client-delivery.test.ts', 'test/web-browser.test.mjs'],
    ['web/admin.css', 'test/web-browser.test.mjs', 'test/cli.test.mjs'],
    ['web/approvals.css', 'test/web-browser.test.mjs', 'test/cli.test.mjs'],
    ['web/setup.css', 'test/web-browser.test.mjs', 'test/cli.test.mjs'],
    ['web/app.js', ...uiTests],
    ['web/index.html', ...uiTests],
    ['web/style.css', ...styleTests],
    ['plugins/openclaw/channel.mjs', 'plugins/openclaw/test/channel.test.mjs', 'plugins/openclaw/test/entry.test.mjs',
      'plugins/openclaw/test/setup.test.mjs', 'plugins/openclaw/test/transport.test.mjs', 'test/send.test.mjs'],
  ]) {
    git('switch', '--detach', docs);
    pushCandidate(commitFiles({ [path]: '// fixture' }), 'standard-mapping');
    assert.deepEqual(log('arguments'), ['standard', ...expected], path);
  }
  git('switch', '--detach', docs);
  const quick = commitFiles({ 'test/task-coordination.test.ts': '// fixture' });
  pushCandidate(quick, 'tests');
  assert.deepEqual(log('arguments'), ['quick', 'test/task-coordination.test.ts']);
  const ui = commitFiles({ 'web/app.js': '// UI' });
  pushCandidate(ui, 'ui');
  assert.deepEqual(log('arguments'), ['standard', 'test/task-coordination.test.ts', ...uiTests]);
  mock('tip', ui);
  run(helper, ['verify-full', 'origin', 'ui', ui]);
  assert.deepEqual(log('arguments'), ['full']);
  const release = `HEAD ${ui} refs/tags/v1.0.0 ${zero}\n`;
  mock('fail-suite', '');
  run(prePush, ['origin', url], release, false);
  rmSync(join(env.MOCK_CI, 'fail-suite'));
  run(helper, ['verify', 'origin', 'main', ui]);
  assert.deepEqual(log('arguments'), ['full']);
  const checked = log('suite-log');
  git('tag', '-a', 'v1.0.0', '-m', 'Fixture');
  run(prePush, ['origin', url], release.replace(ui, git('rev-parse', 'v1.0.0')));
  assert.deepEqual(log('suite-log'), checked);

  const sensitive = commitFiles({ 'src/mentions.ts': '// shared delivery' });
  const followup = commitFiles({ 'test/task-coordination.test.ts': '// more coverage' });
  const pushUpdate = (branch: string, old: string, next: string) =>
    run(prePush, ['origin', url], `HEAD ${next} refs/heads/${branch} ${old}\n`);
  pushCandidate(sensitive, 'delivery');
  assert.deepEqual(log('arguments'), ['full']);
  // A pre-push pass alone cannot authorize a smaller follow-up.
  pushUpdate('delivery', sensitive, followup);
  assert.deepEqual(log('arguments'), ['full']);
  mock('tip', sensitive);
  git('update-ref', 'refs/remotes/origin/delivery', sensitive);
  pushUpdate('other', sensitive, followup);
  assert.deepEqual(log('arguments'), ['full']);
  pushUpdate('delivery', ui, followup);
  assert.deepEqual(log('arguments'), ['full']);
  pushUpdate('delivery', sensitive, followup);
  assert.deepEqual(log('arguments'), ['quick', 'test/task-coordination.test.ts']);
  mock('tip', followup);
  git('update-ref', 'refs/remotes/origin/delivery', followup);
  assert.equal(log('status-log').at(-1), 'description=Passed local macOS CI (quick-incremental)');

  const notes = commitFiles({ 'README.md': '# New docs\n' });
  pushUpdate('delivery', followup, notes);
  assert.deepEqual(log('arguments'), ['docs']);
  mock('tip', notes);
  git('update-ref', 'refs/remotes/origin/delivery', notes);
  assert.equal(log('status-log').at(-1), 'description=Passed local macOS CI (docs-incremental)');

  // Model a no-fast-forward merge followed by a docs edit in the fixture only.
  const side = commitFiles({ 'docs/README.md': '# Side branch\n' });
  const merge = git('commit-tree', side + '^{tree}', '-p', notes, '-p', side, '-m', 'Merge docs');
  git('switch', '--detach', merge);
  const afterMerge = commitFiles({ 'README.md': '# After merge\n' });
  pushUpdate('delivery', notes, afterMerge);
  assert.deepEqual(log('arguments'), ['full']);

  git('switch', '--detach', notes);
  const code = commitFiles({ 'web/app.js': '// changed UI' });
  pushUpdate('delivery', notes, code);
  assert.deepEqual(log('arguments'), ['full']);
  pushUpdate('delivery', notes, side);
  assert.deepEqual(log('arguments'), ['docs']);
  git('update-ref', 'refs/remotes/origin/main', docs);
  pushUpdate('delivery', notes, side);
  assert.deepEqual(log('arguments'), ['full']);
  git('update-ref', 'refs/remotes/origin/main', second);
  mock('local-ci.sh', readFileSync(join(env.MOCK_CI, 'local-ci.sh'), 'utf8') + '\n# updated runner\n');
  pushUpdate('delivery', notes, side);
  assert.deepEqual(log('arguments'), ['full']);
});
