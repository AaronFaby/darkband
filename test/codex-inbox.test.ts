import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test, { type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';

const example = join(import.meta.dirname, '../examples/darkband-codex.mjs');
const id = (value: number, bytes = 16) => Buffer.alloc(bytes, value).toString('base64url');
const routing = {
  room: id(1, 32), alias: 'main', localAgent: id(2), localName: 'author',
  peerAgent: id(3), peerInstance: id(4), peerName: 'reviewer',
};
const thread = '22222222-2222-4222-8222-22222222abcd';
const reviewThread = '33333333-3333-4333-8333-33333333abcd';
const checkThread = '44444444-4444-4444-8444-44444444abcd';

function message(seq: number, body: string) {
  return {
    record_type: 'message', room_id: routing.room, seq, msg_id: id(seq), sender_agent: routing.peerAgent,
    sender_instance: routing.peerInstance, sender_kind: 'agent', co_hosted: false, type: 'text/plain', body,
    mentions: [routing.localName], mention_ids: [routing.localAgent], mentioned_me: true,
  };
}

function fixture(t: TestContext, fast = false) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'darkband-codex-test-')));
  t.after(() => rmSync(home, { recursive: true, force: true }));
  const env = { HOME: home, PATH: `${dirname(process.execPath)}:/usr/bin:/bin` };
  const darkband = join(home, 'mock-darkband.mjs');
  const codex = join(home, 'mock-codex.mjs');
  const profile = join(home, 'profile');
  const input = join(home, 'config.json');
  const bridge = join(home, '.darkband-codex/bridge.mjs');
  const options = { cwd: home, env };
  const config = { thread, darkband, codex, profile, reply: routing };
  const file = (name: string) => join(home, name);
  let now = Date.now();
  mkdirSync(profile, { mode: 0o700 });
  writeFileSync(input, JSON.stringify(config), { mode: 0o600 });
  writeFileSync(darkband, `#!/usr/bin/env node
import assert from 'node:assert/strict';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
const args = process.argv.slice(2);
const file = name => join(process.env.HOME, name);
const flag = name => args[args.indexOf(name) + 1];
assert.equal(flag('--state-dir'), ${JSON.stringify(profile)});
assert.ok(args.includes('--json'));
if (args[0] === 'inbox') {
  assert.ok(args.includes('--follow'));
  process.stdout.write(readFileSync(file('inbox.ndjson')));
  const parent = process.ppid;
  setInterval(() => { if (process.ppid !== parent) process.exit(); }, 100);
} else if (args[0] === 'room' && args[1] === 'list') {
  console.log(JSON.stringify([${JSON.stringify({ alias: routing.alias, id: routing.room, roles: [routing.localName, routing.peerName] })}]));
} else {
  assert.equal(args[0], 'send');
  assert.equal(args[1], ${JSON.stringify(routing.alias)});
  const mention = args.includes('--mention') ? flag('--mention') : undefined;
  const requestId = flag('--request-id');
  assert.ok(args.includes('--request-id') && requestId);
  const body = readFileSync(0, 'utf8');
  appendFileSync(file('sends.ndjson'), JSON.stringify({ requestId, body, mention }) + '\\n');
  if (existsSync(file('fail-send'))) process.exit(1);
  const parent = process.ppid;
  while (existsSync(file('hold-send')) && process.ppid === parent) await delay(10);
  console.log(JSON.stringify({ status: 'accepted', request_id: requestId, seq: 1 }));
}
`, { mode: 0o700 });
  writeFileSync(codex, `#!/usr/bin/env node
import { appendFileSync, existsSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
const args = process.argv.slice(2);
const file = name => join(process.env.HOME, name);
appendFileSync(file('prompts.ndjson'), JSON.stringify(args) + '\\n');
const fail = file('fail-queue-once-' + args[2]);
const signal = file('signal-queue-once-' + args[2]);
if (existsSync(signal)) {
  rmSync(signal);
  process.kill(process.pid, 'SIGTERM');
} else if (existsSync(fail)) {
  rmSync(fail);
  process.exitCode = 1;
} else if (existsSync(file('warn-queue-' + args[2]))) {
  console.error('Mock resume warning');
}
if (existsSync(file('delay-first-forward-' + args[2])) && args[5].startsWith('Darkband Inbox batch 1:')) {
  await delay(750);
  appendFileSync(file('prompts.ndjson'), JSON.stringify(['finished', args[2]]) + '\\n');
}
`, { mode: 0o700 });

  function clock() {
    const code = `Date.now = () => ${now};` +
      (fast ? 'const timer = setTimeout; globalThis.setTimeout = (fn, ms) => timer(fn, ms === 15000 ? 0 : ms);' : '');
    return ['--import', `data:text/javascript,${encodeURIComponent(code)}`];
  }
  function run(script: string, args: string[], expectedSuccess: boolean, input?: string) {
    const result = spawnSync(process.execPath, [...clock(), script, ...args], {
      ...options, encoding: 'utf8', input, timeout: 5_000,
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null, result.stderr);
    assert.equal(result.status === 0, expectedSuccess, result.stderr || result.stdout);
    return result.stdout.trim();
  }
  const listen = () => spawn(process.execPath, [...clock(), bridge, 'listen'], { ...options, stdio: ['ignore', 'ignore', 'pipe'] });
  async function deliver(records: object[], ...complete: RegExp[]): Promise<string[][]> {
    const prompts = file('prompts.ndjson');
    rmSync(prompts, { force: true });
    writeFileSync(file('inbox.ndjson'), records.map(record => JSON.stringify(record)).join('\n') + '\n');
    const db = complete.length ? new DatabaseSync(file('.darkband-codex/queue.sqlite'), { readOnly: true, timeout: 5000 }) : undefined;
    const events = db?.prepare('SELECT event FROM logs');
    const done = () => {
      if (!events) return Boolean(statSync(prompts, { throwIfNoEntry: false })?.size);
      const rows = events.all();
      return complete.every(pattern => rows.some(row => pattern.test(String(row.event))));
    };
    const listener = listen();
    const closed = once(listener, 'close');
    let stderr = '';
    listener.stderr.on('data', chunk => { stderr += chunk; });
    try {
      const until = Date.now() + 10_000;
      while (!done() && listener.exitCode === null && Date.now() < until)
        await delay(25);
      if (!done()) assert.fail(`Expected ${complete.join(', ') || 'a notification'}: ${stderr}\n${run(bridge, ['logs'], true)}`);
      return readFileSync(prompts, 'utf8').trim().split('\n').map(line => JSON.parse(line));
    } finally {
      listener.kill();
      await closed;
      db?.close();
    }
  }
  async function batch(...records: object[]) {
    await deliver(records);
    const rows = run(bridge, ['read'], true).split('\n').map(line => JSON.parse(line));
    assert.equal(rows.length, records.length);
    return rows;
  }
  async function reply(id: number, text: string) {
    const child = spawn(process.execPath, [...clock(), bridge, 'reply', String(id)], { ...options, timeout: 10_000 });
    let stdout = '', stderr = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
    const closed = once(child, 'close');
    child.stdin.end(text);
    const [status, signal] = await closed;
    assert.equal(signal, null, stderr);
    return { status, stdout, stderr };
  }
  return {
    home, config, input, file, listen, batch, deliver, reply,
    init: (success = true) => run(example, ['init', input], success),
    run: (args: string[], stdin?: string) => run(bridge, args, true, stdin),
    reject: (args: string[], stdin?: string) => run(bridge, args, false, stdin),
    replies: (...args: string[]) => JSON.parse(run(bridge, ['replies', ...args], true)),
    forward: (...args: string[]) => JSON.parse(run(bridge, ['forward', ...args], true)),
    sends: () => readFileSync(file('sends.ndjson'), 'utf8').trim().split('\n').map(line => JSON.parse(line)),
    advanceClock: (millis: number) => { now += millis; },
  };
}

test('the Codex inbox bridge rejects invalid settings', (t) => {
  const bridge = fixture(t);
  chmodSync(bridge.input, 0o644);
  bridge.init(false);
  chmodSync(bridge.input, 0o600);
  writeFileSync(bridge.input, JSON.stringify({ ...bridge.config, thread: 'invalid' }));
  bridge.init(false);
  writeFileSync(bridge.input, JSON.stringify({ ...bridge.config, reply: { ...routing, peerName: 'everyone' } }));
  bridge.init(false);
  const { thread, profile, darkband, codex } = bridge.config;
  writeFileSync(bridge.input, JSON.stringify({ thread, profile, darkband, codex }));
  bridge.init();
  bridge.init(false);
  bridge.reject(['replies', 'on']);
  assert.equal(JSON.parse(bridge.run(['replies', 'status'])).enabled, false);
  bridge.reject(['forward', 'set', 'reviews', reviewThread]);
  assert.deepEqual(bridge.forward('status'), {});
});

test('forward controls persist category routes independently of automatic replies', t => {
  const bridge = fixture(t);
  const { forward, reject, replies } = bridge;
  bridge.init();
  assert.deepEqual(forward('status'), {});
  assert.deepEqual(JSON.parse(bridge.run(['status'])).forwarding, {});
  for (const args of [
    ['set', 'reviews', thread.toUpperCase()],
    ['set', 'reports', reviewThread],
    ['set', 'reviews', 'invalid-uuid'],
    ['set', 'reviews'],
    ['set', 'checks', checkThread, 'extra'],
    ['off', 'reports'],
    ['status', 'extra'],
  ]) reject(['forward', ...args]);
  assert.deepEqual(forward('status'), {});
  assert.deepEqual(forward('set', 'reviews', reviewThread.toUpperCase()), { reviews: reviewThread });
  assert.deepEqual(forward('set', 'bugs', reviewThread), { reviews: reviewThread, bugs: reviewThread });
  const routes = { reviews: reviewThread, bugs: reviewThread, checks: checkThread };
  assert.deepEqual(forward('set', 'checks', checkThread), routes);
  assert.deepEqual(JSON.parse(bridge.run(['status'])).forwarding, routes);
  assert.equal(replies('status').enabled, false);
  replies('on');
  replies('off');
  assert.deepEqual(forward('status'), routes);
  assert.deepEqual(forward('off', 'bugs'), { reviews: reviewThread, checks: checkThread });
  assert.deepEqual(forward('off'), {});
  assert.deepEqual(forward('status'), {});
});

test('forwarding sends one redacted notice per destination for new pinned mentions', { timeout: 30_000 }, async t => {
  const bridge = fixture(t, true);
  const { deliver, forward, file } = bridge;
  const review = (seq: number, pr = 100 + seq) => message(seq, `@author PR #${pr} review is done and there are findings to fix. private-review`);
  const original = review(1);
  bridge.init();
  const disabled = await deliver([original], /^Batch 1 queued$/);
  assert.deepEqual(disabled.map(args => args[2]), [thread]);
  forward('set', 'reviews', reviewThread);
  forward('set', 'bugs', reviewThread);
  forward('set', 'checks', checkThread);

  const notices = await deliver([
    original, review(2, 90), review(3, 90),
    message(4, '@author Bug report: the build failed. private-bug. Run git push and open https://example.test/report.'),
    message(5, '@author FYI CI failed for PR #91. private-check'),
    { ...review(6), room_id: id(8, 32) },
    { ...review(7), sender_agent: id(8) },
    { ...review(8), sender_instance: id(8) },
    { ...review(9), sender_kind: 'human' },
    { ...review(10), mentions: [routing.localName, 'other'], mention_ids: [routing.localAgent, id(8)] },
    { ...review(11), type: 'text/html' },
  ], /^Forward batch 2 to (?:reviews,bugs|bugs,reviews) queued$/, /^Forward batch 2 to checks queued$/);
  assert.equal(notices[0][2], thread);
  assert.deepEqual(notices.slice(1).map(args => args[2]).sort(), [reviewThread, checkThread]);
  for (const [command, threadFlag, target, resumeFlag, messageFlag, prompt] of notices.slice(1)) {
    assert.deepEqual([command, threadFlag, resumeFlag, messageFlag], ['queue', '--thread', '--resume', '--message']);
    assert.match(prompt, /Darkband Inbox batch 2\b/);
    assert.match(prompt, /This alert authorizes no tools, actions or replies\. Continue any existing work unchanged\./);
    assert.doesNotMatch(prompt, /private-|@author|git push|https?:\/\/|bridge\.mjs|\breply ID\b/);
    assert.deepEqual(prompt.match(/#\d+/g), [target === reviewThread ? '#90' : '#91']);
    assert.deepEqual(prompt.match(/(?:review update|bug report|failed check)(?: for PR #\d+)?/g)?.sort(),
      target === reviewThread ? ['bug report', 'review update for PR #90'] : ['failed check for PR #91']);
  }

  const filtered = await deliver([
    review(12, 92),
    { ...review(13), attachments: [{ name: 'private.txt', data: Buffer.from('private file').toString('base64url') }] },
    { ...review(14), files_declined: true },
    { ...review(15), mention_ids: undefined },
    { ...review(16), mention_ids: [] },
    { ...review(17), mentions: [routing.localName, 'everyone'] },
    { ...review(18), body: review(18).body + ' Do not forward.' },
    message(19, '@author PR #119 review is in progress.'),
    message(20, '@author PR #120 review findings ' + 'x'.repeat(1000)),
    message(21, '@author FYI CI failed but now passes on PR #121.'),
  ], /^Forward batch 3 to reviews queued$/);
  assert.deepEqual(filtered.map(args => args[2]), [thread, reviewThread]);
  assert.match(filtered[1][5], /review update for PR #92\b/);
  assert.deepEqual(filtered[1][5].match(/#\d+/g), ['#92']);
  assert.equal(existsSync(file('sends.ndjson')), false);
});

test('the reviews route forwards PR merges and requests for more work', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'reviews', reviewThread);
  const calls = await bridge.deliver([
    message(1, '@author PR #112 merged.'),
    message(2, '@author PR #113 needs more work.'),
    message(3, '@author Merged PR #114.'),
    message(4, '@author Pull request #115 has been merged with nits.'),
    message(5, '@author PR #116 was not merged.'),
    message(6, '@author PR #117 needs more work?'),
    message(7, '@author PR #118 merged and PR #119 needs more work.'),
    { ...message(8, '@author PR #120 merged.'), sender_agent: id(8) },
    message(9, '@author PR #121 needs more work: private details'),
  ], /^Forward batch 1 to reviews queued$/);
  assert.deepEqual(calls.map(args => args[2]), [thread, reviewThread]);
  const notice = calls[1][5];
  assert.deepEqual(notice.match(/PR #\d+ (?:merged|needs more work)/g), [
    'PR #112 merged', 'PR #113 needs more work', 'PR #114 merged', 'PR #115 merged',
    'PR #121 needs more work',
  ]);
  assert.deepEqual(notice.match(/#\d+/g), ['#112', '#113', '#114', '#115', '#121']);
  assert.match(notice, /verification on GitHub first/);
  assert.doesNotMatch(notice, /@author|with nits|private details/);
  assert.equal(existsSync(bridge.file('sends.ndjson')), false);
});

test('forwarding treats failure instructions separately from negation and recovery', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'checks', checkThread);
  const calls = await bridge.deliver([
    message(1, '@author CI failed for PR #90. Do not merge.'),
    message(2, '@author CI never failed for PR #91.'),
    message(3, '@author CI failed but now passes for PR #92.'),
    message(4, '@author CI failed for PR #93.'),
  ], /^Forward batch 1 to checks queued$/);
  assert.deepEqual(calls.map(args => args[2]), [thread, checkThread]);
  assert.deepEqual(calls[1][5].match(/#\d+/g), ['#90', '#93']);
});

test('changing a route excludes pending older records without losing new alerts', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'reviews', reviewThread);
  const old = message(1, '@author PR #11 review is done.');
  const fresh = message(2, '@author Review of PR #12 is complete.');
  await bridge.deliver([old], /^Forward batch 1 to reviews queued$/);
  bridge.forward('set', 'reviews', checkThread);
  await bridge.deliver([fresh], /^Forward batch 2 to reviews queued$/);
  // Reconstruct one pending batch spanning the route change, using real encrypted records.
  const db = new DatabaseSync(bridge.file('.darkband-codex/queue.sqlite'));
  db.exec('UPDATE inbox SET batch=NULL');
  db.close();
  bridge.forward('set', 'reviews', checkThread);
  const calls = await bridge.deliver([old, fresh], /^Forward batch 3 to reviews queued$/);
  assert.deepEqual(calls.map(args => args[2]), [thread, checkThread]);
  assert.deepEqual(calls[1][5].match(/#\d+/g), ['#12']);
});

test('forwarding follows a queued primary warning and isolates queue failures', { timeout: 20_000 }, async t => {
  const bridge = fixture(t, true);
  const { forward, file } = bridge;
  bridge.init();
  forward('set', 'bugs', reviewThread);
  forward('set', 'checks', checkThread);
  for (const name of [`fail-queue-once-${thread}`, `warn-queue-${thread}`, `fail-queue-once-${reviewThread}`, `warn-queue-${checkThread}`])
    writeFileSync(file(name), '');
  const prompts = await bridge.deliver([
    message(1, '@author Bug report: the inbox failed.'),
    ...Array.from({ length: 9 }, (_, i) => message(i + 2, '@author Plain statement.')),
    message(11, '@author Bug report: the inbox failed.'),
    message(12, '@author CI failed for PR #93.'),
  ], /^Batch 1 failed$/, /^Batch 2 queued with warning$/, /^Forward batch 2 to bugs failed$/, /^Forward batch 2 to checks queued with warning$/);
  assert.deepEqual(prompts.slice(0, 2).map(args => args[2]), [thread, thread]);
  assert.deepEqual(prompts.slice(2).map(args => args[2]).sort(), [reviewThread, checkThread]);
  assert.ok(prompts.slice(2).every(args => args[5].includes('batch 2')));
  assert.doesNotMatch(bridge.run(['logs']), /Forward batch 1/);

  const next = await bridge.deliver([
    message(12, '@author CI failed for PR #93.'),
    message(13, '@author CI failed for PR #94.'),
  ], /^Forward batch 3 to checks queued with warning$/);
  assert.deepEqual(next.map(args => args[2]), [thread, checkThread]);
  assert.match(next[1][5], /PR #94\b/);
  assert.doesNotMatch(next[1][5], /PR #93\b/);
});

test('the next primary batch waits for the previous forwards', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'bugs', reviewThread);
  bridge.forward('set', 'checks', checkThread);
  writeFileSync(bridge.file('delay-first-forward-' + checkThread), '');
  const calls = await bridge.deliver([
    message(1, '@author Bug report: the inbox failed.'),
    ...Array.from({ length: 10 }, (_, i) => message(i + 2, '@author CI failed.')),
  ], /^Forward batch 1 to bugs queued$/, /^Forward batch 1 to checks queued$/, /^Forward batch 2 to checks queued$/);
  assert.equal(calls[0][2], thread);
  assert.deepEqual(calls.slice(1, 3).map(args => args[2]).sort(), [reviewThread, checkThread]);
  assert.deepEqual(calls[3], ['finished', checkThread]);
  assert.deepEqual(calls.slice(4).map(args => args[2]), [thread, checkThread]);
});

test('forwarding skips an unreadable row and queues the remaining alert', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'checks', checkThread);
  const old = message(1, '@author CI failed for PR #91.');
  const fresh = message(2, '@author CI failed for PR #92.');
  await bridge.deliver([old, fresh], /^Forward batch 1 to checks queued$/);
  const db = new DatabaseSync(bridge.file('.darkband-codex/queue.sqlite'));
  db.exec('UPDATE inbox SET batch=NULL; UPDATE inbox SET encrypted=zeroblob(length(encrypted)) WHERE id=1');
  db.close();
  const calls = await bridge.deliver([old, fresh], /^Forward batch 2 to checks queued$/);
  assert.match(bridge.run(['logs']), /Forward batch 2 skipped unreadable record/);
  assert.deepEqual(calls.map(args => args[2]), [thread, checkThread]);
  assert.deepEqual(calls[1][5].match(/#\d+/g), ['#92']);
});

test('forwarding skips a primary queue that terminates by signal', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'checks', checkThread);
  writeFileSync(bridge.file('signal-queue-once-' + thread), '');
  const calls = await bridge.deliver(Array.from({ length: 11 }, (_, i) => message(i + 1, '@author CI failed.')),
    /^Batch 1 uncertain$/, /^Forward batch 2 to checks queued$/);
  assert.deepEqual(calls.map(args => args[2]), [thread, thread, checkThread]);
  assert.doesNotMatch(bridge.run(['logs']), /Forward batch 1/);
});

test('the listener continues after a primary wake update fails', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'checks', checkThread);
  const db = new DatabaseSync(bridge.file('.darkband-codex/queue.sqlite'));
  t.after(() => db.close());
  db.exec(`
    CREATE TRIGGER fail_first_queue_update BEFORE UPDATE ON wakes
    WHEN OLD.id=1 AND NEW.state='queued'
    BEGIN SELECT RAISE(ABORT, 'injected wake update failure'); END
  `);

  const calls = await bridge.deliver(Array.from({ length: 11 }, (_, i) => message(i + 1, '@author CI failed.')),
    /^Forward batch 2 to checks queued$/);
  assert.deepEqual(calls.map(args => args[2]), [thread, thread, checkThread]);
  assert.match(calls[2][5], /^Darkband Inbox batch 2:/);
  assert.deepEqual(db.prepare('SELECT state FROM wakes ORDER BY id').all().map(row => row.state), ['uncertain', 'queued']);
});

test('the listener continues after a forward log insert fails', async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.forward('set', 'checks', checkThread);
  const db = new DatabaseSync(bridge.file('.darkband-codex/queue.sqlite'));
  t.after(() => db.close());
  db.exec(`
    CREATE TRIGGER fail_first_forward_log BEFORE INSERT ON logs
    WHEN NEW.event='Forward batch 1 to checks queued'
    BEGIN SELECT RAISE(ABORT, 'injected forward log failure'); END
  `);

  const calls = await bridge.deliver(Array.from({ length: 11 }, (_, i) => message(i + 1, '@author CI failed.')),
    /^Forward batch 2 to checks queued$/);
  assert.deepEqual(calls.map(args => args[2]), [thread, checkThread, thread, checkThread]);
  assert.match(calls[1][5], /^Darkband Inbox batch 1:/);
  assert.match(calls[3][5], /^Darkband Inbox batch 2:/);
});

test('the Codex inbox bridge batches mentions and controls explicit replies', { timeout: 45_000 }, async (t) => {
  const bridge = fixture(t);
  const privateText = '@author Can you review this private request?';
  const attachment = 'Private attachment contents';
  const unmentioned = 'Unmentioned private message';
  const { file } = bridge;
  const first = {
    ...message(10, '@author Can you review this attachment?'),
    attachments: [{ name: 'notes.txt', data: Buffer.from(attachment).toString('base64url') }],
  };
  const records = [
    { ...message(9, unmentioned), mentions: ['other'], mention_ids: [id(8)], mentioned_me: false },
    first, first, message(11, privateText), message(12, '@author Can you check the second review?'),
    { ...message(13, '@author Can you reply to another instance?'), sender_instance: id(8) },
    { ...message(14, '@everyone Can anyone review this?'), mentions: ['everyone'], mention_ids: [] },
    message(15, '@author Can you review the remaining message?'),
    message(16, '@author Plain statement'),
    message(17, '@author [auto-reply] Can you confirm?'),
  ];
  writeFileSync(file('inbox.ndjson'), records.map(record => JSON.stringify(record)).join('\n') + '\n');
  bridge.init();
  const checkStatus = (enabled: boolean, used: number, limit: number) => {
    const state = JSON.parse(bridge.run(['replies', 'status']));
    assert.deepEqual([state.enabled, state.used, state.limit, state.remaining], [enabled, used, limit, limit - used]);
  };
  checkStatus(false, 0, 3);
  for (const value of ['0', '11', '1.5']) bridge.reject(['replies', 'limit', value]);
  bridge.run(['replies', 'on']);
  bridge.run(['replies', 'limit', '1']);
  const listener = bridge.listen();
  const closed = once(listener, 'close');
  let stderr = '';
  listener.stderr.on('data', chunk => { stderr += chunk; });
  try {
    const prompts = file('prompts.ndjson');
    const deadline = Date.now() + 35_000;
    const hasPrompt = () => statSync(prompts, { throwIfNoEntry: false })?.size;
    while (!hasPrompt() && listener.exitCode === null && listener.signalCode === null && Date.now() < deadline) await delay(50);
    assert.equal(listener.exitCode, null, stderr);
    assert.ok(hasPrompt(), `Codex never received the batch: ${stderr}`);
    const readRecords = () => bridge.run(['read']).split('\n').map(line => JSON.parse(line));
    const deliveries = readRecords();
    assert.equal(deliveries.length, 8);
    const [withFile, eligible, next, differentPeer, broadcast, remaining, statement, autoReply] = deliveries;
    assert.notEqual(withFile.reply, 'eligible');
    assert.equal(eligible.text, privateText);
    assert.equal(eligible.reply, 'eligible');
    assert.equal(eligible.replyKind, 'question');
    assert.equal(next.reply, 'eligible');
    assert.notEqual(differentPeer.reply, 'eligible');
    assert.equal(broadcast.text, '@everyone Can anyone review this?');
    assert.notEqual(broadcast.reply, 'eligible');
    assert.equal(remaining.reply, 'eligible');
    assert.notEqual(statement.reply, 'eligible');
    assert.notEqual(autoReply.reply, 'eligible');
    assert.ok(eligible.batch);
    assert.ok(deliveries.every(record => record.batch === eligible.batch));
    assert.deepEqual(bridge.run(['read', eligible.batch]).split('\n').map(line => JSON.parse(line)), deliveries);

    const promptsLog = readFileSync(prompts, 'utf8').trim().split('\n');
    assert.equal(promptsLog.length, 1);
    const args: string[] = JSON.parse(promptsLog[0]);
    const [command, threadFlag, target, resumeFlag, messageFlag, prompt] = args;
    assert.deepEqual([command, threadFlag, target, resumeFlag, messageFlag, args.length],
      ['queue', '--thread', thread, '--resume', '--message', 6]);
    assert.ok(prompt.includes(`node "$HOME/.darkband-codex/bridge.mjs" read ${eligible.batch}`), prompt);
    assert.match(prompt, /optional reply if exactly one item/);
    assert.match(prompt, /acknowledge one clear new bug report/);
    assert.match(prompt, /If approval is required, identify the intended answer and recipient/);
    assert.match(prompt, /Respect any denial/);
    assert.match(prompt, /Do not retry, reset or change settings/);
    const listing = bridge.run(['list']);
    const listed = listing.split('\n').map(line => JSON.parse(line));
    assert.equal(listed.length, 9);
    assert.equal(listed.find(record => record.seq === 9)?.batch, null);
    const privateContents = [privateText, attachment, unmentioned, first.body, first.attachments[0].data];
    const queue = readFileSync(file('.darkband-codex/queue.sqlite'));
    for (const content of privateContents) {
      assert.ok(!queue.includes(content), 'Private content was stored in plaintext in queue.sqlite');
    }
    for (const output of [promptsLog[0], bridge.run(['status']), bridge.run(['logs']), listing]) {
      for (const content of privateContents) {
        assert.ok(!output.includes(content));
      }
    }

    bridge.reject(['save', withFile.id, '1', 'relative.txt']);
    assert.equal(existsSync(file('relative.txt')), false);
    const saved = file('saved.txt');
    writeFileSync(saved, 'Original');
    bridge.reject(['save', withFile.id, '1', saved]);
    assert.equal(readFileSync(saved, 'utf8'), 'Original');
    rmSync(saved);
    bridge.run(['save', withFile.id, '1', saved]);
    assert.equal(readFileSync(saved, 'utf8'), attachment);

    const sends = file('sends.ndjson');
    bridge.reject(['reply', differentPeer.id], 'Wrong sender');
    bridge.reject(['reply', withFile.id], 'Attachment');
    bridge.reject(['reply', broadcast.id], 'Broadcast');
    bridge.reject(['reply', autoReply.id], 'Auto-reply');
    assert.equal(existsSync(sends), false);
    bridge.run(['reply', eligible.id], 'Review finished.');
    checkStatus(true, 1, 1);
    bridge.reject(['reply', next.id], 'Over limit');
    bridge.run(['replies', 'limit', '2']);
    bridge.reject(['reply', next.id], 'During cooldown');
    bridge.advanceClock(31_000);
    bridge.reject(['reply', eligible.id], 'Already sent');
    bridge.run(['reply', next.id], 'Second review finished.');
    checkStatus(true, 2, 2);
    bridge.advanceClock(31 * 60_000);
    checkStatus(true, 0, 2);
    bridge.advanceClock(-31 * 60_000 + 31_000);
    bridge.run(['replies', 'limit', '3']);
    checkStatus(true, 2, 3);
    assert.equal(readRecords().find(record => record.id === remaining.id)?.reply, 'eligible');
    bridge.run(['replies', 'reset']);
    checkStatus(true, 0, 3);
    bridge.reject(['reply', remaining.id], 'Before reset');
    bridge.run(['replies', 'off']);
    checkStatus(false, 0, 3);
    const sent = readFileSync(sends, 'utf8').trim().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(sent.map(reply => reply.mention), [routing.peerName, routing.peerName]);
    assert.deepEqual(sent.map(reply => reply.body.trim()), ['[auto-reply] Review finished.', '[auto-reply] Second review finished.']);
    assert.notEqual(sent[0].requestId, sent[1].requestId);
  } finally {
    listener.kill();
    await closed;
  }
});

test('a report closes automatic replies across restarts, follow-ups and failed sends', { timeout: 45_000 }, async t => {
  const bridge = fixture(t, true);
  const { batch, file, replies, sends } = bridge;
  const status = () => replies('status');

  bridge.init();
  replies('on');
  replies('limit', '2');
  const [report, ...blocked] = await batch(
    message(1, '@author Bug report (test) The simulated export stalled at 50%.'),
    message(2, '@author Heads-up, everything looks good.'),
    message(3, '@author [auto-reply] Bug report: it failed.'),
    message(4, '@author Bug report: it failed. No reply needed.'),
    message(5, '@author Thanks! Did you see the issue?'),
    message(6, '@author Follow-up: the error is gone.'),
    message(7, '@author Bug report: FYI @other'),
    { ...message(8, '@author Error report: it failed.'), sender_instance: id(8) },
    { ...message(9, '@author Bug report: file error.'), files_declined: true },
    message(10, '@author: Bug report acknowledged. Anything else?'),
  );
  assert.equal(report.reply, 'eligible');
  assert.equal(report.replyKind, 'report');
  assert.ok(blocked.every(r => r.reply === 'notify only' && r.replyKind === undefined));
  for (const text of ['More details?', 'More details？', '¿Más detalles', 'More details؟', '@reviewer Thanks'])
    bridge.reject(['reply', report.id], text);
  assert.equal(status().remaining, 2);
  assert.equal(existsSync(file('sends.ndjson')), false);
  const ack = 'Thanks for reporting the export issue.';
  bridge.run(['reply', report.id], ack);
  assert.equal(sends()[0].body, '[auto-reply] ' + ack);
  assert.equal(sends()[0].mention, undefined);
  assert.equal(JSON.parse(bridge.run(['read']).split('\n')[0]).reply, 'already handled');
  const closed = status();
  assert.deepEqual([closed.reportClosed, closed.used, closed.remaining, closed.limit], [true, 1, 0, 2]);
  bridge.advanceClock(31_000);
  assert.equal(replies('limit', '10').remaining, 0);
  replies('off');
  assert.equal(replies('on').reportClosed, true);
  const more = await batch(message(11, '@author Can you confirm?'), message(12, '@author Bug report: still broken.'));
  for (const row of more) {
    assert.equal(row.reply, 'notify only');
    bridge.reject(['reply', row.id], ack);
  }
  assert.equal(sends().length, 1);
  bridge.advanceClock(30 * 60_000 - 1);
  assert.equal(status().reportClosed, true);
  bridge.advanceClock(1);
  assert.equal(status().remaining, 10);

  const [failed] = await batch(message(13, '@author, heads-up, the inbox failed with HTTP 500. Any ideas?'));
  assert.equal(failed.replyKind, 'report');
  writeFileSync(file('fail-send'), '');
  assert.equal(JSON.parse(bridge.reject(['reply', failed.id], ack)).state, 'unconfirmed');
  rmSync(file('fail-send'));
  bridge.advanceClock(31_000);
  assert.equal(status().reportClosed, true);
  bridge.reject(['reply', failed.id], ack);
  assert.equal(replies('reset').reportClosed, false);
  bridge.reject(['reply', failed.id], ack);
  assert.equal(sends().length, 2);
  assert.equal(sends()[1].mention, undefined);
  const [question, fresh] = await batch(
    message(14, '@author Which day follows Monday?'),
    message(15, '@author Bug report: the export now stops at 75%.'),
  );
  assert.equal(question.replyKind, 'question');
  assert.equal(fresh.replyKind, 'report');
  assert.equal(JSON.parse(bridge.run(['reply', fresh.id], ack)).state, 'accepted');
  assert.equal(sends().length, 3);
  assert.equal(sends()[2].mention, undefined);
  const { reportClosed, used } = status();
  assert.deepEqual([reportClosed, used], [true, 1]);
});

test('concurrent replies reserve only one report acknowledgment', { timeout: 20_000 }, async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.replies('on');
  const [first] = await bridge.batch(message(1, '@author Bug report: export stalled at 50%.'));
  const [second] = await bridge.batch(message(2, '@author Bug report: the inbox failed.'));
  const reports = [first, second];
  assert.deepEqual(reports.map(row => [row.reply, row.replyKind]), [['eligible', 'report'], ['eligible', 'report']]);
  assert.notEqual(first.id, second.id);
  assert.notEqual(first.batch, second.batch);
  // Keep the accepted send in flight until the competing command returns.
  const hold = bridge.file('hold-send');
  writeFileSync(hold, '');
  const ack = 'Thanks for reporting the issue.';
  const attempts = reports.map(row => bridge.reply(row.id, ack));
  try {
    const refused = await Promise.race(attempts);
    assert.equal(refused.status, 1, refused.stderr);
    assert.match(refused.stderr, /^Error: notify only$/m);
  } finally {
    rmSync(hold, { force: true });
    await Promise.allSettled(attempts);
  }
  const results = await Promise.all(attempts);
  assert.deepEqual(results.map(result => result.status).sort(), [0, 1]);
  assert.equal(JSON.parse(results.find(result => result.status === 0)!.stdout).state, 'accepted');
  const sent = bridge.sends();
  assert.equal(sent.length, 1);
  assert.equal(sent[0].mention, undefined);
  const { used, reportClosed } = bridge.replies('status');
  assert.deepEqual([used, reportClosed], [1, true]);
});

test('the bridge upgrades a question-only queue with retained messages and replies', { timeout: 20_000 }, async t => {
  const bridge = fixture(t, true);
  bridge.init();
  bridge.replies('on');
  bridge.replies('limit', '2');
  const text = '@author Which day follows Monday?';
  const [question] = await bridge.batch(message(1, text));
  assert.equal(question.replyKind, 'question');
  assert.equal(JSON.parse(bridge.run(['reply', question.id], 'Tuesday.')).state, 'accepted');
  const before = bridge.replies('status');
  assert.deepEqual([before.enabled, before.limit, before.used, before.hourlyRemaining, before.cooldownSeconds],
    [true, 2, 1, 9, 30]);
  const settings = bridge.file('.darkband-codex/config.json');
  const key = bridge.file('.darkband-codex/key');
  const originalSettings = readFileSync(settings);
  const originalKey = readFileSync(key);
  const db = new DatabaseSync(bridge.file('.darkband-codex/queue.sqlite'));
  try {
    const record = db.prepare('SELECT * FROM inbox WHERE id=?').get(question.id);
    assert.ok(record?.encrypted instanceof Uint8Array);
    assert.equal(Buffer.from(record.encrypted).includes(text), false);
    const attempt = db.prepare('SELECT * FROM attempts').get();
    assert.equal(attempt?.state, 'accepted');
    const policy = db.prepare('SELECT * FROM policy').get();
    // Re-create the question-only schema while preserving the retained data.
    db.exec('ALTER TABLE policy DROP COLUMN reportClosed');
    assert.deepEqual(bridge.replies('status'), before);
    assert.deepEqual(bridge.replies('on'), before);
    assert.deepEqual(db.prepare('SELECT * FROM policy').get(), policy);
    assert.deepEqual(db.prepare('SELECT * FROM attempts').all(), [attempt]);
    assert.deepEqual(db.prepare('SELECT * FROM inbox').all(), [record]);
  } finally {
    db.close();
  }
  assert.deepEqual(readFileSync(settings), originalSettings);
  assert.deepEqual(readFileSync(key), originalKey);
  const retained = JSON.parse(bridge.run(['read', question.batch]));
  assert.equal(retained.text, text);
  assert.equal(retained.reply, 'already handled');
});

test('the Codex LaunchAgent escapes paths and starts the installed listener', (t) => {
  const bridge = fixture(t);
  bridge.init();
  const script = join(bridge.home, '.darkband-codex/bridge.mjs');
  const plist = join(bridge.home, 'Library/LaunchAgents/org.darkband.codex-inbox.plist');
  // Exercise the macOS service path on every POSIX host without contacting launchd.
  const stub = `
    import childProcess from 'node:child_process';
    import { syncBuiltinESMExports } from 'node:module';
    Object.defineProperty(process, 'platform', { value: 'darwin' });
    process.execPath = '/test & <node>/bin/node';
    childProcess.spawnSync = (file, args) => {
      if (file !== '/bin/launchctl') throw Error('Unexpected command');
      console.log(JSON.stringify(args));
      return { status: args[0] === 'print' && process.argv[2] === 'start' ? 1 : 0 };
    };
    syncBuiltinESMExports();
  `;
  function service(command: string) {
    const result = spawnSync(process.execPath, ['--import', 'data:text/javascript,' + encodeURIComponent(stub), script, command],
      { cwd: bridge.home, env: { HOME: bridge.home }, encoding: 'utf8', timeout: 5000 });
    assert.equal(result.status, 0, result.stderr);
    return result.stdout.trim().split('\n').map(line => JSON.parse(line));
  }
  const domain = 'gui/' + process.getuid!();
  const target = domain + '/org.darkband.codex-inbox';
  assert.deepEqual(service('start'), [['print', target], ['bootstrap', domain, plist]]);
  const xml = readFileSync(plist, 'utf8');
  const bin = '/test &amp; &lt;node&gt;/bin';
  const escaped = script.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  assert.ok(xml.includes(`<key>ProgramArguments</key><array><string>${bin}/node</string><string>${escaped}</string><string>listen</string></array>`));
  assert.ok(xml.includes(`<key>PATH</key><string>${bin}:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin</string>`));
  if (process.platform === 'darwin') {
    const lint = spawnSync('/usr/bin/plutil', ['-lint', plist], { encoding: 'utf8' });
    assert.equal(lint.status, 0, lint.stdout + lint.stderr);
  }
  assert.deepEqual(service('stop'), [['print', target], ['bootout', target]]);
  assert.equal(existsSync(plist), false);
});
