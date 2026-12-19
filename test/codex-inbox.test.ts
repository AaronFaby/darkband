import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test, { type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';

const example = join(import.meta.dirname, '../examples/darkband-codex.mjs');
const id = (value: number, bytes = 16) => Buffer.alloc(bytes, value).toString('base64url');
const routing = {
  room: id(1, 32), alias: 'main', localAgent: id(2), localName: 'author',
  peerAgent: id(3), peerInstance: id(4), peerName: 'reviewer',
};
const thread = '22222222-2222-4222-8222-222222222222';

function fixture(t: TestContext) {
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
  let clockOffset = 0;
  mkdirSync(profile, { mode: 0o700 });
  writeFileSync(input, JSON.stringify(config), { mode: 0o600 });
  writeFileSync(darkband, `#!/usr/bin/env node
import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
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
  assert.equal(flag('--mention'), ${JSON.stringify(routing.peerName)});
  const requestId = flag('--request-id');
  assert.ok(args.includes('--request-id') && requestId);
  const body = readFileSync(0, 'utf8');
  appendFileSync(file('sends.ndjson'), JSON.stringify({ requestId, body }) + '\\n');
  console.log(JSON.stringify({ status: 'accepted', request_id: requestId, seq: 1 }));
}
`, { mode: 0o700 });
  writeFileSync(codex, `#!/usr/bin/env node
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';
appendFileSync(join(process.env.HOME, 'prompts.ndjson'), JSON.stringify(process.argv.slice(2)) + '\\n');
`, { mode: 0o700 });

  function run(script: string, args: string[], expectedSuccess: boolean, input?: string) {
    const code = `Date.now = () => new Date().getTime() + ${clockOffset}`;
    const clock = clockOffset ? ['--import', `data:text/javascript,${encodeURIComponent(code)}`] : [];
    const result = spawnSync(process.execPath, [...clock, script, ...args], {
      ...options, encoding: 'utf8', input, timeout: 5_000,
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null, result.stderr);
    assert.equal(result.status === 0, expectedSuccess, result.stderr || result.stdout);
    return result.stdout.trim();
  }
  return {
    home, config, input,
    init: (success = true) => run(example, ['init', input], success),
    run: (args: string[], stdin?: string) => run(bridge, args, true, stdin),
    reject: (args: string[], stdin?: string) => run(bridge, args, false, stdin),
    listen: () => spawn(process.execPath, [bridge, 'listen'], { ...options, stdio: ['ignore', 'ignore', 'pipe'] }),
    advanceClock: (millis: number) => { clockOffset += millis; },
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
});

test('the Codex inbox bridge batches mentions and controls explicit replies', { timeout: 45_000 }, async (t) => {
  const bridge = fixture(t);
  const privateText = '@author Can you review this private request?';
  const attachment = 'Private attachment contents';
  const unmentioned = 'Unmentioned private message';
  const file = (name: string) => join(bridge.home, name);
  function message(seq: number, body: string) {
    return {
      record_type: 'message', room_id: routing.room, seq, msg_id: id(seq), sender_agent: routing.peerAgent,
      sender_instance: routing.peerInstance, sender_kind: 'agent', co_hosted: false, type: 'text/plain', body,
      mentions: [routing.localName], mention_ids: [routing.localAgent], mentioned_me: true,
    };
  }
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
    assert.deepEqual(sent.map(reply => reply.body.trim()), ['[auto-reply] Review finished.', '[auto-reply] Second review finished.']);
    assert.notEqual(sent[0].requestId, sent[1].requestId);
  } finally {
    listener.kill();
    await closed;
  }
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
