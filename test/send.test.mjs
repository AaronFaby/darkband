import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, readdir, rm, symlink, truncate, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { stdin } from 'node:process';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { localHistory } from '../cli/history.ts';
import { pollInboxRoom } from '../cli/inbox.ts';
import { pairFor, post, refillFallback } from '../cli/relay.ts';
import { nowSeconds, randomId } from '../cli/provision.ts';
import { sendMessage, sendPayload, sendStatus } from '../cli/send.ts';
import { metadata, openState, pruneSecrets, SESSION_AGE, storeMetadata } from '../cli/state.ts';
import { connectDarkband } from '../plugins/openclaw/transport.mjs';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { CLOCK_SKEW, Trust } from '../src/crypto/identity.ts';
import { Receiver, Sender } from '../src/crypto/pairwise.ts';
import { MAX_WIRE_BYTES, parseEnvelope, parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { signPrekey, verifyPrekey } from '../src/crypto/prekey.ts';
import { decapsulate, generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { createDirectory, directoryCertificate, reviseDirectory, verifyDirectory } from '../src/directory.ts';
import { invite, signHostedRequest } from '../src/enrollment.ts';
import { decode, encode, issue, prove } from '../src/local.ts';
import { makeControl, MAX_SESSION_OFFERS, verifyControl } from '../src/session-control.ts';
import { post as hostedPost, start as startHosted } from './fixtures/hosted-relay.mjs';
import { recordedOpening, recordedWrapKey, unwrapRecorded } from './fixtures/recorded.mjs';
import { alias, cli, fixture, spawnCli, successful } from './fixtures/send.mjs';

function send(agent, flag, id, body) {
  return cli(agent.state, ['send', alias, flag, id, '--json'], body);
}

async function connectMcp(t, agent, ...options) {
  const child = spawnCli(agent.state, ['mcp', '--room', alias, ...options], agent.env);
  const closed = once(child, 'close');
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
  child.stdin.on('error', () => {});
  const stop = async () => {
    child.stdin.end();
    const deadline = globalThis.setTimeout(() => child.kill('SIGKILL'), 5000);
    try { assert.deepEqual(await closed, [0, null], stderr); }
    finally { clearTimeout(deadline); }
  };
  t.after(stop);

  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  async function read() {
    const timer = new AbortController();
    try {
      const output = await Promise.race([
        lines.next(),
        setTimeout(10000, undefined, { signal: timer.signal }).then(() => assert.fail('MCP response timed out')),
      ]);
      assert.equal(output.done, false, stderr);
      const message = JSON.parse(output.value);
      assert.equal(message.jsonrpc, '2.0');
      return message;
    } finally {
      timer.abort();
    }
  }

  const notifications = [];
  const write = (method, params, id) => child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  let id = 0;
  async function request(method, params = {}) {
    const nextId = ++id;
    write(method, params, nextId);
    while (true) {
      const message = await read();
      if (message.id !== undefined) {
        assert.equal(message.id, nextId);
        return message;
      }
      notifications.push(message);
    }
  }

  const init = await request('initialize', {
    protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' },
  });
  assert.equal(init.result?.protocolVersion, '2025-11-25', JSON.stringify(init));
  write('notifications/initialized', {});
  const invoke = (name, args) => request('tools/call', { name, arguments: args });
  return {
    capabilities: init.result.capabilities, notifications, request, stop, diagnostics: () => stderr,
    async sendFrame(frame) {
      child.stdin.write(frame + '\n');
      return read();
    },
    nextNotification: async () => notifications.shift() ?? await read(),
    async tools() {
      const response = await request('tools/list');
      return response.result.tools.map(({ name }) => name).sort();
    },
    async call(name, args = {}) {
      const response = await invoke(name, args);
      assert.ok(response.result && !response.result.isError, JSON.stringify(response));
      assert.equal(response.result.content.length, 1);
      assert.equal(response.result.content[0].type, 'text');
      return JSON.parse(response.result.content[0].text);
    },
    async refused(name, args) {
      const response = await invoke(name, args);
      assert.ok(response.error || response.result?.isError === true, JSON.stringify(response));
    },
  };
}

test('MCP refuses missing, administrator and incomplete state without changing the profile', { timeout: 40000 }, async t => {
  const root = await mkdtemp(join(tmpdir(), 'darkband-mcp-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const args = ['mcp', '--room', alias];
  const missing = await cli(root, args);
  assert.equal(missing.code, 1);
  assert.equal(missing.stdout, '');
  assert.match(missing.stderr, /MCP requires an enrolled instance/);
  assert.deepEqual(await readdir(root), []);

  for (const [name, value, error] of [
    ['admin', { adminSeed: 'fixture' }, /MCP requires a dedicated enrolled instance/],
    ['hosted:admin', { masterSeed: 'fixture' }, /MCP requires a dedicated enrolled instance/],
    ['hosted:enrollment', { hosted: true, invite: {} }, /Resume hosted enrollment/],
    ['hosted:enrollment', { hosted: true }, /Complete hosted enrollment/],
  ]) {
    const state = await mkdtemp(join(root, 'profile-'));
    {
      using db = openState(state);
      storeMetadata(db, name, value);
    }
    const file = join(state, 'state.sqlite');
    const before = await readFile(file);
    const result = await cli(state, args);
    assert.equal(result.code, 1);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, error);
    assert.deepEqual(await readFile(file), before);
    assert.deepEqual(await readdir(state), ['state.sqlite']);
  }
});

test('MCP pins room access and acknowledges a staged delivery only with a current token', { timeout: 40000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const [unpinned, relativeState] = await Promise.all([
    cli(reviewer.state, ['mcp', '--room', 'other-room']),
    cli('.', ['mcp', '--room', alias]),
  ]);
  for (const [result, error] of [[unpinned, /no room is pinned/i], [relativeState, /requires an absolute --state-dir/i]]) {
    assert.notEqual(result.code, 0);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, error);
  }

  const mcp = await connectMcp(t, reviewer);
  for (const [frame, code] of [['{"jsonrpc":"2.0",', -32700], ['{"jsonrpc":"2.0","id":9,"method":42}', -32600]]) {
    const response = await mcp.sendFrame(frame);
    assert.equal(response.id, null);
    assert.equal(response.error?.code, code);
  }
  assert.deepEqual((await mcp.request('ping')).result, {});
  assert.equal(mcp.capabilities.experimental?.['claude/channel'], undefined);
  assert.deepEqual(await mcp.tools(), ['darkband_ack', 'darkband_inbox', 'darkband_room', 'darkband_status']);
  const { self, room } = await mcp.call('darkband_room');
  assert.equal(self, reviewer.context.enrollment.proof.grant.instanceId);
  assert.equal(room.id, reviewer.context.room.id);
  assert.equal(room.alias, alias);
  assert.equal(room.members.length, 2);

  const blocked = await cli(reviewer.state, ['inbox']);
  assert.notEqual(blocked.code, 0);
  assert.match(blocked.stderr, /inbox is already running/i);
  assert.equal(blocked.stdout, '');
  await mcp.refused('darkband_room', { room: 'other-room' });
  await mcp.refused('darkband_status', { request_id: 'bad request' });
  await mcp.refused('darkband_send', { request_id: 'read-only', text: 'Not authorized' });
  assert.equal(reviewer.db.prepare('SELECT 1 FROM sends').get(), undefined);
  assert.deepEqual(await mcp.call('darkband_inbox'), { record: null });

  const body = 'Review from the MCP fixture';
  const receipt = JSON.parse(successful(await send(author, '--request-id', 'mcp-inbox', body)));
  const staged = await mcp.call('darkband_inbox');
  assert.equal(staged.record.msg_id, receipt.msg_id);
  assert.equal(staged.record.body, body);
  assert.ok(typeof staged.ack === 'string' && staged.ack.length > 0);
  await mcp.refused('darkband_ack', { ack: 'A'.repeat(staged.ack.length) });
  assert.deepEqual(await mcp.call('darkband_inbox'), staged);
  assert.equal((await post(reviewer.context, 'pull', { after: 0 })).seq, receipt.seq);
  assert.deepEqual(mcp.notifications, []);
  await mcp.stop();

  const restarted = await connectMcp(t, reviewer);
  const replayed = await restarted.call('darkband_inbox');
  assert.deepEqual(replayed.record, staged.record);
  assert.notEqual(replayed.ack, staged.ack);
  await restarted.refused('darkband_ack', { ack: staged.ack });
  assert.deepEqual(await restarted.call('darkband_inbox'), replayed);
  assert.deepEqual(await restarted.call('darkband_ack', { ack: replayed.ack }), { acknowledged: true });
  assert.deepEqual(await restarted.call('darkband_inbox'), { record: null });
  assert.deepEqual(await post(reviewer.context, 'pull', { after: 0 }), {});
});

test('MCP opt-ins send messages and signal arrival without including sender content', { timeout: 40000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const receiver = await connectMcp(t, reviewer, '--claude-channel');
  const sender = await connectMcp(t, author, '--allow-send');
  assert.deepEqual(receiver.capabilities.experimental['claude/channel'], {});
  assert.ok((await sender.tools()).includes('darkband_send'));

  const file = join(author.state, 'sample.txt');
  const fileBody = 'private MCP attachment content';
  await writeFile(file, fileBody);
  const body = { review: 'private MCP fixture content' };
  const input = { request_id: 'mcp-send', type: 'application/json', text: JSON.stringify(body) };
  const mention = { request_id: 'mcp-mention', text: 'Please review', mentions: ['reviewer'] };
  await sender.refused('darkband_send', { ...input, request_id: 'bad request' });
  await sender.refused('darkband_send', { ...input, text: '{invalid' });
  await sender.refused('darkband_send', { ...input, room: 'other-room' });
  await sender.refused('darkband_send', { ...input, retry: true, ttl: 600 });
  await sender.refused('darkband_send', { ...input, mentions: mention.mentions });
  await sender.refused('darkband_send', { ...mention, mentions: ['reviewer', 'reviewer'] });
  await sender.refused('darkband_send', { ...mention, path: file });
  await sender.refused('darkband_send', { ...mention, attachments: [file] });
  await sender.refused('darkband_send', { ...mention, attachments: [{ name: 'test', data: 'AQ' }] });
  assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);

  const receipt = await sender.call('darkband_send', { ...input, ttl: 600 });
  assert.equal(receipt.status, 'accepted');
  assert.equal(receipt.request_id, input.request_id);
  assert.deepEqual(await sender.call('darkband_send', { ...input, retry: true }), receipt);
  await sender.refused('darkband_send', { ...input, retry: true, text: '{}' });

  const signal = await receiver.nextNotification();
  assert.equal(signal.method, 'notifications/claude/channel');
  assert.deepEqual(Object.keys(signal.params), ['content']);
  assert.equal(signal.params.content, 'Darkband inbox activity. Use darkband_inbox only if authorized.');
  const { record, ack } = await receiver.call('darkband_inbox');
  assert.equal(record.msg_id, receipt.msg_id);
  assert.equal(record.type, input.type);
  assert.deepEqual(record.body, body);
  // Let the local channel watcher scan again while the record is still staged.
  await setTimeout(1100);
  assert.deepEqual(await receiver.call('darkband_ack', { ack }), { acknowledged: true });
  assert.deepEqual(receiver.notifications, []);
  const status = await sender.call('darkband_status', { request_id: input.request_id });
  assert.equal(status.msg_id, receipt.msg_id);
  assert.equal(status.seq, receipt.seq);
  assert.deepEqual(status.recipients, [{
    instance_id: reviewer.context.enrollment.proof.grant.instanceId, status: 'acknowledged',
  }]);

  const mentioned = await sender.call('darkband_send', mention);
  assert.equal(mentioned.status, 'accepted');
  assert.deepEqual(await receiver.nextNotification(), signal);
  const addressed = await receiver.call('darkband_inbox');
  assert.equal(addressed.record.msg_id, mentioned.msg_id);
  assert.equal(addressed.record.type, 'text/plain');
  assert.equal(addressed.record.body, '@reviewer ' + mention.text);
  assert.equal(addressed.record.mentioned_me, true);
  assert.deepEqual(addressed.record.mentions, mention.mentions);
  assert.deepEqual(await receiver.call('darkband_ack', { ack: addressed.ack }), { acknowledged: true });

  const attached = JSON.parse(successful(await cli(author.state,
    ['send', alias, '--request-id', 'mcp-file', '--attach', file, '--json'], 'See attached')));
  const notice = await receiver.nextNotification();
  assert.deepEqual(notice, signal);
  const projected = await receiver.call('darkband_inbox');
  assert.equal(projected.record.msg_id, attached.msg_id);
  assert.deepEqual(projected.record.attachments, [{ name: 'sample.txt', bytes: Buffer.byteLength(fileBody) }]);
  assert.equal(projected.requires_cli, true);
  assert.equal(projected.ack, undefined);
  assert.equal((await post(reviewer.context, 'pull', { after: mentioned.seq, files: true })).seq, attached.seq);
  await receiver.stop();
  const delivered = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(delivered.msg_id, attached.msg_id);
  assert.deepEqual(delivered.attachments, [{ name: 'sample.txt', data: Buffer.from(fileBody).toString('base64url') }]);
});

test('CLI replies and reactions retain their wire bodies in the MCP inbox and history', { timeout: 40000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const original = JSON.parse(successful(await send(author, '--request-id', 'original', 'Original message')));
  const target = [author.context.enrollment.proof.grant.instanceId, original.msg_id, original.seq].join(':');
  const text = 'A reply to review';
  const reply = ['send', alias, '--reply-to', target, '--mention', 'reviewer', '--json'];
  const react = ['react', alias, '--target', target, '--emoji', '👍', '--json'];
  await assert.rejects(sendPayload(author.db, author.context.enrollment, alias, 'json-reply', false,
    'application/json', '{}', [], undefined, [], target), /--reply-to requires text\/plain/);
  for (const args of [
    ['send', alias, '--reply-to', 'invalid'],
    [...reply, '--type', 'application/json'],
    ['react', alias, '--target', target, '--emoji', 'invalid'],
  ]) {
    const result = await cli(author.state, args, text);
    assert.equal(result.code, 1, result.stderr);
    assert.equal(result.stdout, '');
  }
  assert.equal(author.db.prepare('SELECT COUNT(*) AS count FROM sends').get().count, 1);

  const replied = JSON.parse(successful(await cli(author.state, [...reply, '--request-id', 'reply'], text)));
  assert.deepEqual(JSON.parse(successful(await cli(author.state, [...reply, '--retry', 'reply'], text))), replied);
  const added = JSON.parse(successful(await cli(author.state, [...react, '--request-id', 'react-add', '--ttl', '600'])));
  assert.deepEqual(JSON.parse(successful(await cli(author.state, [...react, '--retry', 'react-add']))), added);
  assert.equal((await cli(author.state, [...react, '--retry', 'react-add', '--remove'])).code, 1);
  const removed = JSON.parse(successful(await cli(author.state, [...react, '--remove', '--request-id', 'react-remove'])));

  const mcp = await connectMcp(t, reviewer);
  const reaction = { target, emoji: '👍', active: true };
  const expected = [
    { msg_id: original.msg_id, body: 'Original message' },
    { msg_id: replied.msg_id, reply_to: target, body: '[reply:' + target + ']\n@reviewer ' + text, mentioned_me: true },
    { msg_id: added.msg_id, reaction, body: { darkband: 'reaction/v1', ...reaction } },
    { msg_id: removed.msg_id, reaction: { ...reaction, active: false }, body: { darkband: 'reaction/v1', ...reaction, active: false } },
  ];
  const keys = ['msg_id', 'body', 'reply_to', 'reaction', 'mentioned_me'];
  const project = record => Object.fromEntries(Object.entries(record).filter(([key]) => keys.includes(key)));
  for (const item of expected) {
    const { record, ack } = await mcp.call('darkband_inbox');
    assert.deepEqual(project(record), item);
    assert.deepEqual(await mcp.call('darkband_ack', { ack }), { acknowledged: true });
  }
  assert.deepEqual(await mcp.call('darkband_inbox'), { record: null });
  const history = successful(await cli(reviewer.state, ['history', alias])).trimEnd().split('\n').map(line => JSON.parse(line));
  assert.deepEqual(history.map(project), expected);
});

test('CLI tasks round-trip through messages and project only valid updates from retained history', { timeout: 40000 }, async t => {
  const [author, reviewer, tester] = await fixture(t, { members: 3 });
  const run = async (agent, args, body) => successful(await cli(agent.state, args, body));
  const records = stdout => stdout.split('\n').filter(Boolean).map(line => JSON.parse(line));
  const id = (agent, receipt) => `${agent.context.enrollment.proof.grant.instanceId}:${receipt.msg_id}:${receipt.seq}`;
  const list = async agent => records(await run(agent, ['task', 'list', alias, '--json']));
  const assign = ['task', 'assign', alias, '--json'];
  const description = 'Review the report\nCheck the figures';
  const file = join(author.state, 'report.txt');
  await writeFile(file, description);
  assert.equal(await run(author, ['inbox']), '');
  assert.equal(await run(tester, ['inbox']), '');

  for (const [args, body] of [
    [[...assign, '--to', 'everyone'], description],
    [[...assign, '--to', 'missing'], description],
    [[...assign, '--to', 'reviewer', '--to', 'tester'], description],
    [[...assign, '--to', 'reviewer', '--attach', file], ' \n'],
    [[...assign, '--to', 'reviewer', '--priority', 'asap'], description],
    [[...assign, '--to', 'reviewer', '--due', '2025-02-29'], description],
    [['--due', ...assign, '--to', 'reviewer'], description],
    [[...assign, '--to', 'reviewer', '--after', 'unknown'], description],
  ]) {
    const result = await cli(author.state, args, body);
    assert.equal(result.code, 1, result.stderr);
    assert.equal(result.stdout, '');
  }
  assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);

  const toReviewer = [...assign, '--to', 'reviewer', '--attach', file];
  const root = JSON.parse(await run(author, [...toReviewer, '--request-id', 'task-root', '--ttl', '600'], description));
  const target = id(author, root);
  assert.equal(root.status, 'accepted');
  assert.equal(root.task_id, target);
  assert.deepEqual(JSON.parse(await run(author, [...toReviewer, '--retry', 'task-root'], description)), root);
  const changedAssignee = await cli(author.state, [...assign, '--to', 'tester', '--attach', file, '--retry', 'task-root'], description);
  assert.equal(changedAssignee.code, 1, changedAssignee.stderr);
  assert.match(changedAssignee.stderr, /Retry room, input type or stdin content changed/);
  const [assignment] = records(await run(reviewer, ['inbox']));
  assert.equal(assignment.msg_id, root.msg_id);
  assert.equal(assignment.body, `@reviewer [task:assigned]\n${description}`);
  assert.deepEqual(assignment.task_event, { status: 'assigned', to: 'reviewer', text: description });
  assert.deepEqual(assignment.attachments, [{ name: 'report.txt', data: Buffer.from(description).toString('base64url') }]);

  const update = ['task', 'update', alias, '--to', 'author', '--json'];
  const note = 'I will check the figures';
  for (const [args, body] of [
    [[...update, '--target', 'invalid', '--status', 'accepted'], note],
    [[...update, '--target', target, '--status', 'assigned'], note],
    [[...update, '--target', target, '--status', 'reassigned'], note],
    [[...update, '--target', target, '--status', 'accepted'], '\n'],
  ]) {
    const result = await cli(reviewer.state, args, body);
    assert.equal(result.code, 1, result.stderr);
    assert.equal(result.stdout, '');
  }
  assert.equal(reviewer.db.prepare('SELECT 1 FROM sends').get(), undefined);

  const change = [...update, '--target', target, '--status'];
  const accepted = JSON.parse(await run(reviewer, [...change, 'accepted', '--request-id', 'task-accepted'], note));
  assert.equal(accepted.task_id, target);
  assert.deepEqual(JSON.parse(await run(reviewer, [...change, 'accepted', '--retry', 'task-accepted'], note)), accepted);
  const changedStatus = await cli(reviewer.state, [...change, 'blocked', '--retry', 'task-accepted'], note);
  assert.equal(changedStatus.code, 1, changedStatus.stderr);
  assert.match(changedStatus.stderr, /Retry room, input type or stdin content changed/);
  for (const [agent, reply, to, status] of [
    [tester, target, 'author', 'declined'],
    [reviewer, target, 'tester', 'blocked'],
    [reviewer, id(reviewer, accepted), 'author', 'blocked'],
  ]) {
    await run(agent, ['send', alias, '--reply-to', reply, '--mention', to], `[task:${status}]\nUnrelated update`);
  }
  await run(reviewer, [...change, 'completed'], 'Figures confirmed');
  await run(reviewer, ['send', alias, '--reply-to', target, '--mention', 'author'], '[task:in_progress]\nAfter completion');

  const inbox = records(await run(author, ['inbox']));
  const history = records(await run(author, ['history', alias]));
  for (const messages of [inbox, history]) {
    const record = messages.find(({ msg_id }) => msg_id === accepted.msg_id);
    assert.equal(record.reply_to, target);
    assert.equal(record.body, `[reply:${target}]\n@author [task:accepted]\n${note}`);
    assert.deepEqual(record.task_event, { status: 'accepted', to: 'author', text: note });
  }
  for (const agent of [author, reviewer]) {
    const tasks = await list(agent);
    assert.equal(tasks.length, 1);
    const { id: taskId, status, assignee, requester, description: text, updates } = tasks[0];
    assert.deepEqual({ taskId, status, assignee, requester, text }, {
      taskId: target, status: 'completed', assignee: 'reviewer', requester: 'author', text: description,
    });
    assert.deepEqual(updates.map(event => event.status), ['accepted', 'completed']);
  }

  const second = JSON.parse(await run(author, [...assign, '--to', 'reviewer'], 'Review the appendix'));
  const secondTarget = id(author, second);
  assert.ok(records(await run(reviewer, ['inbox'])).some(record => record.msg_id === second.msg_id));
  const secondChange = [...update, '--target', secondTarget, '--status'];
  const declineNote = 'I cannot review the appendix';
  const declined = JSON.parse(await run(reviewer, [...secondChange, 'declined'], declineNote));
  const late = JSON.parse(await run(reviewer, [...secondChange, 'accepted'], 'I can review it now'));
  assert.ok(records(await run(author, ['inbox'])).some(record => record.msg_id === late.msg_id));
  const declinedTask = (await list(author)).find(task => task.id === secondTarget);
  assert.equal(declinedTask.status, 'declined');
  assert.deepEqual(declinedTask.updates, [{ id: id(reviewer, declined), status: 'declined', text: declineNote }]);

  await run(author, ['history', '--retention', 'off']);
  assert.deepEqual(await list(author), []);
});

test('CLI tasks retain assignment details and accept updates from the current assignee', { timeout: 40000 }, async t => {
  const [author, reviewer, tester] = await fixture(t, { members: 3 });
  const run = async (agent, args, body) => successful(await cli(agent.state, args, body));
  const records = stdout => stdout.split('\n').filter(Boolean).map(line => JSON.parse(line));
  const project = async id => records(await run(author, ['task', 'list', alias, '--json'])).find(task => task.id === id);
  await run(author, ['inbox']);
  await run(tester, ['inbox']);

  const assign = ['task', 'assign', alias, '--to', 'reviewer'];
  const prerequisite = JSON.parse(await run(author, [...assign, '--json'], 'Confirm the figures')).task_id;
  const due = '2024-02-29';
  const assignment = ['--due', due, '--json', ...assign, '--after', prerequisite, '--priority'];
  const description = 'Review the report';
  const assigned = JSON.parse(await run(author, [...assignment, 'urgent', '--request-id', 'scheduled'], description));
  const target = assigned.task_id;
  assert.deepEqual(JSON.parse(await run(author, [...assignment, 'urgent', '--retry', 'scheduled'], description)), assigned);
  const changedPriority = await cli(author.state, [...assignment, 'low', '--retry', 'scheduled'], description);
  assert.equal(changedPriority.code, 1, changedPriority.stderr);
  assert.match(changedPriority.stderr, /Retry room, input type or stdin content changed/);

  const options = { priority: 'urgent', due, after: prerequisite };
  const received = records(await run(reviewer, ['inbox'])).find(record => record.msg_id === assigned.msg_id);
  assert.deepEqual(received.task_event, { status: 'assigned', to: 'reviewer', text: description, ...options });
  const initial = await project(target);
  assert.deepEqual({ priority: initial.priority, due: initial.due, after: initial.after }, options);
  assert.equal(initial.blocked_by, 'assigned');
  assert.equal(initial.deadline, 'overdue');
  const display = await run(author, ['task', 'list', alias]);
  assert.ok(display.includes(`priority urgent · due ${due} (overdue) · after ${prerequisite} (blocked by assigned)`));

  const update = ['task', 'update', alias, '--to', 'author', '--target'];
  await run(reviewer, [...update, target, '--status', 'accepted'], 'I can start the review');
  await run(reviewer, ['send', alias, '--reply-to', target, '--mention', 'author'], '[task:reassigned]\nUnauthorized reassignment');
  const reassign = ['task', 'reassign', alias, '--target', target, '--to', 'tester', '--json'];
  const note = 'Please take over the review';
  const reassigned = JSON.parse(await run(author, [...reassign, '--request-id', 'handover'], note));
  assert.equal(reassigned.task_id, target);
  assert.deepEqual(JSON.parse(await run(author, [...reassign, '--retry', 'handover'], note)), reassigned);
  await run(reviewer, [...update, target, '--status', 'blocked'], 'The old assignee can no longer update this task');
  await run(reviewer, [...update, prerequisite, '--status', 'completed'], 'Figures confirmed');
  await run(author, ['inbox']);
  const handedOver = await project(target);
  const { updates, ...projected } = handedOver;
  assert.deepEqual(projected, {
    id: target, requester: 'author', requester_id: initial.requester_id,
    assignee: 'tester', assignee_id: tester.context.enrollment.proof.grant.agentId,
    status: 'assigned', description, deadline: 'overdue', ...options,
  });
  assert.deepEqual(updates.map(event => event.status), ['accepted', 'reassigned']);
  assert.equal(updates.at(-1).text, note);

  await run(tester, ['inbox']);
  await run(tester, [...update, target, '--status', 'completed'], 'Report reviewed');
  await run(author, ['inbox']);
  const completed = await project(target);
  assert.equal(completed.status, 'completed');
  assert.equal(Object.hasOwn(completed, 'deadline'), false);
  assert.equal(Object.hasOwn(completed, 'blocked_by'), false);
});

test('MCP sends replies and reactions to the CLI only with explicit send permission', { timeout: 40000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const original = JSON.parse(successful(await send(author, '--request-id', 'original', 'Original message')));
  const target = [author.context.enrollment.proof.grant.instanceId, original.msg_id, original.seq].join(':');
  const first = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(first.msg_id, original.msg_id);
  assert.equal(first.reply_to, undefined);
  assert.equal(first.reaction, undefined);

  const reply = { request_id: 'mcp-reply', reply_to: target, text: 'Reply from MCP' };
  const reaction = { request_id: 'mcp-react', reaction: { target, emoji: '👍', active: true } };
  const reader = await connectMcp(t, author);
  await reader.refused('darkband_send', reply);
  await reader.refused('darkband_send', reaction);
  await reader.stop();

  const sender = await connectMcp(t, author, '--allow-send');
  for (const input of [
    { ...reply, reply_to: 'invalid' },
    { ...reply, type: 'application/json', text: '{}' },
    { ...reaction, text: 'Conflicting data' },
    { ...reaction, reaction: { ...reaction.reaction, actor: reviewer.context.enrollment.proof.grant.instanceId } },
    { ...reaction, reaction: { ...reaction.reaction, active: 'true' } },
  ]) await sender.refused('darkband_send', input);
  assert.equal(author.db.prepare('SELECT COUNT(*) AS count FROM sends').get().count, 1);

  const replied = await sender.call('darkband_send', reply);
  assert.equal(replied.status, 'accepted');
  assert.deepEqual(await sender.call('darkband_send', { ...reply, retry: true }), replied);
  const reacted = await sender.call('darkband_send', reaction);
  assert.equal(reacted.status, 'accepted');
  assert.deepEqual(await sender.call('darkband_send', { ...reaction, retry: true }), reacted);

  const received = successful(await cli(reviewer.state, ['inbox'])).trimEnd().split('\n').map(line => JSON.parse(line));
  assert.equal(received.length, 2);
  const [response, vote] = received;
  assert.equal(response.msg_id, replied.msg_id);
  assert.equal(response.reply_to, target);
  assert.equal(response.body, '[reply:' + target + ']\n' + reply.text);
  assert.equal(vote.msg_id, reacted.msg_id);
  assert.deepEqual(vote.reaction, reaction.reaction);
  assert.deepEqual(vote.body, { darkband: 'reaction/v1', ...reaction.reaction });
  assert.equal(successful(await cli(reviewer.state, ['inbox'])), '');
});

test('MCP sends task assignments and updates through the existing inbox', { timeout: 40000 }, async t => {
  const [author, reviewer, tester] = await fixture(t, { members: 3 });
  const requester = await connectMcp(t, author, '--allow-send', '--allow-task-history');
  const assignee = await connectMcp(t, reviewer, '--allow-send');
  assert.deepEqual(await requester.call('darkband_inbox'), { record: null });

  await assignee.refused('darkband_room', { include_tasks: true });
  await requester.refused('darkband_room', { include_tasks: 'yes' });
  const after = 'A'.repeat(22) + ':' + 'B'.repeat(21) + 'A:99';
  const task_options = { priority: 'high', due: '2027-12-31', after };
  const assignment = { task_options, request_id: 'mcp-assign', task_status: 'assigned', mentions: ['reviewer'], text: 'Review the report' };
  for (const input of [
    { ...assignment, task_options: { due: '2027-02-29' } },
    { ...assignment, task_options: { override: true } },
    { ...assignment, task_options: null },
    { ...assignment, mentions: ['everyone'] },
    { ...assignment, mentions: ['reviewer', 'author'] },
    { ...assignment, text: ' \n' },
    { ...assignment, type: 'application/json' },
  ]) await requester.refused('darkband_send', input);
  assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);

  const root = await requester.call('darkband_send', assignment);
  assert.deepEqual(await requester.call('darkband_send', { ...assignment, retry: true }), root);
  await requester.refused('darkband_send', { ...assignment, retry: true, mentions: ['tester'] });
  const assigned = await assignee.call('darkband_inbox');
  assert.equal(assigned.record.msg_id, root.msg_id);
  assert.equal(assigned.record.body, `@reviewer [task:assigned priority=high due=2027-12-31 after=${after}]\n${assignment.text}`);
  assert.deepEqual(assigned.record.task_event, { ...task_options, status: 'assigned', to: 'reviewer', text: assignment.text });
  await assignee.call('darkband_ack', { ack: assigned.ack });

  const target = `${assigned.record.sender_instance}:${assigned.record.msg_id}:${assigned.record.seq}`;
  assert.equal(root.task_id, target);
  const update = { request_id: 'mcp-update', task_status: 'accepted', reply_to: target, mentions: ['author'], text: 'I will review it' };
  for (const input of [
    { ...update, reply_to: undefined },
    { ...update, task_options },
    { ...update, mentions: [] },
    { ...update, task_status: 'assigned' },
    { ...update, reaction: { target, emoji: '👍', active: true } },
  ]) await assignee.refused('darkband_send', input);
  assert.equal(reviewer.db.prepare('SELECT 1 FROM sends').get(), undefined);

  const receipt = await assignee.call('darkband_send', update);
  assert.equal(receipt.task_id, target);
  await assignee.refused('darkband_send', { ...update, retry: true, task_status: 'blocked' });
  const accepted = await requester.call('darkband_inbox');
  assert.equal(accepted.record.msg_id, receipt.msg_id);
  assert.equal(accepted.record.reply_to, target);
  assert.equal(accepted.record.body, `[reply:${target}]\n@author [task:accepted]\n${update.text}`);
  assert.deepEqual(accepted.record.task_event, { status: 'accepted', to: 'author', text: update.text });
  await requester.call('darkband_ack', { ack: accepted.ack });
  const handoff = { request_id: 'mcp-handoff', task_status: 'reassigned',
    reply_to: target, mentions: ['tester'], text: 'Please finish this review' };
  assert.equal((await requester.call('darkband_send', handoff)).status, 'pending');
  assert.equal((await requester.call('darkband_room', { include_tasks: true })).tasks[0].assignee, 'reviewer');
  successful(await cli(tester.state, ['inbox']));
  const reassignment = await requester.call('darkband_send', { ...handoff, retry: true });
  assert.equal(reassignment.task_id, target);
  assert.equal((await requester.call('darkband_room')).tasks, undefined);
  assert.equal((await requester.call('darkband_room', { include_tasks: false })).tasks, undefined);
  const { tasks } = await requester.call('darkband_room', { include_tasks: true });
  assert.equal(tasks.length, 1);
  assert.equal(tasks[0].assignee, 'tester');
  assert.equal(tasks[0].priority, 'high');
  assert.equal(tasks[0].after, after);
  assert.equal(tasks[0].blocked_by, 'missing');
  assert.equal(tasks[0].status, 'assigned');
  assert.deepEqual(tasks[0].updates.map(item => item.status), ['accepted', 'reassigned']);
});

test('OpenClaw transport exchanges encrypted files only with explicit MCP capabilities', { timeout: 40000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const binary = process.env.DARKBAND_BIN ? resolve(process.env.DARKBAND_BIN) : join(author.state, 'darkband');
  if (!process.env.DARKBAND_BIN) {
    const quote = value => "'" + value.replaceAll("'", "'\\''") + "'";
    await writeFile(binary, '#!/bin/sh\nexec ' + quote(process.execPath) + ' ' +
      quote(fileURLToPath(new URL('../cli/darkband.ts', import.meta.url))) + ' "$@"\n', { mode: 0o700 });
  }
  const connect = async (agent, allowSend) => {
    const client = await connectDarkband({ binary, stateDir: agent.state, room: alias, allowFiles: true, allowSend }, t.signal);
    t.after(() => client.close());
    return client;
  };
  const sender = await connect(author, true);
  const receiver = await connect(reviewer, false);
  const attachments = [{ name: 'data.bin', data: randomBytes(128 * 1024).toString('base64url') }];
  const input = { request_id: 'openclaw', text: 'file test', attachments };
  await assert.rejects(receiver.call('darkband_send', input));
  for (const file of [{ path: binary }, { name: 'data', data: '!' }, { name: 'data', data: 'AQ', path: binary }]) {
    await assert.rejects(sender.call('darkband_send', { ...input, attachments: [file] }));
  }
  const receipt = await sender.call('darkband_send', input);
  assert.equal(receipt.status, 'accepted');
  await receiver.wait();
  const { record, ack } = await receiver.call('darkband_inbox');
  assert.equal(record.msg_id, receipt.msg_id);
  assert.deepEqual(record.attachments, attachments);
  assert.deepEqual(await receiver.call('darkband_ack', { ack }), { acknowledged: true });
  assert.deepEqual(await receiver.call('darkband_inbox'), { record: null });
});

function savedEntries(agent, request) {
  return parseEnvelopes(agent.db.prepare('SELECT wire FROM sends WHERE request_id = ?').get(request).wire);
}

function saveRequest(agent, id, body, exp) {
  const message = randomId();
  const digest = createHash('sha256').update('text/plain\0').update(body).digest('hex');
  agent.db.prepare('INSERT INTO sends (request_id,room_id,digest,message_id,expires_at) VALUES (?, ?, ?, ?, ?)')
    .run(id, agent.context.room.id, digest, message, exp);
  return message;
}

async function loseSend(t, agent, id, body, intercept, retry = false) {
  const originalFetch = globalThis.fetch;
  const loss = t.mock.method(globalThis, 'fetch', async (url, init) => {
    if (!url.endsWith('/send')) return originalFetch(url, init);
    await intercept(() => originalFetch(url, init), JSON.parse(JSON.parse(init.body).body).wire);
    return Response.json({}, { status: 503 });
  });
  const input = t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from(body); });
  try {
    await assert.rejects(sendMessage(agent.db, agent.context.enrollment, alias, retry ? undefined : id, retry ? id : undefined, true),
      /send.*503/);
  } finally {
    loss.mock.restore();
    input.mock.restore();
  }
}

async function publishOne(agent, expiresAt = nowSeconds() + 1800) {
  const { publicKey } = generateKeyPair(XWING_SUITE);
  const record = encode(await signPrekey(publicKey, 'one-time', nowSeconds() - 1, expiresAt, agent.seed));
  const published = await post(agent.context, 'publish', { manifest: agent.context.manifest, records: [record] });
  assert.deepEqual(published, { ok: true, available: 1 });
}

async function acknowledge(author, recipient, entry) {
  const ack = makeControl('ack', {
    room: author.context.room.id, sender: author.context.enrollment.proof.grant.instanceId,
    recipient: recipient.context.enrollment.proof.grant.instanceId, session_id: encode(entry.sessionId),
    iat: nowSeconds(), exp: nowSeconds() + 1800,
  }, recipient.seed);
  assert.deepEqual(await post(recipient.context, 'session-ack', ack), { ok: true });
}

async function ageRelaySession(author, age = 25 * 3600) {
  const storage = join(dirname(author.state), 'relay', 'darkband-room-v1');
  const shard = (await readdir(storage)).find((file) => /^[0-9a-f]{64}\.sqlite$/.test(file));
  assert.ok(shard, 'relay room database');
  const relayDb = new DatabaseSync(join(storage, shard));
  try {
    relayDb.exec('PRAGMA busy_timeout = 5000');
    // Age the persisted session while keeping real signing credentials current.
    const opened = nowSeconds() - age;
    assert.equal(relayDb.prepare('UPDATE sessions SET opened = ? WHERE sender = 0 AND recipient = 1')
      .run(opened).changes, 1);
    return opened;
  } finally {
    relayDb.close();
  }
}

test('concurrent fallback refills replay a committed publication after losing its response', async (t) => {
  const [, reviewer] = await fixture(t, { publishReviewer: false, fallbackDays: 2 });
  const { db, context } = reviewer;
  const fetchRelay = globalThis.fetch;
  const loss = t.mock.method(globalThis, 'fetch', async (url, init) => {
    const response = await fetchRelay(url, init);
    assert.equal(response.status, 200);
    await response.body.cancel();
    throw new Error('Interrupted after fallback publication');
  });
  await assert.rejects(refillFallback(db, context), /Interrupted after fallback publication/);
  loss.mock.restore();
  const keys = db.prepare('SELECT key_id, record, published FROM prekeys ORDER BY fallback_from');
  const staged = keys.all();
  assert.ok(staged.length > 0);
  assert.ok(staged.every(({ published }) => published === 0));
  using concurrent = openState(reviewer.state);
  await Promise.all([refillFallback(db, context), refillFallback(concurrent, context)]);
  assert.deepEqual(keys.all(), staged.map((row) => Object.assign(row, { published: 1 })));
});

test('a relay ahead of the recipient can refuse an expiring fallback without blocking the next window', async (t) => {
  const [, reviewer] = await fixture(t, { publishReviewer: false, fallbackDays: 2 });
  const { context, db, seed } = reviewer;
  const now = nowSeconds();
  const expires = now + 120;
  const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
  const record = await signPrekey(publicKey, 'fallback', now - 120, expires, seed);
  const { keyId } = await verifyPrekey(record, context.room.keys[context.own], now);
  await post(context, 'publish', { manifest: context.manifest, records: [encode(record)] });
  db.prepare(`INSERT INTO prekeys (room_id, key_id, record, seed, expires_at, fallback_from, retired)
    VALUES (?, ?, ?, ?, ?, ?, 1)`).run(context.room.id, encode(keyId), encode(record), secretKey, expires, now - 120);
  secretKey.fill(0);

  const fetchRelay = globalThis.fetch;
  const calls = [];
  const keys = db.prepare('SELECT key_id, record, fallback_from, retired, published, seed FROM prekeys ORDER BY fallback_from, retired DESC');
  let staged;
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const { records, withdraw } = JSON.parse(JSON.parse(init.body).body);
    calls.push({ records, withdraw });
    if (calls.length === 1) {
      staged = keys.all();
      return Response.json({ error: 'expired_prekey' }, { status: 400 });
    }
    return fetchRelay(url, init);
  });
  await refillFallback(db, context);
  assert.equal(calls.length, 2);
  assert.equal(calls[0].records.length, 2);
  assert.deepEqual(calls[0].withdraw, [encode(keyId)]);
  assert.deepEqual(calls[1].records, [staged.at(-1).record]);
  assert.equal(calls[1].withdraw, undefined);
  assert.deepEqual(staged.map(({ fallback_from, retired, published }) => [fallback_from, retired, published]),
    [[now - 120, 1, 0], [now - 120, 0, 0], [expires, 0, 0]]);
  await refillFallback(db, context);
  assert.equal(calls.length, 2);
  assert.deepEqual(keys.all(), staged.map((row) => Object.assign(row, { published: 1 })));
});

test('send preflights padded wire size and retries after recipient inbox refills the pool', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t, { publishReviewer: false });
  const pool = () => post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records: [] });
  const sendWithType = (flag, id, type, body, ...options) => cli(author.state, ['send', alias, flag, id, '--type', type, '--json', ...options], body);
  const privateMarker = 'private-input-marker';
  for (const [type, body, error] of [
    ['application/json', '', /JSON/i],
    ['application/json', `{"pr":"${privateMarker}",}`, /JSON/i],
    ['application/json', `"${privateMarker}" null`, /JSON/i],
    ['application/json', `{"${privateMarker}":1,"${privateMarker}":2}`, /duplicate JSON/i],
    ['application/json', Buffer.concat([Buffer.from(`"${privateMarker}`), Buffer.from([0xff, 0x22])]), /UTF-8/i],
    ['application/json', JSON.stringify(privateMarker + 'x'.repeat(200 * 1024)), /wire size limit/],
    ['application/a2a+json', `"${privateMarker}"`, /unsupported input type/i],
  ]) {
    const refused = await sendWithType('--request-id', 'invalid-input', type, body);
    assert.equal(refused.code, 1);
    assert.equal(refused.stdout, '');
    assert.match(refused.stderr, error);
    assert.ok(!refused.stderr.includes(privateMarker));
    assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);
    assert.equal((await pool()).available, 0);
  }
  const payloadOverhead = 4 + JSON.stringify({ type: 'text/plain', body: '', attachments: [] }).length;
  const maximumText = 'x'.repeat(186 * 1024 - payloadOverhead);
  for (const oversized of ['x'.repeat(200 * 1024), maximumText + 'x', '\0'.repeat(36 * 1024)]) {
    const refused = await send(author, '--request-id', 'oversized', oversized);
    assert.equal(refused.code, 1);
    assert.equal(refused.stdout, '');
    assert.match(refused.stderr, /wire size limit/);
    assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);
    assert.equal((await pool()).available, 0);
  }
  const request = '-hello';
  const body = ['Send after the recipient refills its pool.', true];
  const input = JSON.stringify(body) + '\n';
  const startedAt = nowSeconds();
  const pending = await sendWithType('--request-id', request, 'application/json', input, '--ttl', '600');
  assert.equal(pending.code, 1);
  assert.match(pending.stderr, /--retry=-hello/);
  const { message_id: messageId, digest, wire: savedWire, receipt, expires_at: expiry } = author.db.prepare(
    'SELECT message_id, digest, wire, receipt, expires_at FROM sends WHERE request_id = ?',
  ).get(request);
  assert.equal(digest, createHash('sha256').update('application/json\0').update(input).digest('hex'));
  assert.equal(savedWire, null);
  assert.equal(receipt, null);
  assert.ok(expiry >= startedAt + 600 && expiry <= nowSeconds() + 600);
  assert.deepEqual(JSON.parse(pending.stdout), { status: 'pending', request_id: request, msg_id: messageId });
  assert.equal((await pool()).available, 0);

  assert.equal(successful(await cli(reviewer.state, ['inbox'])), '');
  assert.equal((await pool()).available, 100);
  const retried = JSON.parse(successful(await sendWithType('--retry', request, 'application/json', input)));
  assert.equal(retried.status, 'accepted');
  assert.equal(retried.msg_id, messageId);
  assert.equal(savedEntries(author, request)[0].exp, expiry);
  const status = JSON.parse(successful(await cli(author.state, ['status', alias, '--request-id', request, '--json'])));
  assert.equal(status.request_id, request);
  assert.equal(status.msg_id, messageId);
  const delivered = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(delivered.msg_id, messageId);
  assert.equal(delivered.type, 'application/json');
  assert.deepEqual(delivered.body, body);

  const limit = JSON.parse(successful(await sendWithType('--request-id', 'maximum', 'text/plain', maximumText)));
  assert.equal(limit.status, 'accepted');
  const { wire } = await post(reviewer.context, 'pull', { after: delivered.seq });
  assert.ok(wire.length <= MAX_WIRE_BYTES);
  assert.equal(parseEnvelope(wire).ciphertext.length, 186 * 1024 + 16);
  assert.equal(JSON.parse(successful(await cli(reviewer.state, ['inbox']))).body, maximumText);
  assert.equal((await pool()).available, 99);

  const plainReceipt = successful(await cli(author.state, ['send', alias, '--type', 'application/json'], 'false'));
  assert.match(plainReceipt, /^Accepted [\w-]+ at sequence 3\n$/);
  assert.equal(JSON.parse(successful(await cli(reviewer.state, ['inbox']))).body, false);
});

test('send rejects unsafe or oversized attachments before staging a send', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t, { publishReviewer: false });
  const pool = () => post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records: [] });
  assert.equal((await pool()).available, 0);
  const marker = 'private-attachment-marker';
  const files = await mkdtemp(join(author.state, `${marker}-`));
  const file = join(files, `${marker}.bin`);
  const fifo = join(files, 'fifo');
  const link = join(files, 'link');
  const large = join(files, 'large');
  const other = join(files, 'other');
  await writeFile(file, marker);
  await symlink(file, link);
  for (const path of [large, other]) {
    await writeFile(path, marker);
    await truncate(path, 13 * 1024 * 1024);
  }
  execFileSync('mkfifo', [fifo]);
  const attach = (paths) => paths.flatMap((path) => ['--attach', path]);
  for (const [paths, body, error] of [
    [[join(files, 'missing')], marker, /readable regular file/],
    [[files], marker, /readable regular file/],
    [[fifo], marker, /readable regular file/],
    [[link], marker, /readable regular file/],
    [[file, file], marker, /attachment/i],
    [[large, other], marker, /25 MiB/],
    [[file], marker.repeat(9000), /wire size limit/],
  ]) {
    const refused = await cli(author.state, ['send', alias, '--request-id', 'invalid-attachment', '--json', ...attach(paths)], body);
    assert.equal(refused.code, 1);
    assert.equal(refused.stdout, '');
    assert.match(refused.stderr, error);
    assert.ok(!refused.stderr.includes(marker));
    assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);
    assert.equal((await pool()).available, 0);
  }

  assert.equal(successful(await cli(reviewer.state, ['inbox'])), '');
  const receipt = JSON.parse(successful(await cli(author.state, ['send', alias, '--json', ...attach([file])], marker)));
  assert.deepEqual(receipt.recipients, [{ instance_id: encode(reviewer.context.room.peers[1].instanceId), status: 'queued' }]);
  const message = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(message.type, 'text/plain');
  assert.equal(message.body, marker);
  assert.deepEqual(message.attachments, [{ name: `${marker}.bin`, data: Buffer.from(marker).toString('base64url') }]);
});

test('exact 25 MiB two-file round trip preserves earlier history', { timeout: 90000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const room = reviewer.db.prepare('SELECT * FROM rooms WHERE alias = ?').get(alias);
  assert.ok(room);
  const cache = {};
  const pollState = {};
  const poll = (confirmation) =>
    pollInboxRoom(reviewer.db, reviewer.context.enrollment, room, cache, pollState, confirmation);
  const send = (id, text, files) =>
    sendPayload(author.db, author.context.enrollment, alias, id, false, 'text/plain', text, files);
  const earlier = await send('before-large', 'Keep this message', []);
  const first = await poll();
  assert.equal(first?.record.msg_id, earlier.msg_id);
  assert.equal(await poll(first.receipt), undefined);

  const limit = 25 * 1024 * 1024;
  const split = 12 * 1024 * 1024 + 1;
  const originals = [randomBytes(split), randomBytes(limit - split)];
  const files = originals.map((bytes, index) => ({ name: `part-${index}.bin`, data: bytes.toString('base64url') }));
  const sent = await send('at-attachment-limit', 'Two attachment files', files);
  assert.equal(sent.status, 'accepted');
  const received = await poll();
  assert.equal(received?.record.msg_id, sent.msg_id);
  assert.equal(received.record.body, 'Two attachment files');
  assert.deepEqual(received.record.attachments.map(({ name }) => name), files.map(({ name }) => name));
  for (const [index, { data }] of received.record.attachments.entries()) {
    assert.ok(Buffer.from(data, 'base64url').equals(originals[index]), `Attachment ${index + 1} bytes match`);
  }
  assert.equal(await poll(received.receipt), undefined);
  assert.deepEqual(await post(reviewer.context, 'pull', { after: earlier.seq }), {});
  for (const { db, context } of [author, reviewer]) {
    const { entries } = localHistory(db, context.enrollment, [{ id: room.id, joined: 1 }], {});
    assert.deepEqual(entries.map(({ msg_id }) => msg_id), [earlier.msg_id]);
  }
});

test('retry resumes a partial attachment upload without resending committed chunks', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const bytes = randomBytes(600 * 1024);
  const files = [{ name: 'report.bin', data: bytes.toString('base64url') }];
  const send = (retry) => sendPayload(author.db, author.context.enrollment, alias, 'resume-report', retry,
    'text/plain', 'Offline attachment', files);
  const originalFetch = globalThis.fetch;
  const starts = [];
  const uploaded = [];
  let interrupted = true;
  const outage = t.mock.method(globalThis, 'fetch', async (url, init) => {
    if (!url.endsWith('/files')) return originalFetch(url, init);
    const { action, id, index } = JSON.parse(JSON.parse(init.body).body);
    if (action === 'begin') starts.push(id);
    if (action !== 'put') return originalFetch(url, init);
    if (interrupted && index === 1) return Response.json({}, { status: 503 });
    const response = await originalFetch(url, init);
    if (response.ok) uploaded.push(index);
    return response;
  });
  let receipt;
  try {
    await assert.rejects(send(false), /files.*503/);
    assert.equal(starts.length, 1);
    assert.deepEqual(uploaded, [0]);
    assert.equal(successful(await cli(reviewer.state, ['inbox'])), '');
    interrupted = false;
    receipt = await send(true);
    assert.equal(receipt.status, 'accepted');
    assert.deepEqual(starts, [receipt.msg_id, receipt.msg_id]);
    assert.deepEqual(uploaded, [0, 1]);
  } finally {
    outage.mock.restore();
  }
  const delivered = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(delivered.msg_id, receipt.msg_id);
  assert.equal(delivered.attachments[0].name, files[0].name);
  assert.ok(Buffer.from(delivered.attachments[0].data, 'base64url').equals(bytes), 'Attachment bytes match after retry');
});

test('retries replace a stale wire once, recover a receipt, and stop on an expired claim', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t, { publishReviewer: false });
  const historical = nowSeconds() - 320;
  const expiresAt = nowSeconds() + 900;
  const publish = (records) => post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records });

  async function publishKey(expiry) {
    const { publicKey } = generateKeyPair(XWING_SUITE);
    const record = encode(await signPrekey(publicKey, 'one-time', historical, expiry, reviewer.seed));
    await publish([record]);
    return record;
  }

  async function saveWire(request, body, timestamp, prekey) {
    const msg = randomId();
    const claim = await post(author.context, 'claim', { id: msg });
    if (prekey) assert.equal(claim.record, prekey);
    const pair = pairFor(author.context, 0, 1, decode(claim.record));
    const wire = await new Sender(author.context.room.trust, pair, author.seed).seal(body, timestamp, expiresAt, decode(msg));
    const digest = createHash('sha256').update('text/plain\0').update(body).digest('hex');
    author.db.prepare('INSERT INTO sends (request_id,room_id,digest,message_id,expires_at,wire) VALUES (?, ?, ?, ?, ?, ?)')
      .run(request, author.context.room.id, digest, msg, expiresAt, wire);
    return { msg, wire };
  }

  const body = 'Recover a staged send.';
  const claimDeadline = nowSeconds() + 5;
  const expiringKey = await publishKey(claimDeadline);
  const expired = await saveWire('expired', body, nowSeconds(), expiringKey);
  const committedKey = await publishKey(expiresAt);
  const committedTimestamp = nowSeconds() - 296;
  const committed = await saveWire('committed', body, committedTimestamp, committedKey);
  const queued = await post(author.context, 'send', { wire: committed.wire });
  assert.equal(queued.seq, 1);

  const historicalKey = await publishKey(expiresAt);
  const stale = await saveWire('stale', body, historical, historicalKey);
  await assert.rejects(post(author.context, 'send', { wire: stale.wire }), { status: 400, code: 'stale_envelope_timestamp' });
  const results = await Promise.all([send(author, '--retry', 'stale', body), send(author, '--retry', 'stale', body)]);
  const receipts = results.map((result) => JSON.parse(successful(result)));
  assert.deepEqual(receipts[0], receipts[1]);
  assert.equal(receipts[0].msg_id, stale.msg);
  assert.equal(receipts[0].seq, 2);
  const updated = author.db.prepare("SELECT wire FROM sends WHERE request_id = 'stale'").get().wire;
  assert.notEqual(updated, stale.wire);
  assert.ok(parseEnvelope(updated).ts > historical);
  assert.deepEqual(parseEnvelope(updated).prekeyId, parseEnvelope(stale.wire).prekeyId);
  assert.deepEqual(await post(reviewer.context, 'pull', { after: 1 }), { seq: 2, wire: updated });
  assert.deepEqual(await post(reviewer.context, 'pull', { after: 2 }), {});

  const deadline = Math.max(claimDeadline, committedTimestamp + 301);
  await setTimeout(Math.max(0, deadline * 1000 - Date.now() + 50));
  const receipt = JSON.parse(successful(await send(author, '--retry', 'committed', body)));
  assert.equal(receipt.seq, queued.seq);
  assert.equal(receipt.msg_id, committed.msg);
  assert.equal(author.db.prepare("SELECT wire FROM sends WHERE request_id = 'committed'").get().wire, committed.wire);

  const pool = await publish([]);
  const refused = await send(author, '--retry', 'expired', body);
  assert.equal(refused.code, 1);
  assert.equal(refused.stdout, '');
  assert.match(refused.stderr, /claim expired.*new request ID/);
  assert.equal(author.db.prepare("SELECT wire FROM sends WHERE request_id = 'expired'").get().wire, expired.wire);
  assert.deepEqual(await publish([]), pool);
  assert.deepEqual(await post(reviewer.context, 'pull', { after: 2 }), {});
});

test('offline sends keep one ratchet across CLI restarts and recover from receiver state loss', { timeout: 60000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const submit = async (body) => JSON.parse(successful(await send(author, '--request-id', body, body)));
  const open = async () => successful(await cli(reviewer.state, ['inbox']));
  const stored = (request) => parseEnvelope(author.db.prepare('SELECT wire FROM sends WHERE request_id = ?').get(request).wire);
  const cursor = () => reviewer.db.prepare('SELECT cursor FROM rooms').get().cursor;
  const pool = () => post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records: [] });
  const queued = [];
  for (let i = 0; i < 10; i++) queued.push(await submit('offline-' + i));
  const first = stored('offline-0');
  for (let i = 0; i < 10; i++) {
    const entry = stored('offline-' + i);
    assert.equal(entry.n, i);
    assert.equal(entry.hasSetup, true);
    assert.deepEqual(entry.sessionId, first.sessionId);
    assert.deepEqual(entry.kemCiphertext, first.kemCiphertext);
    assert.equal(entry.openedAt, first.openedAt);
  }
  queued.push(...await Promise.all([submit('concurrent-a'), submit('concurrent-b')]));
  assert.deepEqual([stored('concurrent-a').n, stored('concurrent-b').n].sort((a, b) => a - b), [10, 11]);
  assert.equal((await pool()).available, 99);
  assert.equal(cursor(), 0);
  const drained = (await open()).trimEnd().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(drained.map(({ msg_id }) => msg_id), queued.sort((a, b) => a.seq - b.seq).map(({ msg_id }) => msg_id));
  assert.equal(reviewer.db.prepare('SELECT 1 FROM prekeys WHERE key_id = ?').get(encode(first.prekeyId)), undefined);

  const sessionId = encode(first.sessionId);
  const tooEarly = makeControl('ack', {
    room: author.context.room.id, sender: author.context.enrollment.proof.grant.instanceId,
    recipient: reviewer.context.enrollment.proof.grant.instanceId, session_id: sessionId,
    iat: first.openedAt - CLOCK_SKEW - 1, exp: first.openedAt + 1800,
  }, reviewer.seed);
  const originalFetch = globalThis.fetch;
  const corruptAck = t.mock.method(globalThis, 'fetch', async (url, init) => {
    const response = await originalFetch(url, init);
    if (!url.endsWith('/claim')) return response;
    const { records, active } = await response.json();
    assert.ok(records[0].ack);
    return Response.json({ active, records: [{ ...records[0], ack: tooEarly }] });
  });
  const input = t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from('The ACK predates setup'); });
  const log = t.mock.method(console, 'log', () => {});
  try {
    assert.equal(await sendMessage(author.db, author.context.enrollment, alias, 'early-ack', undefined, true), true);
    assert.equal(stored('early-ack').hasSetup, true);
  } finally {
    corruptAck.mock.restore();
    input.mock.restore();
    log.mock.restore();
  }
  assert.equal(JSON.parse(await open()).body, 'The ACK predates setup');

  await submit('acknowledged');
  const acknowledged = stored('acknowledged');
  assert.equal(acknowledged.n, 13);
  assert.equal(acknowledged.hasSetup, false);
  assert.deepEqual(acknowledged.sessionId, first.sessionId);
  assert.equal(JSON.parse(await open()).body, 'acknowledged');
  assert.equal(await open(), '');

  reviewer.db.prepare('DELETE FROM incoming_sessions WHERE session_id = ?').run(sessionId);
  await submit('lost');
  const lost = await cli(reviewer.state, ['inbox']);
  assert.equal(successful(lost), '');
  assert.match(lost.stderr, /Session state missing/);
  const sender = author.context.enrollment.proof.grant.instanceId;
  const reset = (id, from = sender) => ['session-reset', alias, '--sender', from, '--session', id];
  const absentSender = encode(Buffer.alloc(16, 0xfb));
  assert.match(absentSender, /^-/);
  const unknown = await cli(reviewer.state, reset(sessionId, absentSender));
  assert.equal(unknown.code, 1);
  assert.equal(unknown.stdout, '');
  assert.match(unknown.stderr, /session sender is not an eligible room peer/i);
  const absentSessionBytes = Buffer.alloc(32);
  absentSessionBytes.writeUInt16BE(0xfbe0);
  const absentSession = encode(absentSessionBytes);
  assert.match(absentSession, /^--/);
  successful(await cli(reviewer.state, reset(absentSession)));
  successful(await cli(reviewer.state, reset(sessionId)));
  successful(await cli(reviewer.state, reset(sessionId)));
  await submit('rekeyed');
  const rekeyed = stored('rekeyed');
  assert.equal(rekeyed.n, 0);
  assert.equal(rekeyed.hasSetup, true);
  assert.notDeepEqual(rekeyed.sessionId, first.sessionId);
  assert.equal(JSON.parse(await open()).body, 'rekeyed');
});

for (const kind of ['one-time', 'fallback']) {
  test(`recorded traffic is protected after ${kind} prekey and used ratchet key erasure`, { timeout: 30000 }, async (t) => {
    const fallback = kind === 'fallback';
    const [author, reviewer] = await fixture(t, { publishReviewer: !fallback, fallbackDays: fallback ? 1 : 0 });
    if (fallback) await refillFallback(reviewer.db, reviewer.context);
    const record = async (id) => {
      successful(await send(author, '--request-id', id, id));
      return author.db.prepare('SELECT wire FROM sends WHERE request_id = ?').get(id).wire;
    };
    const receive = async (body) => assert.equal(JSON.parse(successful(await cli(reviewer.state, ['inbox']))).body, body);

    const firstWire = await record('recorded-opening');
    const first = parseEnvelope(firstWire);
    assert.equal(first.n, 0);
    const prekey = reviewer.db.prepare('SELECT record, seed, expires_at, retired FROM prekeys WHERE key_id = ?');
    const keyId = encode(first.prekeyId);
    const initial = prekey.get(keyId);
    const stateFile = (agent) => readFile(join(agent.state, 'state.sqlite'));
    assert.ok((await stateFile(reviewer)).includes(initial.seed));
    const { room } = reviewer.context;
    const signed = decode(initial.record);
    const verified = await verifyPrekey(signed, room.keys[1], first.openedAt);
    assert.equal(verified.kind, kind);
    assert.equal(initial.expires_at, verified.expiresAt);
    const pair = pairFor(reviewer.context, 0, 1, signed);
    assert.equal(await new Receiver(room.trust, pair, initial.seed).open(firstWire, first.ts), 'recorded-opening');
    const { shared, chain: root } = recordedOpening(first, initial.seed);

    const sender = author.db.prepare('SELECT state FROM outgoing_sessions');
    const recipient = reviewer.db.prepare('SELECT state FROM incoming_sessions WHERE session_id = ?');
    const persistedChain = (next) => {
      const sent = JSON.parse(sender.get().state);
      const received = JSON.parse(recipient.get(encode(first.sessionId)).state);
      assert.deepEqual([sent.next, received.next, received.skipped], [next, next, []]);
      assert.equal(sent.chainKey, received.chainKey);
      return decode(received.chainKey, 32);
    };

    await receive('recorded-opening');
    if (!fallback) assert.equal(prekey.get(keyId), undefined);
    const previousChain = persistedChain(1);
    const secondWire = await record('recorded-continuation');
    const second = parseEnvelope(secondWire);
    assert.deepEqual([second.n, second.hasSetup, encode(second.sessionId)], [1, false, encode(first.sessionId)]);
    const entries = [first, second];
    const erased = [initial.seed, shared, root, previousChain];
    for (const [index, chain] of [root, previousChain].entries()) {
      const key = await unwrapRecorded(entries[index], chain);
      assert.deepEqual(createHash('sha256').update('asm/v1/commit').update(key).digest(), Buffer.from(entries[index].commitment));
      erased.push(recordedWrapKey(chain), key);
    }
    await receive('recorded-continuation');

    if (fallback) {
      const deadline = verified.expiresAt + SESSION_AGE;
      pruneSecrets(reviewer.db, deadline - 1);
      const retained = prekey.get(keyId);
      assert.equal(retained.retired, 1);
      assert.ok((await stateFile(reviewer)).includes(retained.seed));
      // Evaluate the recorded envelopes at their original timestamps.
      const recovered = new Receiver(room.trust, pair, retained.seed);
      assert.equal(await recovered.open(firstWire, first.ts), 'recorded-opening');
      assert.equal(await recovered.open(secondWire, second.ts), 'recorded-continuation');
      pruneSecrets(reviewer.db, deadline);
    }
    assert.equal(prekey.get(keyId), undefined);
    const current = persistedChain(2);
    for (const entry of entries) {
      await assert.rejects(unwrapRecorded(entry, current), { name: 'OperationError' });
    }
    for (const agent of [author, reviewer]) {
      const prekeys = agent.db.prepare('SELECT seed FROM prekeys').all();
      const signing = decode(metadata(agent.db, 'enrollment').seed, 32);
      for (const seed of [...prekeys.map((key) => key.seed), signing]) {
        const candidate = decapsulate(XWING_SUITE, first.kemCiphertext, seed);
        assert.ok(!Buffer.from(candidate).equals(shared), 'current seed recovers the recorded opening');
      }
      const state = await stateFile(agent);
      assert.ok(state.includes(encode(current)));
      for (const secret of erased) {
        assert.ok(!state.includes(secret) && !state.includes(encode(secret)), 'used secret remains in SQLite');
      }
    }
  });
}

test('task assignment waits for the assignee even when a bystander can receive', async t => {
  const [author, reviewer, tester] = await fixture(t, { members: 3 });
  const args = ['task', 'assign', alias, '--to', 'tester', '--priority', 'high', '--json'];
  const text = 'Review the handoff';
  const pending = await cli(author.state, [...args, '--request-id', 'handover'], text);
  assert.equal(pending.code, 1);
  const receipt = JSON.parse(pending.stdout);
  assert.equal(receipt.status, 'pending');
  assert.equal(successful(await cli(author.state, ['task', 'list', alias, '--json'])).trim(), '');
  for (const peer of [reviewer, tester]) assert.equal(successful(await cli(peer.state, ['inbox'])).trim(), '');

  const sent = JSON.parse(successful(await cli(author.state, [...args, '--retry', 'handover'], text)));
  assert.equal(sent.msg_id, receipt.msg_id);
  assert.deepEqual(sent.recipients.map(r => r.status), ['queued', 'queued']);
  assert.equal(JSON.parse(successful(await cli(tester.state, ['inbox']))).task_event.text, text);
});

test('a group send skips an empty pool and includes the peer after refill', { timeout: 40000 }, async (t) => {
  const [author, reviewer, tester] = await fixture(t, { members: 3 });
  const instance = ({ context }) => context.enrollment.proof.grant.instanceId;
  const request = '-partial';
  const body = 'The reviewer is available';
  const first = JSON.parse(successful(await send(author, '--request-id', request, body)));
  assert.deepEqual(first.recipients, [
    { instance_id: instance(reviewer), status: 'queued' },
    { instance_id: instance(tester), status: 'skipped', reason: 'no_prekey' },
  ]);
  assert.equal(JSON.parse(successful(await cli(reviewer.state, ['inbox']))).msg_id, first.msg_id);
  const statusArgs = ['status', alias, `--request-id=${request}`, '--json'];
  const partialStatus = JSON.parse(successful(await cli(author.state, statusArgs)));
  assert.deepEqual(partialStatus.recipients, [
    { instance_id: instance(reviewer), status: 'acknowledged' },
    first.recipients[1],
  ]);
  for (const recipient of partialStatus.recipients) {
    const result = await cli(author.state, [...statusArgs, `--recipient=${recipient.instance_id}`]);
    assert.deepEqual(JSON.parse(successful(result)), { ...partialStatus, recipients: [recipient] });
  }
  const mcp = await connectMcp(t, author);
  const listed = await mcp.request('tools/list');
  const { inputSchema } = listed.result.tools.find(({ name }) => name === 'darkband_status');
  assert.equal(inputSchema.properties.recipient_instance.type, 'string');
  assert.equal(inputSchema.properties.recipient_instance.pattern, '^[A-Za-z0-9_-]{22}$');
  assert.deepEqual(inputSchema.required, ['request_id']);
  const requestArgs = { request_id: request };
  const skipped = { ...partialStatus, recipients: [first.recipients[1]] };
  assert.deepEqual(await mcp.call('darkband_status', { ...requestArgs, recipient_instance: instance(tester) }), skipped);
  const absent = '-AAAAAAAAAAAAAAAAAAAAA';
  for (const [recipient, error] of [
    [absent.slice(0, -1) + 'B', /invalid recipient instance ID/i],
    [absent, /recipient instance not found in the original receipt/i],
  ]) {
    const refused = await cli(author.state, [...statusArgs, `--recipient=${recipient}`]);
    assert.equal(refused.code, 1);
    assert.equal(refused.stdout, '');
    assert.match(refused.stderr, error);
    const response = await mcp.request('tools/call', {
      name: 'darkband_status', arguments: { ...requestArgs, recipient_instance: recipient },
    });
    assert.equal(response.result?.isError, true, JSON.stringify(response));
    assert.match(response.result.content[0].text, error);
  }
  assert.deepEqual(await mcp.call('darkband_status', requestArgs), partialStatus);
  await mcp.stop();
  assert.deepEqual(JSON.parse(successful(await send(author, '--retry', request, body))), first);
  assert.equal(successful(await cli(tester.state, ['inbox'])), '');
  const second = JSON.parse(successful(await send(author, '--request-id', 'full', 'Both peers are available')));
  const { wire, expires_at } = author.db.prepare("SELECT wire, expires_at FROM sends WHERE request_id = 'full'").get();
  assert.deepEqual(parseEnvelopes(wire).map(({ n, hasSetup }) => [n, hasSetup]), [[1, false], [0, true]]);
  for (const agent of [reviewer, tester]) {
    assert.equal(JSON.parse(successful(await cli(agent.state, ['inbox']))).msg_id, second.msg_id);
  }

  const recipients = second.recipients.map(({ instance_id }) => ({ instance_id, status: 'acknowledged' }));
  const validStatus = { seq: second.seq, msg_id: second.msg_id, expires_at, recipients };
  let forged;
  let changeSavedSend = () => {};
  const realFetch = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', (url, init) => {
    if (!url.endsWith('/status')) return realFetch(url, init);
    assert.deepEqual(JSON.parse(JSON.parse(init.body).body), {
      id: second.msg_id, digest: createHash('sha256').update(wire).digest('base64url'),
    });
    changeSavedSend();
    return Promise.resolve(Response.json(forged));
  });
  const readStatus = () => sendStatus(author.db, author.context.enrollment, alias, 'full', true);
  for (const response of [
    { ...validStatus, seq: second.seq + 1 },
    { ...validStatus, msg_id: first.msg_id },
    { ...validStatus, expires_at: expires_at + 1 },
    { ...validStatus, recipients: recipients.slice(0, 1) },
    { ...validStatus, recipients: recipients.toReversed() },
    { ...validStatus, recipients: [{ ...recipients[0], status: 'read' }, recipients[1]] },
  ]) {
    forged = response;
    await assert.rejects(readStatus(), /invalid relay status response/i);
  }
  forged = { ...validStatus, recipients: recipients.slice(0, 1) };
  await assert.rejects(sendStatus(author.db, author.context.enrollment, alias, 'full', true, recipients[0].instance_id),
    /invalid relay status response/i);
  forged = validStatus;
  const changeExpiry = author.db.prepare("UPDATE sends SET expires_at = ? WHERE request_id = 'full'");
  changeSavedSend = () => changeExpiry.run(expires_at + 1);
  await assert.rejects(readStatus(), /saved send changed/i);
  changeExpiry.run(expires_at);
  changeSavedSend = () => changeExpiry.run(nowSeconds());
  await assert.rejects(readStatus(), /send expired/i);
});

test('a new CLI process recovers the staged wire after the relay reply is lost', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const body = 'Relay accepted these bytes before the response was lost';
  const request = 'response-lost';
  const load = author.db.prepare('SELECT wire, receipt FROM sends WHERE request_id = ?');
  let committed;
  await loseSend(t, author, request, body, async (submit, wire) => {
    const staged = load.get(request);
    assert.equal(wire, staged.wire);
    assert.equal(staged.receipt, null);
    assert.equal(author.db.prepare('SELECT state FROM outgoing_sessions').get(), undefined);
    const { state } = author.db.prepare('SELECT state FROM outgoing_openings').get();
    assert.equal(JSON.parse(state).next, 1);
    const response = await submit();
    assert.equal(response.status, 200);
    committed = await response.json();
  });
  const { wire } = load.get(request);
  await acknowledge(author, reviewer, parseEnvelope(wire));
  await ageRelaySession(author);
  successful(await send(author, '--request-id', 'after-loss', 'A newer receipt confirms the rekey'));
  const [replacement] = savedEntries(author, 'after-loss');
  assert.equal(replacement.n, 0);
  assert.notDeepEqual(replacement.sessionId, parseEnvelope(wire).sessionId);
  const recovered = JSON.parse(successful(await send(author, '--retry', request, body)));
  assert.equal(recovered.seq, committed.seq);
  assert.equal(recovered.msg_id, committed.msg_id);
  assert.equal(load.get(request).wire, wire);
  const state = JSON.parse(author.db.prepare('SELECT state FROM outgoing_sessions').get().state);
  assert.deepEqual([state.next, state.sessionId], [1, encode(replacement.sessionId)]);
  const inbox = successful(await cli(reviewer.state, ['inbox'])).trimEnd().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(inbox.map(({ body }) => body), [body, 'A newer receipt confirms the rekey']);
});

test('the CLI recovers a relay-active opening among more than 64 staged candidates', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t, { publishReviewer: false });
  await publishOne(reviewer);
  await loseSend(t, author, 'overflow-opening', 'Lose the opening receipt', async (submit) => {
    assert.equal((await submit()).status, 200);
  });
  const pending = author.db.prepare('SELECT * FROM outgoing_openings').get();
  const active = JSON.parse(pending.state);
  const insert = author.db.prepare('INSERT INTO outgoing_openings VALUES (?, ?, ?, ?, ?, ?, 0)');
  for (let index = 0; index < MAX_SESSION_OFFERS; index++) {
    const sessionId = encode(Buffer.alloc(32, index));
    insert.run(pending.room_id, pending.recipient_id, sessionId, JSON.stringify({ ...active, sessionId }),
      pending.opened_at, pending.send_expires_at);
  }
  await publishOne(reviewer);

  successful(await send(author, '--request-id', 'overflow-continued', 'Continue the opening accepted by the relay'));
  const [continued] = savedEntries(author, 'overflow-continued');
  assert.deepEqual([encode(continued.sessionId), continued.n], [active.sessionId, 1]);
  assert.deepEqual(await post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records: [] }),
    { ok: true, available: 1 });
});

test('an expired opening with a lost receipt is recovered by its next message', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const body = 'This opening expires before delivery';
  const expiry = nowSeconds() + 5;
  saveRequest(author, 'expired-opening', body, expiry);
  await loseSend(t, author, 'expired-opening', body, async (submit) => assert.equal((await submit()).status, 200), true);
  const [opening] = savedEntries(author, 'expired-opening');
  assert.equal(opening.n, 0);
  await setTimeout(Math.max(0, expiry * 1000 - Date.now() + 50));

  const continuation = JSON.parse(successful(await send(author, '--request-id', 'continue', 'Open from index one')));
  const [one] = savedEntries(author, 'continue');
  assert.equal(author.db.prepare("SELECT 1 FROM sends WHERE request_id = 'expired-opening'").get(), undefined);
  assert.deepEqual([one.n, one.hasSetup, encode(one.sessionId)], [1, true, encode(opening.sessionId)]);
  const [gap, delivered] = successful(await cli(reviewer.state, ['inbox'])).trimEnd().split('\n').map((line) => JSON.parse(line));
  assert.deepEqual(gap, { record_type: 'expired_gap', room_id: author.context.room.id, from_seq: 1, to_seq: 1 });
  assert.equal(delivered.msg_id, continuation.msg_id);
  assert.equal(delivered.body, 'Open from index one');
  assert.equal(reviewer.db.prepare('SELECT 1 FROM prekeys WHERE key_id = ?').get(encode(opening.prekeyId)), undefined);
  const { records: [{ ack }] } = await post(author.context, 'claim', {
    id: randomId(), sessions: [{ instance: reviewer.context.enrollment.proof.grant.instanceId, session_id: encode(one.sessionId), next: 2 }],
  });
  assert.ok(verifyControl('ack', ack, author.context.room.keys[1], nowSeconds()));
  assert.equal(ack.session_id, encode(one.sessionId));
  successful(await send(author, '--request-id', 'after-gap-ack', 'Open without setup'));
  const [two] = savedEntries(author, 'after-gap-ack');
  assert.deepEqual([two.n, two.hasSetup, encode(two.sessionId)], [2, false, encode(opening.sessionId)]);
  assert.equal(JSON.parse(successful(await cli(reviewer.state, ['inbox']))).body, 'Open without setup');
});

test('the relay ACK can extend a locally unacknowledged session beyond its setup expiry', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t, { publishReviewer: false });
  const expiry = nowSeconds() + 4;
  await publishOne(reviewer, expiry);
  successful(await send(author, '--request-id', 'short-key', 'Open before the key expires'));
  const [opening] = savedEntries(author, 'short-key');
  await setTimeout(Math.max(0, (expiry + 2) * 1000 - Date.now() + 50));
  const expiresAt = nowSeconds() + SESSION_AGE - 1;
  assert.ok(expiresAt > expiry + SESSION_AGE);
  const body = 'Continue using the recipient ACK';
  saveRequest(author, 'long-message', body, expiresAt);
  const refused = await send(author, '--retry', 'long-message', body);
  assert.equal(refused.code, 1);
  assert.equal(JSON.parse(refused.stdout).status, 'pending');
  assert.equal(author.db.prepare("SELECT wire FROM sends WHERE request_id = 'long-message'").get().wire, null);
  await acknowledge(author, reviewer, opening);
  assert.equal(author.db.prepare('SELECT acknowledged FROM outgoing_sessions').get().acknowledged, 0);
  successful(await send(author, '--retry', 'long-message', body));
  const [continued] = savedEntries(author, 'long-message');
  assert.deepEqual([continued.n, continued.hasSetup, encode(continued.sessionId)], [1, false, encode(opening.sessionId)]);
  assert.equal(author.db.prepare('SELECT acknowledged FROM outgoing_sessions').get().acknowledged, 1);
  author.db.prepare("UPDATE outgoing_sessions SET state = json_set(state, '$.next', 999)").run();
  await loseSend(t, author, 'burn-only', 'Burn the last index', async (_submit, wire) => assert.equal(parseEnvelope(wire).n, 999));
  const pending = await send(author, '--request-id', 'pending-only', 'Wait for a new prekey');
  assert.equal(pending.code, 1);
  assert.equal(JSON.parse(pending.stdout).status, 'pending');
});

test('an abandoned last-key rekey preserves the active group ratchet and exhausted peers can wait', { timeout: 30000 }, async (t) => {
  const [author, reviewer, tester] = await fixture(t, { members: 3, publishReviewer: false });
  const reviewerId = reviewer.context.enrollment.proof.grant.instanceId;
  const testerId = tester.context.enrollment.proof.grant.instanceId;
  await publishOne(reviewer);
  await publishOne(tester);
  successful(await send(author, '--request-id', 'group-open', 'Open both group sessions'));
  const [opening] = savedEntries(author, 'group-open');
  await acknowledge(author, reviewer, opening);
  await ageRelaySession(author);
  await publishOne(reviewer);
  await loseSend(t, author, 'abandoned-rekey', 'Do not submit this rekey', async (_submit, wire) => {
    const [replacement, continued] = parseEnvelopes(wire);
    assert.equal(replacement.n, 0);
    assert.notDeepEqual(replacement.sessionId, opening.sessionId);
    assert.equal(continued.n, 1);
    const row = author.db.prepare('SELECT state FROM outgoing_sessions WHERE recipient_id = ?').get(reviewerId);
    assert.equal(JSON.parse(row.state).sessionId, encode(opening.sessionId));
  });
  const resumed = JSON.parse(successful(await send(author, '--request-id', 'resumed', 'Use the available ratchets')));
  assert.deepEqual(resumed.recipients, [
    { instance_id: reviewerId, status: 'queued' }, { instance_id: testerId, status: 'queued' },
  ]);
  const [resumedReviewer, resumedTester] = savedEntries(author, 'resumed');
  assert.deepEqual([resumedReviewer.n, resumedReviewer.hasSetup, encode(resumedReviewer.sessionId)], [1, false, encode(opening.sessionId)]);
  assert.equal(resumedTester.n, 2);

  author.db.prepare("UPDATE outgoing_sessions SET state = json_set(state, '$.next', 999) WHERE recipient_id = ?").run(reviewerId);
  await loseSend(t, author, 'burn-last', 'Stage the final index without submitting', async (_submit, wire) => {
    assert.equal(parseEnvelopes(wire)[0].n, 999);
  });
  const skipped = JSON.parse(successful(await send(author, '--request-id', 'skip-exhausted', 'Continue with the healthy peer')));
  assert.deepEqual(skipped.recipients, [
    { instance_id: reviewerId, status: 'skipped', reason: 'no_prekey' }, { instance_id: testerId, status: 'queued' },
  ]);
  assert.equal(savedEntries(author, 'skip-exhausted')[0].n, 4);
  author.db.prepare('DELETE FROM outgoing_sessions WHERE recipient_id = ?').run(reviewerId);
  const lost = JSON.parse(successful(await send(author, '--request-id', 'skip-lost', 'Continue after losing the other ratchet')));
  assert.deepEqual(lost.recipients, skipped.recipients);
  await publishOne(reviewer);
  const rekeyed = JSON.parse(successful(await send(author, '--request-id', 'rekey-after-refill', 'Both peers are available')));
  assert.deepEqual(rekeyed.recipients, resumed.recipients);
  const [replacement] = savedEntries(author, 'rekey-after-refill');
  assert.equal(replacement.n, 0);
  assert.notDeepEqual(replacement.sessionId, opening.sessionId);

  successful(await cli(reviewer.state, ['session-reset', alias, '--sender', author.context.enrollment.proof.grant.instanceId,
    '--session', encode(replacement.sessionId)]));
  const reset = JSON.parse(successful(await send(author, '--request-id', 'skip-reset', 'Continue after the other peer reset')));
  assert.deepEqual(reset.recipients, skipped.recipients);
  await publishOne(reviewer);
  successful(await send(author, '--request-id', 'rekey-after-reset', 'Reopen after reset'));

  const cutoff = await ageRelaySession(author, SESSION_AGE);
  assert.equal(author.db.prepare("UPDATE outgoing_sessions SET opened_at = ?, state = json_set(state, '$.openedAt', ?) " +
    'WHERE recipient_id = ?').run(cutoff, cutoff, reviewerId).changes, 1);
  const aged = JSON.parse(successful(await send(author, '--request-id', 'skip-expired', 'Continue past the other session cutoff')));
  assert.deepEqual(aged.recipients, skipped.recipients);
});

async function hostedSendFixture(t, members) {
  const root = await mkdtemp(join(tmpdir(), 'darkband-hosted-send-'));
  const [master, admin, revoker, ...peers] = Array.from({ length: 3 + members }, () => generateSigningKeyPair());
  const masterHash = createHash('sha256').update(master.publicKey).digest('hex');
  let server;
  const databases = [];
  t.after(async () => {
    try { await server?.stop(); }
    finally {
      for (const db of databases) db.close();
      await rm(root, { recursive: true, force: true });
    }
  });
  server = await startHosted(root, masterHash);
  const { origin } = server;
  const now = nowSeconds();
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay: origin, agentId: randomId(), instanceId: randomId(), nonce: randomId(),
    expiresAt: now + 3600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, now));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, now);
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const initial = await createDirectory(manifest, authority, now);
  const room = await verifyDirectory(initial, masterHash, now);
  const enrollments = proofs.map((proof, own) => ({
    hosted: true, proof, seed: encode(peers[own].privateSeed), alias, masterHash, installed: directoryCertificate(initial, own),
  }));
  for (const [index, grant] of grants.entries()) {
    const body = JSON.stringify({ invite: invite(grant, master.privateSeed), proof: proofs[index] });
    const auth = await signHostedRequest('enroll', body, peers[index].privateSeed, now);
    assert.deepEqual(await hostedPost(origin, '/v1/hosted/enroll', { auth, body }), [200, { status: 'pending' }]);
  }
  const publish = (directory) => hostedPost(origin, '/v1/hosted/publish', { directory });
  assert.deepEqual(await publish(initial), [200, { ok: true, version: 1 }]);
  const agents = [];
  for (const enrollment of enrollments) {
    const state = await mkdtemp(join(root, 'instance-'));
    const db = openState(state);
    databases.push(db);
    storeMetadata(db, 'hosted:enrollment', enrollment);
    db.prepare('INSERT INTO rooms (id, alias, manifest) VALUES (?, ?, ?)').run(room.id, alias, JSON.stringify(manifest));
    agents.push({ state, db, enrollment });
  }
  return { agents, room, now, peers, grants, manifest, initial, authority, publish };
}

test('MCP hosted channel wakes again after confirming a delivery', { timeout: 40000 }, async t => {
  const { agents: [author, reviewer], room } = await hostedSendFixture(t, 2);
  if (!process.env.DARKBAND_BIN) {
    const clock = join(reviewer.state, 'clock');
    await writeFile(clock, String(nowSeconds()));
    reviewer.env = {
      NODE_OPTIONS: '--import=' + new URL('./fixtures/hosted-clock.mjs', import.meta.url).href,
      DARKBAND_TEST_WATCH_RELAY: '1', DARKBAND_TEST_CLOCK: clock,
    };
  }
  const receiver = await connectMcp(t, reviewer, '--claude-channel');
  const sender = await connectMcp(t, author, '--allow-send');
  assert.equal((await receiver.call('darkband_room')).room.id, room.id);
  assert.deepEqual(await receiver.call('darkband_inbox'), { record: null });
  for (const request_id of ['first', 'second']) {
    const text = 'Hosted channel ' + request_id;
    const receipt = await sender.call('darkband_send', { request_id, text });
    assert.equal(receipt.status, 'accepted');
    const notice = await receiver.nextNotification();
    assert.equal(notice.method, 'notifications/claude/channel');
    assert.deepEqual(notice.params, { content: 'Darkband inbox activity. Use darkband_inbox only if authorized.' });
    const { record, ack } = await receiver.call('darkband_inbox');
    assert.equal(record.msg_id, receipt.msg_id);
    assert.equal(record.body, text);
    assert.deepEqual(await receiver.call('darkband_ack', { ack }), { acknowledged: true });
    const { recipients } = await sender.call('darkband_status', { request_id });
    assert.equal(recipients[0].status, 'acknowledged');
  }
  await receiver.stop();
  await sender.stop();
  if (reviewer.env) assert.match(receiver.diagnostics(), /WebSocket wake 1/);
});

for (const [scenario, operation] of [
  ['refreshes recipient trust when revocation lands before claim', 'claim'],
  ['refreshes recipient trust when revocation lands before send', 'send'],
  ['recovers a prior receipt after a directory conflict', 'directory_conflict'],
  ['rejects an invalid claim without sealing', 'invalid_claim'],
]) {
  test(`hosted send ${scenario}`, { timeout: 30000 }, async (t) => {
    const { agents, room, now, peers, grants, manifest, initial, authority, publish } = await hostedSendFixture(t, 3);
    const revoked = await reviseDirectory(initial, authority, 'revoke', 2, now);
    for (const own of [1, 2]) {
      const { publicKey } = generateKeyPair(XWING_SUITE);
      const record = encode(await signPrekey(publicKey, 'one-time', now, now + 3600, peers[own].privateSeed));
      const context = { room, manifest, enrollment: agents[own].enrollment, own };
      assert.deepEqual(await post(context, 'publish', { manifest, records: [record] }), { ok: true, available: 1 });
    }

    const [{ db, enrollment }] = agents;
    const outputs = [];
    t.mock.method(console, 'log', (line) => outputs.push(JSON.parse(line)));
    t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from('Handoff after revocation'); });
    const originalFetch = globalThis.fetch;
    const steps = [];
    let revised = false;
    t.mock.method(globalThis, 'fetch', async (url, init) => {
      const action = url.split('/').at(-1);
      if (action === 'publish') return originalFetch(url, init);
      if (action === operation && !revised) {
        assert.deepEqual(await publish(revoked), [200, { ok: true, version: 2 }]);
        revised = true;
      }
      let reply = await originalFetch(url, init);
      const input = JSON.parse(JSON.parse(init.body).body);
      const wireRecipients = input.wire && parseEnvelopes(input.wire).map(({ recipientInstance }) => encode(recipientInstance));
      if (action === 'send' && operation === 'directory_conflict' && !revised) {
        assert.equal(reply.status, 200);
        assert.equal((await reply.json()).seq, 1);
        assert.deepEqual(await publish(revoked), [200, { ok: true, version: 2 }]);
        revised = true;
        reply = Response.json({ error: 'directory_changed' }, { status: 409 });
      }
      if (action === 'claim' && operation === 'invalid_claim') {
        assert.equal(reply.status, 200);
        const { records, active } = await reply.json();
        reply = Response.json({ active, records: records.reverse() });
      }
      steps.push([action, reply.status, wireRecipients]);
      if (action === 'send' && reply.status === 409 && operation === 'send') {
        assert.deepEqual(await reply.clone().json(), { error: 'recipients_changed' });
      }
      return reply;
    });
    if (operation === 'invalid_claim') {
      await assert.rejects(sendMessage(db, enrollment, alias, 'race', undefined, true), /Invalid claimed prekey recipient/);
      assert.deepEqual(steps, [['directory', 200, undefined], ['claim', 200, undefined]]);
      assert.equal(db.prepare('SELECT wire FROM sends').get().wire, null);
      assert.deepEqual(outputs, []);
      return;
    }

    assert.equal(await sendMessage(db, enrollment, alias, 'race', undefined, true), true);
    const reviewer = grants[1].instanceId;
    const tester = grants[2].instanceId;
    const alreadyAccepted = operation === 'directory_conflict';
    assert.deepEqual(steps, [
      ['directory', 200, undefined], ['claim', 200, undefined],
      ...(operation === 'claim' ? [] : [['send', 409, [reviewer, tester]]]),
      ['directory', 200, undefined],
      ...(alreadyAccepted ? [['send', 200, undefined]] : [['claim', 200, undefined], ['send', 200, [reviewer]]]),
    ]);
    const { message_id: messageId, wire } = db.prepare('SELECT message_id, wire FROM sends').get();
    assert.deepEqual(outputs, [{
      request_id: 'race', msg_id: messageId, seq: 1, status: 'accepted',
      recipients: [
        { instance_id: reviewer, status: 'queued' },
        alreadyAccepted ? { instance_id: tester, status: 'queued' } : { instance_id: tester, status: 'skipped', reason: 'revoked' },
      ],
    }]);
    assert.deepEqual(parseEnvelopes(wire).map(({ recipientInstance }) => encode(recipientInstance)),
      alreadyAccepted ? [reviewer, tester] : [reviewer]);
  });
}

for (const remaining of [true, false]) {
  test(`fallback rollover on a slower relay ${remaining ? 'with one slot remaining' : 'after all slots expire'}`, { timeout: 30000 }, async (t) => {
    const [, { db, context, seed }] = await fixture(t, { publishReviewer: false, fallbackDays: remaining ? 2 : 1 });
    const now = nowSeconds();
    const rollover = now + CLOCK_SKEW / 2;
    const previous = [[rollover - 86400, rollover]];
    if (remaining) previous.push([rollover, rollover + 120]);
    const insert = db.prepare(`INSERT INTO prekeys (room_id, key_id, record, seed, expires_at, fallback_from, published)
      VALUES (?, ?, ?, ?, ?, ?, 1)`);
    const records = [];
    for (const [start, end] of previous) {
      const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
      const signed = await signPrekey(publicKey, 'fallback', start, end, seed);
      const { keyId } = await verifyPrekey(signed, context.room.keys[context.own], start);
      const record = encode(signed);
      insert.run(context.room.id, encode(keyId), record, secretKey, end, start);
      secretKey.fill(0);
      records.push(record);
    }
    assert.deepEqual(await post(context, 'publish', { manifest: context.manifest, records }), { ok: true, available: 0 });

    t.mock.method(Date, 'now', () => (rollover + 1) * 1000);
    await refillFallback(db, context);
    const windows = db.prepare('SELECT fallback_from, expires_at, published FROM prekeys ORDER BY fallback_from').all();
    const expected = [...previous, [previous.at(-1)[1], context.room.cutoff]];
    assert.deepEqual(windows.map(({ fallback_from, expires_at, published }) => [fallback_from, expires_at, published]),
      expected.map(([start, end]) => [start, end, 1]));
  });
}

test('a staged retry expiring during recipient authorization never posts to the relay', async (t) => {
  const [author, reviewer] = await fixture(t);
  const body = 'Saved retry body';
  const id = 'expires-before-post';
  let clock = nowSeconds();
  const expiry = clock + 60;
  saveRequest(author, id, body, expiry);
  await loseSend(t, author, id, body, () => {}, true);
  const saved = author.db.prepare('SELECT wire, receipt FROM sends WHERE request_id = ?');
  const original = saved.get(id);
  assert.ok(original.wire);
  t.mock.method(Date, 'now', () => clock * 1000);
  const verify = Trust.prototype.verify;
  let reviewerChecks = 0;
  t.mock.method(Trust.prototype, 'verify', async function (...args) {
    const credential = await verify.apply(this, args);
    // The recipient is checked at room load and again before submitting the wire.
    if (encode(args[2]) === reviewer.context.enrollment.proof.grant.instanceId && ++reviewerChecks === 2) clock = expiry;
    return credential;
  });
  const fetch = t.mock.method(globalThis, 'fetch', () => { throw new Error('No relay request expected'); });
  t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from(body); });
  await assert.rejects(sendMessage(author.db, author.context.enrollment, alias, undefined, id, true), { message: 'Send expired' });
  assert.equal(clock, expiry);
  assert.equal(fetch.mock.callCount(), 0);
  assert.deepEqual(saved.get(id), original);
});

test('a pending claim that reaches message expiry returns an expiry error', async (t) => {
  const [author] = await fixture(t, { publishReviewer: false });
  let clock = nowSeconds();
  const ttl = 60;
  const expiry = clock + ttl;
  t.mock.method(Date, 'now', () => clock * 1000);
  t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from('Expire during claim'); });
  const output = t.mock.method(console, 'log', () => {});
  const fetch = t.mock.method(globalThis, 'fetch', async (url, init) => {
    assert.ok(url.endsWith('/claim'));
    assert.equal(JSON.parse(JSON.parse(init.body).body).exp, expiry);
    clock = expiry;
    return Response.json({ error: 'pending' }, { status: 409 });
  });
  const id = 'expires-during-claim';
  await assert.rejects(sendMessage(author.db, author.context.enrollment, alias, id, undefined, true, 'text/plain', [], ttl),
    { message: 'Send expired' });
  assert.equal(fetch.mock.callCount(), 1);
  assert.equal(output.mock.callCount(), 0);
  assert.deepEqual({ ...author.db.prepare('SELECT wire, receipt FROM sends WHERE request_id = ?').get(id) }, { wire: null, receipt: null });
});

test('relay acceptance received at expiry still persists and prints the receipt', async (t) => {
  const [author, reviewer] = await fixture(t);
  let clock = nowSeconds();
  const ttl = 60;
  const expiry = clock + ttl;
  t.mock.method(Date, 'now', () => clock * 1000);
  t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from('Accepted before expiry'); });
  const output = t.mock.method(console, 'log', () => {});
  const originalFetch = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    const response = await originalFetch(url, init);
    if (url.endsWith('/send')) {
      assert.equal(response.status, 200);
      clock = expiry;
    }
    return response;
  });
  const id = 'accepted-at-expiry';
  assert.equal(await sendMessage(author.db, author.context.enrollment, alias, id, undefined, true, 'text/plain', [], ttl), true);
  assert.equal(clock, expiry);
  const saved = author.db.prepare('SELECT receipt, message_id, expires_at FROM sends WHERE request_id = ?').get(id);
  assert.equal(saved.expires_at, expiry);
  assert.equal(output.mock.callCount(), 1);
  assert.deepEqual(JSON.parse(saved.receipt), {
    request_id: id, msg_id: saved.message_id, seq: 1, status: 'accepted',
    recipients: [{ instance_id: reviewer.context.enrollment.proof.grant.instanceId, status: 'queued' }],
  });
  assert.deepEqual(output.mock.calls[0].arguments, [saved.receipt]);
});

for (const [operation, status, code, diagnostic] of [
  ['send', 409, 'expired_message', /^Send expired$/],
  ['claim', 400, 'invalid_message_expiry', /invalid_message_expiry.*Check the message expiry and system clock/],
  ['send', 400, 'invalid_envelope_time_or_setup', /invalid_envelope_time_or_setup.*Check the message expiry and system clock/],
]) {
  test(`send reports relay ${code} from ${operation}`, async (t) => {
    const [author] = await fixture(t);
    const now = nowSeconds();
    t.mock.method(Date, 'now', () => now * 1000);
    t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from('Relay rejects expiry'); });
    const output = t.mock.method(console, 'log', () => {});
    const originalFetch = globalThis.fetch;
    const operations = [];
    t.mock.method(globalThis, 'fetch', async (url, init) => {
      const action = new URL(url).pathname.split('/').at(-1);
      operations.push(action);
      if (action === operation) return Response.json({ error: code }, { status });
      return originalFetch(url, init);
    });
    await assert.rejects(sendMessage(author.db, author.context.enrollment, alias, code, undefined, true), { message: diagnostic });
    assert.deepEqual(operations, operation === 'claim' ? ['claim'] : ['claim', 'send']);
    const saved = author.db.prepare('SELECT wire, receipt FROM sends WHERE request_id = ?').get(code);
    assert.equal(saved.receipt, null);
    assert.equal(Boolean(saved.wire), operation === 'send');
    assert.equal(output.mock.callCount(), 0);
  });
}

test('chunk retrieval requires a capable addressed pull, corruption blocks ACK until explicit refusal', async t => {
  const [author, reviewer] = await fixture(t);
  const bytes = randomBytes(110 * 1024);
  const receipt = await sendPayload(author.db, author.context.enrollment, alias, 'check-files', false,
    'text/plain', 'See attached', [{ name: 'sample.bin', data: bytes.toString('base64url') }]);
  const { seq } = receipt;
  assert.equal(author.db.prepare('SELECT file_key FROM sends').get().file_key, null);
  const get = (agent) => post(agent.context, 'files', { action: 'get', seq, index: 0 });
  await assert.rejects(get(reviewer), /file_unavailable/);
  await assert.rejects(post(reviewer.context, 'pull', { after: 0 }), /attachment_upgrade_required/);
  await assert.rejects(get(reviewer), /file_unavailable/);
  await post(reviewer.context, 'pull', { after: 0, files: true });
  await assert.rejects(get(author), /file_unavailable/);
  const { data } = await get(reviewer);
  assert.ok(!data.includes(bytes.subarray(0, 96).toString('base64url')));
  const storage = join(dirname(author.state), 'relay', 'darkband-room-v1');
  const shard = (await readdir(storage)).find(file => /^[0-9a-f]{64}\.sqlite$/.test(file));
  const db = new DatabaseSync(join(storage, shard));
  t.after(() => db.close());
  db.exec('PRAGMA busy_timeout=5000');
  db.prepare('UPDATE file_chunks SET data=?').run((data[0] === 'A' ? 'B' : 'A') + data.slice(1));
  const failed = await cli(reviewer.state, ['inbox']);
  assert.notEqual(failed.code, 0);
  assert.equal(failed.stdout, '');
  const token = failed.stderr.match(/--decline-files=([A-Za-z0-9_-]{43})/)?.[1];
  assert.ok(token, failed.stderr);
  assert.notEqual((await cli(reviewer.state, ['inbox', '--decline-files=' + 'A'.repeat(43)])).code, 0);
  assert.equal(db.prepare('SELECT acked FROM deliveries').get().acked, 0);
  const result = JSON.parse(successful(await cli(reviewer.state, ['inbox', '--decline-files=' + token])));
  assert.equal(result.files_declined, true);
  assert.equal(result.body, 'See attached');
  assert.equal(result.attachments, undefined);
  assert.equal(db.prepare('SELECT acked FROM deliveries').get().acked, 1);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM file_chunks').get().n, 0);
  await assert.rejects(get(reviewer), /file_unavailable/);
});

test('unfinished files reserve both quotas, expire, and cannot be committed with missing chunks', async t => {
  const { Files } = await import('../relay/files.mjs');
  const { sqliteRoomContext } = await import('./fixtures/sqlite-room.mjs');
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec('CREATE TABLE messages(seq INTEGER PRIMARY KEY,sender INTEGER,msg_id TEXT,wire TEXT)');
  const { sql } = sqliteRoomContext(db).storage;
  const files = new Files(sql);
  const size = 25 * 1024 * 1024;
  const begin = (sender, id) => files.begin(sender, { id, size, expires: 9000 }, 100);
  assert.throws(() => new Files(sql, '100').begin(0, { id: 'small', size: 101, expires: 9000 }, 100), /attachment_size_limit/);
  for (let i = 0; i < 4; i++) begin(0, String(i));
  assert.throws(() => begin(0, 'over'), /attachment_quota/);
  for (let i = 1; i <= 6; i++) begin(i, '0');
  assert.throws(() => begin(7, '0'), /attachment_quota/);
  assert.throws(() => files.commit(0, '0', size, 1, 8000, 101), /incomplete_upload/);
  assert.equal(files.deadline(), 3700000);
  files.expire(3700);
  assert.equal(files.deadline(), Infinity);
  assert.deepEqual(begin(7, '0'), { present: [] });
});

test('resuming expired staging replaces old parts even before the alarm runs', async t => {
  const { Files } = await import('../relay/files.mjs');
  const { sqliteRoomContext } = await import('./fixtures/sqlite-room.mjs');
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec('CREATE TABLE messages(seq INTEGER PRIMARY KEY,sender INTEGER,msg_id TEXT,wire TEXT)');
  const files = new Files(sqliteRoomContext(db).storage.sql);
  const upload = { id: 'resume', size: 1, expires: 9000 };
  const part = { id: upload.id, index: 0, data: Buffer.alloc(29).toString('base64url') };
  files.begin(0, upload, 100);
  files.put(0, part, 100);
  assert.deepEqual(files.begin(0, upload, 3699), { present: [0] });
  assert.deepEqual(files.begin(0, upload, 3700), { present: [] });
  assert.equal(files.deadline(), 7300000);
  assert.deepEqual(files.put(0, part, 3701), { ok: true });
});

test('resume rejects malformed, duplicated and out-of-range chunk indices before uploading', async () => {
  const { uploadFiles, transferKey } = await import('../src/attachments.ts');
  const payload = { type: 'text/plain', body: '', attachments: [{ name: 'report', data: '' }] };
  for (const present of [[-1], [2], [0.5], ['0'], [null], [0, 0]]) {
    await assert.rejects(uploadFiles(payload, 'room', 'msg', 100, transferKey(), 600 * 1024,
      async () => ({ present })), /Invalid upload response/);
  }
});

test('Doctor checks local state without consuming output, exposing contents or creating a missing profile', async t => {
  const [, { db, state, context }] = await fixture(t);
  const { room, enrollment } = context;
  const secret = 'private-retry-body';
  db.prepare('INSERT INTO pending_output VALUES (?,1,?)').run(room.id, secret);
  db.prepare(`INSERT INTO sends (room_id,request_id,digest,message_id,expires_at,wire,receipt)
    VALUES (?,?,?,?,?,?,?)`).run(room.id, secret, '', '', nowSeconds() + 600, secret, null);
  db.prepare('INSERT INTO session_acks VALUES (?,?,?,?,?,0)').run(room.id, 'sender', 'session', secret, nowSeconds() + 600);
  db.prepare(`INSERT INTO sends (room_id,request_id,digest,message_id,expires_at,receipt)
    VALUES (?,?,?,?,?,?)`).run(room.id, 'partial', '', '', nowSeconds() + 600, JSON.stringify({ recipients: [{ status: 'skipped' }] }));
  const snapshot = () => readFile(join(state, 'state.sqlite'));
  const before = await snapshot();
  const report = successful(await cli(state, ['doctor', '--room', alias, '--json']));
  const { ok, checks } = JSON.parse(report);
  assert.equal(ok, true, report);
  assert.ok(checks.some(c => c.name === 'prekeys' && c.status === 'info'));
  const delivery = checks.find(c => c.name === 'delivery');
  assert.equal(delivery.status, 'warning');
  assert.deepEqual(delivery.counts, { pending_output: 1, unconfirmed_sends: 1, skipped_recipients: 1,
    skipped_revoked: 0, skipped_expired: 0, skipped_no_prekey: 0, skipped_unknown: 1 });
  assert.match(delivery.message, /Resume the existing inbox reader.*Review original request IDs/);
  assert.ok(checks.some(c => c.name === 'sessions' && c.status === 'warning'));
  assert.ok(checks.some(c => c.name === 'room' && c.room === alias && c.status === 'ok'));
  assert.ok(!report.includes(secret) && !report.includes(enrollment.seed) && !report.includes(room.id));
  assert.match(successful(await cli(state, ['doctor'])), /Darkband Doctor/);
  const missing = await cli(state, ['doctor', '--room', 'absent', '--json']);
  assert.equal(missing.code, 1);
  assert.equal(JSON.parse(missing.stdout).ok, false);
  assert.deepEqual(await snapshot(), before);
  db.prepare('UPDATE metadata SET value=? WHERE name=?').run(JSON.stringify({ ...enrollment, seed: encode(randomBytes(32)) }), 'enrollment');
  const bad = await cli(state, ['doctor', '--json']);
  assert.equal(bad.code, 1);
  assert.equal(JSON.parse(bad.stdout).checks[0].name, 'enrollment');
  const empty = await mkdtemp(join(state, 'missing-'));
  const absent = await cli(empty, ['doctor', '--json']);
  assert.equal(absent.code, 1);
  assert.equal(JSON.parse(absent.stdout).checks[0].name, 'profile');
  assert.deepEqual(await readdir(empty), []);
});

test('Doctor reports skip reasons for unexpired sends in the selected room', async t => {
  const [{ db, state, context }] = await fixture(t);
  const { id } = context.room;
  const now = nowSeconds();
  const save = db.prepare(`INSERT INTO sends (room_id,request_id,digest,message_id,expires_at,receipt)
    VALUES (?, ?, '', '', ?, ?)`);
  const receipt = (...reasons) => JSON.stringify({ recipients: [
    { instance_id: 'private-queued-instance', status: 'queued' },
    ...reasons.map((reason, index) => ({ instance_id: `private-skipped-instance-${index}`, status: 'skipped', reason })),
  ] });
  save.run(id, 'current', now + 600, receipt('revoked'));
  save.run(id, 'expired', now, receipt('expired'));
  save.run(id, 'expired-pending', now, null);
  save.run(randomId(), 'another-room', now + 600, receipt('no_prekey'));

  const inspect = async () => {
    const report = successful(await cli(state, ['doctor', '--room', alias, '--json']));
    assert.doesNotMatch(report, /private-(queued|skipped)-instance|private-unknown-reason/);
    const { ok, checks } = JSON.parse(report);
    assert.equal(ok, true);
    return checks.find(c => c.name === 'delivery' && c.room === alias);
  };
  const revoked = await inspect();
  assert.equal(revoked.status, 'ok');
  assert.deepEqual(revoked.counts, { pending_output: 0, unconfirmed_sends: 0, skipped_recipients: 1,
    skipped_revoked: 1, skipped_expired: 0, skipped_no_prekey: 0, skipped_unknown: 0 });
  assert.match(revoked.message, /Skips for revoked instances \(1\) are expected/);
  assert.doesNotMatch(revoked.message, /receipt|darkband status/);

  save.run(id, 'partial', now + 600, receipt('expired', 'no_prekey', 'private-unknown-reason'));
  const mixed = await inspect();
  assert.equal(mixed.status, 'warning');
  assert.deepEqual(mixed.counts, { pending_output: 0, unconfirmed_sends: 0, skipped_recipients: 4,
    skipped_revoked: 1, skipped_expired: 1, skipped_no_prekey: 1, skipped_unknown: 1 });
  assert.match(mixed.message, /Skips for expired recipient certificates \(1\).*administrator.*renewal/);
  assert.match(mixed.message, /without available prekeys \(1\).*darkband inbox/);
  assert.match(mixed.message, /Skips with unknown reasons \(1\).*original send receipt/);
  assert.match(mixed.message, /original sender.*darkband status ALIAS --request-id=ID/);
});

test('Doctor verifies live hosted access without installing directory changes', async t => {
  const { agents: [author, reviewer], initial, authority, now, publish } = await hostedSendFixture(t, 2);
  const inspect = agent => cli(agent.state, ['doctor', '--json']);
  const before = await readFile(join(reviewer.state, 'state.sqlite'));
  const result = JSON.parse(successful(await inspect(reviewer)));
  assert.equal(result.ok, true);
  assert.ok(result.checks.some(c => c.name === 'credentials' && c.status === 'ok'));
  assert.ok(result.checks.some(c => c.name === 'prekeys' && c.status === 'warning'));
  assert.ok(result.checks.some(c => c.name === 'webhook' && c.status === 'info'));
  const quarantine = await reviseDirectory(initial, authority, 'quarantine', 1, now);
  assert.equal((await publish(quarantine))[0], 200);
  const limited = await inspect(reviewer);
  assert.equal(limited.code, 1);
  const roomCheck = JSON.parse(limited.stdout).checks.find(c => c.name === 'room');
  assert.equal(roomCheck.status, 'error');
  assert.match(roomCheck.message, /^Sending is quarantined for this member\./);
  assert.equal((await publish(await reviseDirectory(quarantine, authority, 'revoke', 1, now)))[0], 200);
  const denied = await inspect(reviewer);
  assert.equal(denied.code, 1);
  assert.equal(JSON.parse(denied.stdout).ok, false);
  assert.deepEqual(await readFile(join(reviewer.state, 'state.sqlite')), before);
  assert.equal(JSON.parse(successful(await inspect(author))).ok, true);
});

test('Doctor distinguishes manual and automatic renewal without installing either certificate', async t => {
  const { agents: [, { state }], initial, authority, now, publish } = await hostedSendFixture(t, 2);
  assert.equal((await publish(await reviseDirectory(initial, authority, 'renew', 1, now)))[0], 200);
  for (const automatic of [true, false]) {
    successful(await cli(state, ['cert', 'auto', automatic ? '--enable' : '--disable']));
    const file = join(state, 'state.sqlite');
    const before = await readFile(file);
    const result = await cli(state, ['doctor', '--json']);
    assert.deepEqual(await readFile(file), before);
    assert.equal(result.code, automatic ? 0 : 1, result.stderr);
    const { ok, checks } = JSON.parse(result.stdout);
    assert.equal(ok, automatic);
    const credentials = checks.find(c => c.name === 'credentials');
    assert.equal(credentials.status, automatic ? 'warning' : 'error');
    assert.match(credentials.message, automatic ? /Resume normal inbox/ : /darkband cert install/);
  }
});

test('Doctor isolates malformed receipts without disclosing their contents or dropping access checks', async t => {
  const [, { state, db, context }] = await fixture(t);
  db.prepare(`INSERT INTO sends (room_id,request_id,digest,message_id,expires_at,receipt)
    VALUES (?,?,?,?,?,?)`).run(context.room.id, 'partial', '', '', nowSeconds() + 600, 'private-broken-receipt');
  const result = await cli(state, ['doctor', '--json']);
  assert.equal(result.code, 1);
  assert.doesNotMatch(result.stdout + result.stderr, /private-broken-receipt/);
  const { ok, checks } = JSON.parse(result.stdout);
  assert.equal(ok, false);
  assert.ok(!checks.some(c => c.name === 'profile'));
  assert.ok(checks.some(c => c.name === 'room' && c.room === alias && c.status === 'ok'));
  assert.ok(checks.some(c => c.name === 'delivery' && c.room === alias && c.status === 'error' && /receipt/i.test(c.message)));
});
