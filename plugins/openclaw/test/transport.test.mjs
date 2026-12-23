import assert from 'node:assert/strict';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { connectDarkband } from '../transport.mjs';

const NOTICE = 'Darkband inbox activity. Use darkband_inbox only if authorized.';

async function fakeServer(t, room = 'test') {
  const stateDir = await mkdtemp(join(tmpdir(), 'darkband-mcp-'));
  const binary = join(stateDir, 'darkband test; executable');
  t.after(() => rm(stateDir, { recursive: true, force: true }));
  await writeFile(binary, `#!${process.execPath}
import { appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const args = process.argv.slice(2);
const room = args[4];
const frame = value => JSON.stringify({ jsonrpc: '2.0', ...value }) + '\\n';
const write = value => process.stdout.write(frame(value));
const notice = (params = { content: ${JSON.stringify(NOTICE)} }) => ({ method: 'notifications/claude/channel', params });
const tool = value => ({ content: [{ type: 'text', text: JSON.stringify(value) }] });
let roomID;
let ready = false;

if (room === 'stubborn') {
  process.on('SIGTERM', () => {});
  setInterval(() => {}, 1000);
}

createInterface({ input: process.stdin }).on('line', line => {
  const { id, method, params } = JSON.parse(line);
  const reply = result => write({ id, result });
  switch (method) {
    case 'initialize':
      return reply({ protocolVersion: params.protocolVersion, serverInfo: { name: 'darkband' },
        capabilities: { tools: {}, experimental: room === 'missing-channel' ? {} : { 'claude/channel': {} } } });
    case 'notifications/initialized':
      ready = true;
      if (room === 'test') process.stdout.write(frame(notice()) + frame(notice()));
      return;
    case 'tools/list': {
      if (!ready) process.exit(1);
      const names = ['darkband_room', 'darkband_inbox', 'darkband_ack', 'darkband_status'];
      if (args.includes('--allow-send') || room === 'unexpected-send') names.push('darkband_send');
      return reply({ tools: names.map(name => ({ name })) });
    }
    case 'tools/call':
      if (room === 'eof') process.exit(0);
      if (room === 'malformed') return reply({ content: [{ type: 'text', text: 'private malformed JSON' }] });
      if (room === 'oversized') return process.stdout.write('x'.repeat(36 * 1024 * 1024 + 1));
      switch (params.name) {
        case 'darkband_room':
          roomID = id;
          return;
        case 'darkband_status': {
          if (room === 'timeout') return;
          reply(tool({ status: params.arguments.request_id }));
          const result = frame({ id: roomID, result: tool({ args, env: Object.keys(process.env).sort(), text: '📬' }) });
          const bytes = Buffer.from(result);
          const split = bytes.indexOf(Buffer.from('📬')) + 1;
          process.stdout.write(bytes.subarray(0, split));
          return setTimeout(() => process.stdout.write(bytes.subarray(split)), 10);
        }
        case 'darkband_inbox':
          write(notice({ content: ${JSON.stringify(NOTICE)}, metadata: { private: true } }));
          write(notice({ content: 'Untrusted content' }));
          write({ method: 'notifications/message', params: { content: ${JSON.stringify(NOTICE)} } });
          return reply(tool({ record: null }));
        case 'darkband_ack':
          write(notice());
          return reply({ isError: true, content: [{ type: 'text', text: 'private error text' }] });
        case 'darkband_send':
          if (room === 'files') return reply(tool({ attachment: params.arguments.attachments[0], args }));
          appendFileSync(join(args[2], 'sends'), 'sent\\n');
          return write(notice());
      }
  }
});
`, { mode: 0o700 });
  return { binary, stateDir, room };
}

test('checks capabilities, correlates reordered replies, and coalesces fixed notices', { timeout: 5000 }, async t => {
  const config = await fakeServer(t);
  const client = await connectDarkband(config);
  t.after(() => client.close());
  const room = client.call('darkband_room');
  assert.deepEqual(await client.call('darkband_status', { request_id: 'pending' }), { status: 'pending' });
  const { env, ...result } = await room;
  assert.deepEqual(result, {
    args: ['mcp', '--state-dir', config.stateDir, '--room', 'test', '--claude-channel'],
    text: '📬',
  });
  // macOS can inject its own locale variable into a process with a stripped environment.
  assert.deepEqual(env.filter(name => process.platform !== 'darwin' || name !== '__CF_USER_TEXT_ENCODING'),
    ['HOME', 'PATH', 'TMPDIR'].filter(name => process.env[name] !== undefined));
  assert.equal(await client.wait(), undefined);

  let woke = false;
  const wake = client.wait().then(() => { woke = true; });
  assert.deepEqual(await client.call('darkband_inbox'), { record: null });
  assert.equal(woke, false);
  await assert.rejects(client.call('darkband_ack', { ack: 'dummy' }), { message: 'Darkband MCP tool failed' });
  await wake;
  await assert.rejects(client.call('darkband_send'), /Invalid Darkband MCP tool/);
});

test('rejects missing channel and unexpected send capability', { timeout: 5000 }, async t => {
  for (const [room, reason] of [
    ['missing-channel', /Incompatible Darkband MCP server/],
    ['unexpected-send', /Unexpected Darkband MCP tools/],
  ]) {
    await assert.rejects(connectDarkband(await fakeServer(t, room)), reason);
  }
});

test('validates absolute paths and reports spawn failures without paths', { timeout: 5000 }, async t => {
  const config = await fakeServer(t);
  await assert.rejects(connectDarkband({ ...config, binary: './darkband' }), /Invalid Darkband MCP configuration/);
  await assert.rejects(connectDarkband({ ...config, stateDir: './state' }), /Invalid Darkband MCP configuration/);
  await assert.rejects(connectDarkband({ ...config, binary: join(config.stateDir, 'missing executable') }),
    { message: 'Darkband MCP process failed' });
});

test('starts with the requested flags and carries a file at the supported size', { timeout: 15_000 }, async t => {
  const config = await fakeServer(t, 'files');
  const client = await connectDarkband({ ...config, allowSend: true, allowFiles: true });
  t.after(() => client.close());
  const bytes = 25 * 1024 * 1024;
  const attachment = { name: 'fixture.bin', data: 'A'.repeat(Math.ceil(bytes * 4 / 3)) };
  const { attachment: delivered, args } = await client.call('darkband_send', {
    request_id: 'one', text: 'attached', attachments: [attachment],
  });
  assert.equal(delivered.name, attachment.name);
  assert.equal(delivered.data, attachment.data);
  assert.deepEqual(args, ['mcp', '--state-dir', config.stateDir, '--room', 'files', '--claude-channel', '--allow-send', '--allow-files']);
});

test('rejects pre-abort and stops waiting and sending on abort', { timeout: 5000 }, async t => {
  const config = { ...await fakeServer(t, 'abort'), allowSend: true };
  await assert.rejects(connectDarkband(config, AbortSignal.abort('private reason')), { message: 'Darkband MCP connection aborted' });
  const controller = new AbortController();
  const client = await connectDarkband(config, controller.signal);
  t.after(() => client.close());
  const sent = assert.rejects(client.call('darkband_send', { request_id: 'once', text: 'fixture' }), { message: 'Darkband MCP connection aborted' });
  await client.wait();
  const waiting = assert.rejects(client.wait(), /connection aborted/);
  controller.abort('private reason');
  await Promise.all([sent, waiting]);
  await client.close();
  assert.equal(await readFile(join(config.stateDir, 'sends'), 'utf8'), 'sent\n');
  await assert.rejects(client.wait(), /connection aborted/);
});

test('rejects a request exceeding the frame limit without closing the connection', { timeout: 5000 }, async t => {
  const client = await connectDarkband(await fakeServer(t));
  t.after(() => client.close());
  await assert.rejects(client.call('darkband_status', { request_id: 'x'.repeat(2 * 1024 * 1024) }), /request exceeds the frame limit/);
  assert.deepEqual(await client.call('darkband_inbox'), { record: null });
});

test('rejects outstanding calls and waits on process and protocol failures', { timeout: 5000 }, async t => {
  for (const [room, reason] of [
    ['eof', /Darkband MCP (output|process) closed/],
    ['malformed', { message: 'Invalid Darkband MCP tool response' }],
    ['oversized', /response exceeds the frame limit/],
  ]) {
    const client = await connectDarkband(await fakeServer(t, room));
    t.after(() => client.close());
    await Promise.all([
      assert.rejects(client.call('darkband_status', { request_id: 'fixture' }), reason),
      assert.rejects(client.wait(), reason),
    ]);
    await client.close();
  }
});

test('closes the transport when an RPC reaches its deadline', { timeout: 5000 }, async t => {
  const client = await connectDarkband(await fakeServer(t, 'timeout'));
  t.after(() => client.close());
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const timedOut = assert.rejects(client.call('darkband_status', { request_id: 'fixture' }), /request timed out/);
  t.mock.timers.tick(60_000);
  await timedOut;
  await assert.rejects(client.wait(), /request timed out/);
});

test('awaits process cleanup even if the child ignores EOF and SIGTERM', { timeout: 5000 }, async t => {
  const client = await connectDarkband(await fakeServer(t, 'stubborn'));
  await client.close();
  await assert.rejects(client.wait(), /connection closed/);
});
