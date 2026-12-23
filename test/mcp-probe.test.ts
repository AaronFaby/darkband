import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { PassThrough } from 'node:stream';
import { test, type TestContext } from 'node:test';

function probeConnection(lines: AsyncIterator<string>, send: (method: string, params: object, id?: number) => void) {
  async function read(diagnosticId?: number) {
    while (true) {
      const line = await lines.next();
      assert.equal(line.done, false);
      const message = JSON.parse(line.value);
      if (message.id < 0 && message.id !== diagnosticId) continue;
      return message;
    }
  }
  let id = 0;
  async function request(method: string, params = {}) {
    const requestId = ++id;
    send(method, params, requestId);
    const response = await read();
    assert.equal(response.id, requestId);
    return response;
  }
  async function readNotification(uri: string, timeoutMs: number) {
    const diagnosticId = -(++id);
    const timeout = setTimeout(() => send('resources/read', { uri }, diagnosticId), timeoutMs);
    try {
      const message = await read(diagnosticId);
      if (message.id !== diagnosticId) return message;
      const status = message.result?.contents?.[0]?.text ?? JSON.stringify(message);
      assert.fail(`Timed out waiting for an MCP notification (probe status: ${status})`);
    } finally {
      clearTimeout(timeout);
    }
  }
  return { request, readNotification };
}

async function probe(t: TestContext, ...args: string[]) {
  const child = spawn(process.execPath, ['scripts/mcp-probe.mjs', ...args], { stdio: ['pipe', 'pipe', 'inherit'] });
  const closed = once(child, 'close');
  t.after(async () => {
    child.stdin.end();
    const timeout = setTimeout(() => child.kill(), 5000);
    try { assert.deepEqual(await closed, [0, null]); } finally { clearTimeout(timeout); }
  });
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const send = (method: string, params: object, id?: number) =>
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
  const { request, readNotification } = probeConnection(lines, send);
  const init = await request('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  assert.equal(init.result.capabilities.resources.subscribe, true);
  send('notifications/initialized', {});
  const uri = (await request('resources/list')).result.resources[0].uri;
  return { request, readNotification, uri, capabilities: init.result.capabilities };
}

test('probe notification reads skip diagnostics from earlier deadlines', { timeout: 5000 }, async t => {
  const output = new PassThrough();
  t.after(() => { output.end(); });
  const lines = createInterface({ input: output })[Symbol.asyncIterator]();
  const write = (message: object) => output.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
  const status = (id: number, text: string) => write({ id, result: { contents: [{ text }] } });
  const diagnostics: number[] = [];
  const { request, readNotification } = probeConnection(lines, (method, _params, id) => {
    assert.ok(id !== undefined);
    if (method === 'resources/list') {
      status(diagnostics[1], 'stale second status');
      write({ id, result: { resources: [] } });
      return;
    }
    assert.equal(method, 'resources/read');
    diagnostics.push(id);
    if (diagnostics.length === 1) {
      write({ method: 'notifications/resources/updated' });
    } else if (diagnostics.length === 2) {
      status(diagnostics[0], 'stale first status');
      write({ method: 'notifications/tools/list_changed' });
    } else {
      status(id, 'current status');
    }
  });
  const uri = 'darkband://probe';
  assert.equal((await readNotification(uri, 0)).method, 'notifications/resources/updated');
  assert.equal((await readNotification(uri, 0)).method, 'notifications/tools/list_changed');
  assert.deepEqual((await request('resources/list')).result, { resources: [] });
  await assert.rejects(readNotification(uri, 0), /Timed out waiting for an MCP notification \(probe status: current status\)/);
});

test('MCP probe defaults to standard subscriptions and accepts no profile parameters', async t => {
  const { request, uri, capabilities } = await probe(t);
  assert.equal(capabilities.experimental, undefined);
  assert.equal((await request('resources/subscribe', { uri: 'darkband://other' })).error.code, -32602);
  assert.deepEqual((await request('resources/subscribe', { uri })).result, {});
  assert.deepEqual((await request('resources/unsubscribe', { uri })).result, {});
  assert.equal((await request('tools/call', { name: 'darkband_arm', arguments: { profile: 'live' } })).error.code, -32602);
  assert.equal((await request('resources/read', { uri })).result.contents[0].text, 'idle');
});

for (const subscribed of [false, true]) {
  test(`a real loopback delivery pushes one receipt ${subscribed ? 'with' : 'without'} a resource subscription`, { timeout: 90_000 }, async t => {
    const { request, readNotification, uri, capabilities } = await probe(t, '--claude-channel');
    assert.deepEqual(capabilities.experimental['claude/channel'], {});
    if (subscribed) {
      assert.deepEqual((await request('resources/subscribe', { uri })).result, {});
    }
    for (let i = 0; i < 2; i++) {
      assert.equal((await request('tools/call', { name: 'darkband_arm' })).result.content[0].text, 'armed');
    }
    // Give the probe's 15-second delay and 60-second fixture deadline time to elapse.
    const first = await readNotification(uri, 78_000);
    if (subscribed) {
      assert.deepEqual(first, { jsonrpc: '2.0', method: 'notifications/resources/updated', params: { uri } });
    }
    const changed = subscribed ? await readNotification(uri, 3_000) : first;
    assert.equal(changed.method, 'notifications/tools/list_changed');
    const event = await readNotification(uri, 3_000);
    assert.equal(event.method, 'notifications/claude/channel');
    const receipt = (await request('resources/read', { uri })).result.contents[0].text;
    assert.match(receipt, /^DB-[0-9a-f]{12}$/);
    assert.deepEqual(event.params, { content: 'Darkband synthetic receipt ' + receipt });
    assert.equal((await request('tools/call', { name: 'darkband_receipt' })).result.content[0].text, receipt);
  });
}
