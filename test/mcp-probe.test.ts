import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { test, type TestContext } from 'node:test';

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
  async function read() {
    const line = await lines.next();
    assert.equal(line.done, false);
    return JSON.parse(line.value);
  }
  let id = 0;
  async function request(method: string, params = {}) {
    send(method, params, ++id);
    const response = await read();
    assert.equal(response.id, id);
    return response;
  }
  const init = await request('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '1' } });
  assert.equal(init.result.capabilities.resources.subscribe, true);
  send('notifications/initialized', {});
  const uri = (await request('resources/list')).result.resources[0].uri;
  return { request, read, uri, capabilities: init.result.capabilities };
}

test('MCP probe defaults to standard subscriptions and accepts no profile parameters', async t => {
  const { request, uri, capabilities } = await probe(t);
  assert.equal(capabilities.experimental, undefined);
  assert.equal((await request('resources/subscribe', { uri: 'darkband://other' })).error.code, -32602);
  assert.deepEqual((await request('resources/subscribe', { uri })).result, {});
  assert.deepEqual((await request('resources/unsubscribe', { uri })).result, {});
  assert.equal((await request('tools/call', { name: 'darkband_arm', arguments: { profile: 'live' } })).error.code, -32602);
  assert.equal((await request('resources/read', { uri })).result.contents[0].text, 'idle');
});

test('a real loopback delivery pushes one receipt without polling or disclosing the body', { timeout: 90_000 }, async t => {
  const { request, read, uri, capabilities } = await probe(t, '--claude-channel');
  assert.deepEqual(capabilities.experimental['claude/channel'], {});
  await request('resources/subscribe', { uri });
  for (let i = 0; i < 2; i++) {
    assert.equal((await request('tools/call', { name: 'darkband_arm' })).result.content[0].text, 'armed');
  }
  assert.deepEqual(await read(), { jsonrpc: '2.0', method: 'notifications/resources/updated', params: { uri } });
  assert.equal((await read()).method, 'notifications/tools/list_changed');
  const event = await read();
  assert.equal(event.method, 'notifications/claude/channel');
  const receipt = (await request('resources/read', { uri })).result.contents[0].text;
  assert.match(receipt, /^DB-[0-9a-f]{12}$/);
  assert.deepEqual(event.params, { content: 'Darkband synthetic receipt ' + receipt });
  assert.equal((await request('tools/call', { name: 'darkband_receipt' })).result.content[0].text, receipt);
});
