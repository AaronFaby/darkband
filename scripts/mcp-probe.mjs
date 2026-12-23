// One-shot stdio experiment. Never open an operator's inbox or forward message text.
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline';
import { startFixture } from './mcp-fixture.mjs';

const channel = process.argv.includes('--claude-channel');
const uri = 'darkband://probe/inbox';
const controller = new AbortController();
const fixture = new AbortController();
const input = createInterface({ input: process.stdin });
const versions = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05'];
let phase = 'new';
let subscribed = false;
let state = 'idle';
let receipt;
let timer;

function write(message) {
  if (!controller.signal.aborted) process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
}

function notify(method, params = {}) {
  console.error(method);
  write({ method, params });
}

function stop() {
  clearTimeout(timer);
  controller.abort();
  fixture.abort();
  input.close();
  process.stdin.pause();
}
input.on('close', stop);
process.on('SIGINT', stop);
process.on('SIGTERM', stop);
process.stdout.on('error', stop);

function finish(success) {
  if (state !== 'armed' || controller.signal.aborted) return;
  clearTimeout(timer);
  fixture.abort();
  state = success ? 'delivered' : 'failed';
  console.error('probe', state);
  if (success) receipt = 'DB-' + randomBytes(6).toString('hex');
  if (subscribed) notify('notifications/resources/updated', { uri });
  if (success) {
    notify('notifications/tools/list_changed');
    if (channel) notify('notifications/claude/channel', { content: 'Darkband synthetic receipt ' + receipt });
  }
}

function arm() {
  if (state !== 'idle') return;
  state = 'armed';
  console.error('probe armed');
  timer = setTimeout(async () => {
    timer = setTimeout(() => finish(false), 60_000);
    try {
      const send = await startFixture(fixture.signal, () => finish(true));
      if (!fixture.signal.aborted) await send();
    } catch (error) {
      if (fixture.signal.aborted) return;
      console.error(error.message);
      finish(false);
    }
  }, 15_000);
}

function status() {
  return receipt ?? state;
}

function handle({ id, method, params = {} }) {
  const fail = (code, message) => write({ id, error: { code, message } });
  const reply = result => write({ id, result });
  if (id === undefined) {
    if (method === 'notifications/initialized' && phase === 'starting') {
      phase = 'ready';
      console.error('probe initialized');
    }
    return;
  }
  if (method === 'ping') return reply({});
  if (method === 'initialize' && phase === 'new') {
    phase = 'starting';
    return reply({
      protocolVersion: versions.includes(params.protocolVersion) ? params.protocolVersion : versions[0],
      capabilities: {
        resources: { subscribe: true }, tools: { listChanged: true },
        ...(channel && { experimental: { 'claude/channel': {} } }),
      },
      serverInfo: { name: 'darkband-probe', version: '0.1.0' },
    });
  }
  if (phase !== 'ready') return fail(-32600, 'Initialize first');
  switch (method) {
    case 'resources/list':
      console.error('resources/list');
      return reply({ resources: [{ uri, name: 'Disposable inbox receipt', mimeType: 'text/plain' }] });
    case 'resources/templates/list':
      return reply({ resourceTemplates: [] });
    case 'resources/subscribe':
    case 'resources/unsubscribe':
      if (params.uri !== uri) return fail(-32602, 'Unknown resource');
      subscribed = method === 'resources/subscribe';
      console.error(method);
      return reply({});
    case 'resources/read':
      if (params.uri !== uri) return fail(-32602, 'Unknown resource');
      console.error('resources/read', state);
      return reply({ contents: [{ uri, mimeType: 'text/plain', text: status() }] });
    case 'tools/list': {
      console.error('tools/list', state);
      const inputSchema = { type: 'object', properties: {}, additionalProperties: false };
      const tools = [{ name: 'darkband_arm', description: 'Schedule one synthetic loopback delivery in 15 seconds. Returns immediately. Repeating does not schedule more.', inputSchema },
        { name: 'darkband_status', description: 'Read the current test state or synthetic receipt.', inputSchema }];
      if (receipt) tools.push({ name: 'darkband_receipt', description: 'Read the newly delivered synthetic receipt.', inputSchema });
      return reply({ tools });
    }
    case 'tools/call': {
      const { name, arguments: args = {} } = params;
      if (!args || typeof args !== 'object' || Array.isArray(args) || Object.keys(args).length) return fail(-32602, 'No arguments expected');
      if (name === 'darkband_arm') arm();
      else if (name !== 'darkband_status' && !(name === 'darkband_receipt' && receipt)) return fail(-32602, 'Unknown tool');
      console.error(name, state);
      return reply({ content: [{ type: 'text', text: status() }] });
    }
    default: return fail(-32601, 'Method not found');
  }
}

input.on('line', line => {
  try { handle(JSON.parse(line)); }
  catch { write({ id: null, error: { code: -32700, message: 'Invalid request' } }); }
});
