import { existsSync, readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';

Date.now = () => Number(readFileSync(process.env.DARKBAND_TEST_CLOCK, 'utf8')) * 1000;

if (process.env.DARKBAND_TEST_WATCH_TIMERS === '1') {
  const schedule = globalThis.setTimeout;
  globalThis.setTimeout = (callback, delay, ...args) => {
    console.error(`Timer scheduled ${delay}ms`);
    return schedule(callback, delay, ...args);
  };
}

let publishGate = process.env.DARKBAND_TEST_PUBLISH_GATE;
let requestGate = process.env.DARKBAND_TEST_REQUEST_GATE;
const watch = process.env.DARKBAND_TEST_WATCH_RELAY === '1';
const fetchRelay = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const path = new URL(url).pathname;
  if (path === '/v1/hosted/directory' && process.env.DARKBAND_TEST_DIRECTORY_SNAPSHOT) {
    const directory = JSON.parse(readFileSync(process.env.DARKBAND_TEST_DIRECTORY_SNAPSHOT, 'utf8'));
    return Response.json({ directory });
  }
  const send = path.endsWith('/send') && JSON.parse(JSON.parse(init.body).body);
  if (send?.wire && createHash('sha256').update(send.wire).digest('base64url') === process.env.DARKBAND_TEST_FORBID_WIRE) {
    throw new Error('Test refused a wire addressed to a revoked member');
  }
  if (send?.wire && process.env.DARKBAND_TEST_DROP_SEND === 'before') throw new Error('Test interrupted send');
  if (publishGate && path === '/v1/hosted/publish') {
    const gate = publishGate;
    publishGate = undefined;
    while (!existsSync(gate)) await sleep(25);
    const status = Number(readFileSync(gate, 'utf8'));
    return Response.json({ error: 'stale_directory' }, { status });
  }
  let requestStatus;
  if (requestGate && path.endsWith('/' + process.env.DARKBAND_TEST_REQUEST_OPERATION)) {
    const gate = requestGate;
    requestGate = undefined;
    console.error(`Waiting at ${path}`);
    while (!existsSync(gate)) await sleep(25);
    requestStatus = Number(readFileSync(gate, 'utf8'));
  }
  const response = await fetchRelay(url, init);
  if (requestStatus && response.ok) {
    await response.body.cancel();
    return Response.json({}, { status: requestStatus });
  }
  if (path === '/v1/hosted/rotation-base' && response.ok && process.env.DARKBAND_TEST_CORRUPT_ROTATION_BASE === '1') {
    const { directory } = await response.json();
    const signature = (directory.signature[0] === 'A' ? 'B' : 'A') + directory.signature.slice(1);
    return Response.json({ directory: { ...directory, signature } });
  }
  if (send?.wire && response.ok && process.env.DARKBAND_TEST_DROP_SEND === 'after') {
    await response.body.cancel();
    throw new Error('Test interrupted send');
  }
  if (watch) console.error(`${path} HTTP ${response.status}`);
  return response;
};

if (watch) {
  let opened = 0;
  globalThis.WebSocket = class extends WebSocket {
    constructor(url, protocols) {
      super(url, protocols);
      let connection;
      this.addEventListener('open', () => {
        connection = ++opened;
        console.error(`WebSocket connected ${connection}`);
      });
      this.addEventListener('message', ({ data }) => {
        if (data === 'wake') console.error(`WebSocket wake ${connection}`);
      });
    }
  };
}
