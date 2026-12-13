import { existsSync, readFileSync } from 'node:fs';
import { setTimeout as sleep } from 'node:timers/promises';

Date.now = () => Number(readFileSync(process.env.DARKBAND_TEST_CLOCK, 'utf8')) * 1000;

let publishGate = process.env.DARKBAND_TEST_PUBLISH_GATE;
const watch = process.env.DARKBAND_TEST_WATCH_RELAY === '1';
const fetchRelay = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  const path = new URL(url).pathname;
  if (publishGate && path === '/v1/hosted/publish') {
    const gate = publishGate;
    publishGate = undefined;
    while (!existsSync(gate)) await sleep(25);
    const status = Number(readFileSync(gate, 'utf8'));
    return Response.json({ error: 'stale_directory' }, { status });
  }
  const response = await fetchRelay(url, init);
  if (watch) console.error(`${path} HTTP ${response.status}`);
  return response;
};
