import assert from 'node:assert/strict';
import { test } from 'node:test';
import { request } from '../cli/http.ts';
import { browserPost } from '../web/native/access.ts';

test('CLI and browser allow 60 seconds for file transfers and 10 seconds for other relay requests', async t => {
  const origin = 'https://relay.example';
  const room = 'a'.repeat(43);
  const control = new AbortController();
  const location = Object.getOwnPropertyDescriptor(globalThis, 'location');
  Object.defineProperty(globalThis, 'location', { configurable: true, value: { origin } });
  t.after(() => {
    if (location) Object.defineProperty(globalThis, 'location', location);
    else Reflect.deleteProperty(globalThis, 'location');
  });

  const timeouts: number[] = [];
  let requestSignal: AbortSignal | null | undefined;
  t.mock.method(AbortSignal, 'timeout', (ms: number) => {
    timeouts.push(ms);
    return new AbortController().signal;
  });
  t.mock.method(globalThis, 'fetch', async (_url: string | URL, options: RequestInit) => {
    requestSignal = options.signal;
    requestSignal?.throwIfAborted();
    return Response.json({ ok: true });
  });

  for (const path of [`/v1/${room}/files`, `/v1/${room}/pull`]) {
    assert.deepEqual(await request(origin, path, {}), { ok: true });
    assert.deepEqual(await browserPost(path, {}, control.signal), { ok: true });
  }
  assert.deepEqual(timeouts, [60_000, 60_000, 10_000, 10_000]);

  const locked = new Error('Inbox locked');
  control.abort(locked);
  await assert.rejects(browserPost(`/v1/${room}/files`, {}, control.signal), error => error === locked);
  assert.equal(requestSignal?.reason, locked);
});
