import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { eventually, initializedMasterPin, startWorkerd, workspace } from './fixtures/hosted-cli.mjs';
import { acceptWebhook } from '../examples/webhook-receiver.mjs';
import { Webhooks } from '../relay/webhooks.mjs';
import { webhookURL } from '../src/webhook.ts';
import { sqliteRoomContext } from './fixtures/sqlite-room.mjs';

test('signed per-instance webhook activation, delivery and removal leave the inbox unread', { timeout: 120000 }, async t => {
  const harness = await workspace(t);
  const { cli, launch, origin, cwd } = harness;
  const admin = ['--state-dir', 'admin'];
  const pin = await initializedMasterPin(launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants']));
  // Exercise the real alarm, request signatures and SQLite persistence without outbound network access.
  const { outputFiles: [{ text }] } = await build({
    entryPoints: [fileURLToPath(new URL('../relay/worker.mjs', import.meta.url))],
    external: ['cloudflare:workers'], define: { DARKBAND_LOOPBACK_RELAY: 'true' },
    bundle: true, format: 'esm', write: false,
    banner: { js: `globalThis.fetch = async (url, init) => {
      const event = JSON.parse(init.body);
      if (url !== "https://bot.example.com/wake" || init.redirect !== "manual" ||
          !init.headers["X-Darkband-Signature"]?.startsWith("v1=") ||
          Object.keys(event).join(",") !== "event,event_id,timestamp") throw Error("Invalid webhook");
      return new Response(null, { status: 204, headers: { "X-Darkband-Accept": "v1" } });
    };` },
  });
  const start = () => startWorkerd(harness, text, pin, { versionMetadata: true });
  const restricted = await startWorkerd(harness, text, pin);
  const agents = ['author', 'reviewer'].map(name =>
    launch(['--state-dir', name, 'enroll', '--from', 'grants/' + name + '.json', '--as', 'main']));
  const [[, author], [, reviewer]] = await Promise.all(agents.map(agent =>
    agent.match('stderr', /Enrollment key SHA-256 ([a-f0-9]{64})/)));
  await eventually(async () => JSON.parse(await cli([...admin, 'pending'])).every(row => row.fingerprint), 'Pending enrollment');
  await cli([...admin, 'approve', '--author', author, '--reviewer', reviewer]);
  for (const agent of agents) {
    const { status, stderr } = await agent.done;
    assert.equal(status, 0, stderr);
  }
  const hook = ['--state-dir', 'reviewer', 'webhook'];
  const list = async () => JSON.parse(await cli([...hook, 'list', '--json']));
  await cli([...hook, 'list'], { failure: /HTTP 404, webhooks_unavailable/ });
  await restricted.stop();
  const relay = await start();
  const add = [...hook, 'add', 'https://bot.example.com/wake'];
  await cli(add, { failure: /--out/ });
  await cli([...hook, 'test', 'extra'], { failure: /Usage/ });
  await cli([...hook, 'add', 'https://127.0.0.1/wake', '--out', 'reviewer/key.json'], { failure: /public HTTPS/ });
  const saved = JSON.parse(await cli([...add, '--out', 'reviewer/key.json', '--json']));
  const path = join(cwd, 'reviewer/key.json');
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.equal(Buffer.from(JSON.parse(readFileSync(path)).secret, 'base64url').length, 32);
  assert.deepEqual(saved, { configured: true, origin: 'https://bot.example.com', active: false, test: 'none', delivery: 'none' });
  assert.deepEqual(await list(), saved);
  await cli([...add, '--out', 'reviewer/key.json'], { failure: /already exists/ });
  assert.deepEqual(JSON.parse(await cli(['--state-dir', 'author', 'webhook', 'list', '--json'])), { configured: false });
  await cli([...hook, 'test']);
  await eventually(async () => (await list()).active, 'Webhook did not activate');
  await relay.stop();
  await start();
  assert.equal((await list()).test, 'delivered');
  await cli(['--state-dir', 'author', 'send', 'main', '--request-id', 'hook-test'], { input: 'Private content' });
  await eventually(async () => (await list()).delivery === 'delivered', 'No webhook after restart');
  assert.equal(JSON.parse(await cli(['--state-dir', 'reviewer', 'inbox', '--json'])).body, 'Private content');
  const authorState = ['--state-dir', 'author'];
  const reviewerState = ['--state-dir', 'reviewer'];
  await cli([...authorState, 'room', 'create', 'project', '--members', 'author,reviewer']);
  await cli([...authorState, 'room', 'invite', 'project', 'reviewer', '--out', 'project.json']);
  await cli([...reviewerState, 'room', 'accept', '--from', 'project.json', '--as', 'project']);
  await cli([...authorState, 'webhook', 'add', endpoint, '--out', 'author/key.json']);
  await cli([...authorState, 'webhook', 'test']);
  const authorList = async () => JSON.parse(await cli([...authorState, 'webhook', 'list', '--json']));
  await eventually(async () => (await authorList()).active, 'Author webhook did not activate');
  assert.equal((await authorList()).delivery, 'none');
  await cli([...reviewerState, 'send', 'project', '--request-id', 'project-wake'], { input: 'Project only' });
  await eventually(async () => (await authorList()).delivery === 'delivered', 'No project webhook');
  assert.equal(JSON.parse(await cli([...authorState, 'inbox', '--json'])).body, 'Project only');
  await cli([...hook, 'remove']);
  assert.deepEqual(await list(), { configured: false });
  await cli([...admin, 'revoke', 'author']);
  await cli([...authorState, 'webhook', 'list'], { failure: /revoked|denied|invalid_auth/i });
});

const relayURL = 'https://relay.example.com';
const endpoint = 'https://bot.example.com/wake';

test('only canonical public HTTPS webhook names with no credentials, query or fragments', () => {
  for (const value of ['http://bot.example.com', 'https://bot.example.com:8443', 'https://bot.example.com?key=secret',
    'https://bot.example.com/#fragment', 'https://user:password@bot.example.com', 'https://localhost', 'https://a.localhost',
    'https://[::1]/', 'https://127.0.0.1', 'https://0x7f000001', 'https://169.254.169.254', 'https://foo.internal',
    'https://localhost.', 'https://local', relayURL + '/hook', endpoint + ' '.repeat(2050)]) {
    assert.throws(() => webhookURL(value, relayURL), /public HTTPS/);
  }
  assert.equal(webhookURL(endpoint, relayURL).href, endpoint);
});

function fixture(t) {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  const hooks = new Webhooks(sqliteRoomContext(db).storage.sql);
  const secret = randomBytes(32).toString('base64url');
  const manage = action => hooks.manage(0, { action, url: endpoint, secret }, relayURL);
  const room = {
    peers: [{ instanceId: new Uint8Array(16) }],
    cutoff: Infinity, trust: { verify: async () => ({ expiresAt: Infinity }) },
  };
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const advance = ms => { now += ms; };
  const dispatch = () => hooks.dispatch(room, () => true);
  manage('add');
  manage('test');
  return { hooks, db, room, secret, advance, manage, dispatch };
}

test('webhook signatures, replay protection, coalescing, bounded retries and expiry', async t => {
  const { hooks, db, room, secret, advance, manage, dispatch } = fixture(t);
  let respond = () => new Response(null, { status: 204 });
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    requests.push({ url, ...init });
    return respond();
  });
  const verify = ({ body, headers }) => acceptWebhook(db, secret, headers['X-Darkband-Signature'], Buffer.from(body));
  hooks.queue(0);
  await dispatch();
  assert.equal(manage('list').active, false, 'Bare 2xx must not activate');
  assert.equal(hooks.nextDeadline(), Infinity);
  assert.throws(() => manage('test'), /webhook_test_limited/);
  advance(30000);
  manage('test');
  respond = () => new Response(null, { headers: verify(requests.at(-1)) });
  await dispatch();
  assert.equal(manage('list').active, true);
  assert.equal(JSON.parse(requests.at(-1).body).event, 'webhook.test');
  requests.length = 0;
  hooks.queue(0);
  hooks.queue(0);
  respond = () => Response.redirect('https://other.example.com/');
  for (const delay of [1000, 1000, 2000, 4000, 8000, 16000]) {
    assert.equal(hooks.nextDeadline(), Date.now() + delay);
    advance(delay);
    await dispatch();
  }
  assert.equal(hooks.nextDeadline(), Infinity);
  assert.equal(manage('list').delivery, 'failed');
  assert.equal(requests.length, 6);
  assert.equal(new Set(requests.map(r => JSON.parse(r.body).event_id)).size, 1);
  const first = requests[0];
  assert.equal(first.url, endpoint);
  assert.equal(first.method, 'POST');
  assert.equal(first.redirect, 'manual');
  assert.deepEqual(Object.keys(JSON.parse(first.body)), ['event', 'event_id', 'timestamp']);
  assert.equal(JSON.parse(first.body).event, 'inbox.updated');
  assert.throws(() => verify({ ...first, body: first.body + ' ' }), /signature/);
  verify(first);
  verify(requests.at(-1));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM webhook_wakes').get().n, 1);
  advance(301000);
  assert.throws(() => verify(first), /stale/);
  hooks.queue(0);
  room.cutoff = Date.now() / 1000;
  advance(1000);
  await dispatch();
  assert.equal(requests.length, 6);
  room.trust.revocations = { deniedInstanceIds: [room.peers[0].instanceId], revokedSerials: [] };
  hooks.revoke(room);
  assert.deepEqual(manage('list'), { configured: false });
  assert.equal(hooks.nextDeadline(), Infinity);
});

test('new arrivals and removal during webhook delivery survive late responses', async t => {
  const { hooks, manage, advance, dispatch } = fixture(t);
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response(null, { headers: { 'X-Darkband-Accept': 'v1' } }));
  await dispatch();
  hooks.queue(0);
  advance(1000);
  fetch.mock.mockImplementationOnce(async () => {
    hooks.queue(0);
    return new Response(null);
  });
  await dispatch();
  assert.equal(manage('list').delivery, 'queued');
  advance(1000);
  fetch.mock.mockImplementationOnce(async () => {
    manage('remove');
    manage('add');
    return new Response(null);
  });
  await dispatch();
  assert.equal(manage('list').delivery, 'none');
  assert.equal(manage('list').active, false);
  assert.equal(hooks.nextDeadline(), Infinity);
});

test('rotation can test the new key immediately without accepting a late test response', async t => {
  const { hooks, manage, dispatch, db } = fixture(t);
  const secret = randomBytes(32).toString('base64url');
  const fetch = t.mock.method(globalThis, 'fetch', async () =>
    new Response(null, { headers: { 'X-Darkband-Accept': 'v1' } }));
  fetch.mock.mockImplementationOnce(async () => {
    manage('remove');
    hooks.manage(0, { action: 'add', url: endpoint, secret }, relayURL);
    return new Response(null, { headers: { 'X-Darkband-Accept': 'v1' } });
  });
  await dispatch();
  assert.equal(manage('list').active, false);
  assert.equal(manage('test').test, 'queued');
  await dispatch();
  const [, request] = fetch.mock.calls[1].arguments;
  assert.deepEqual(acceptWebhook(db, secret, request.headers['X-Darkband-Signature'], Buffer.from(request.body)),
    { 'X-Darkband-Accept': 'v1' });
  assert.equal(manage('list').active, true);
  assert.throws(() => manage('test'), /webhook_test_limited/);
});
