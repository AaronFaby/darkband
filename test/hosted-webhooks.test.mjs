import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { eventually, initializedMasterPin, startWorkerd, workspace } from './fixtures/hosted-cli.mjs';
import { acceptWebhook } from '../examples/webhook-receiver.mjs';
import { Webhooks } from '../relay/webhooks.mjs';
import { bearerToken, webhookURL } from '../src/webhook.ts';
import { sqliteRoomContext } from './fixtures/sqlite-room.mjs';

test('signed and Bearer webhook activation, delivery and removal leave the inbox unread', { timeout: 120000 }, async t => {
  const harness = await workspace(t);
  const { cli, launch, origin, cwd } = harness;
  const admin = ['--state-dir', 'admin'];
  const pin = await initializedMasterPin(launch([...admin, 'init', '--remote', '--members', '3', '--relay', origin, '--out', 'grants']));
  // Exercise the real alarm, request signatures and SQLite persistence without outbound network access.
  const { outputFiles: [{ text }] } = await build({
    entryPoints: [fileURLToPath(new URL('../relay/worker.mjs', import.meta.url))],
    external: ['cloudflare:workers'], define: { DARKBAND_LOOPBACK_RELAY: 'true' },
    bundle: true, format: 'esm', write: false,
    banner: { js: `globalThis.fetch = async (url, init) => {
      const event = JSON.parse(init.body);
      if (url !== "https://bot.example.com/wake" || init.redirect !== "manual" ||
          Object.keys(event).join(",") !== "event,event_id,timestamp") throw Error("Invalid webhook");
      if (init.headers.Authorization === "Bearer routine.token_~+/==" && !init.headers["X-Darkband-Signature"]) {
        return new Response(null, { status: 200 });
      }
      if (init.headers.Authorization || !init.headers["X-Darkband-Signature"]?.startsWith("v1=")) throw Error("Bad auth");
      return new Response(null, { status: 204, headers: { "X-Darkband-Accept": "v1" } });
    };` },
  });
  const start = () => startWorkerd(harness, text, pin, { versionMetadata: true });
  const restricted = await startWorkerd(harness, text, pin);
  const agents = ['author', 'reviewer', 'tester'].map(name =>
    launch(['--state-dir', name, 'enroll', '--from', 'grants/' + name + '.json', '--as', 'main']));
  const [[, author], [, reviewer], [, tester]] = await Promise.all(agents.map(agent =>
    agent.match('stderr', /Enrollment key SHA-256 ([a-f0-9]{64})/)));
  await eventually(async () => JSON.parse(await cli([...admin, 'pending'])).every(row => row.fingerprint), 'Pending enrollment');
  await cli([...admin, 'approve', '--author', author, '--reviewer', reviewer, '--tester', tester]);
  for (const agent of agents) {
    const { status, stderr } = await agent.done;
    assert.equal(status, 0, stderr);
  }
  const hook = ['--state-dir', 'reviewer', 'webhook'];
  const presence = async alias => JSON.parse(await cli(['--state-dir', 'author', 'presence', alias, '--json']));
  const share = async alias => JSON.parse(await cli([...hook, 'presence', '--room', alias, '--json']));
  const list = async () => JSON.parse(await cli([...hook, 'list', '--json']));
  await cli([...hook, 'list'], { failure: /HTTP 404, webhooks_unavailable/ });
  const doctor = async () => {
    const output = await cli(['--state-dir', 'reviewer', 'doctor', '--json']);
    assert.doesNotMatch(output, /bot.example.com|\/wake/);
    return JSON.parse(output).checks.find(c => c.name === 'webhook');
  };
  assert.equal((await doctor()).status, 'info');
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
  assert.equal((await doctor()).status, 'warning');
  assert.deepEqual(await list(), saved);
  await cli([...hook, 'presence', '--room', 'main'], { failure: /inactive_webhook/ });
  await cli([...add, '--out', 'reviewer/key.json'], { failure: /already exists/ });
  assert.deepEqual(JSON.parse(await cli(['--state-dir', 'author', 'webhook', 'list', '--json'])), { configured: false });
  await cli([...hook, 'test']);
  await eventually(async () => (await list()).active, 'Webhook did not activate');
  assert.equal((await doctor()).status, 'ok');
  const main = await presence('main');
  assert.deepEqual(main.reports, []);
  const on = await share('main');
  assert.equal(on.presence_room, main.room_id);
  assert.equal(on.last_delivered_at, undefined);
  const reviewerId = JSON.parse(readFileSync(join(cwd, 'grants/reviewer.json'))).grant.instanceId;
  const hint = { instance_id: reviewerId, state: 'on_demand', age_seconds: null, name: 'reviewer' };
  assert.deepEqual((await presence('main')).reports, [hint]);
  await relay.stop();
  await start();
  assert.equal((await list()).test, 'delivered');
  assert.deepEqual((await presence('main')).reports, [hint]);
  await cli(['--state-dir', 'author', 'send', 'main', '--request-id', 'hook-test'], { input: 'Private content' });
  await eventually(async () => (await list()).delivery === 'delivered', 'No webhook after restart');
  assert.equal(JSON.parse(await cli(['--state-dir', 'reviewer', 'inbox', '--json'])).body, 'Private content');
  assert.ok((await list()).last_delivered_at > 0);
  assert.deepEqual((await presence('main')).reports, [hint]);
  const authorState = ['--state-dir', 'author'];
  const reviewerState = ['--state-dir', 'reviewer'];
  await cli([...authorState, 'room', 'create', 'project', '--members', 'author,reviewer,tester']);
  await cli([...authorState, 'room', 'invite', 'project', 'reviewer', '--out', 'project.json']);
  await cli([...reviewerState, 'room', 'accept', '--from', 'project.json', '--as', 'project']);
  const project = await presence('project');
  assert.deepEqual(project.reports, []);
  assert.equal((await share('project')).presence_room, project.room_id);
  assert.deepEqual((await presence('main')).reports, []);
  assert.deepEqual((await presence('project')).reports, [hint]);
  await cli([...hook, 'presence', '--off']);
  assert.deepEqual((await presence('project')).reports, []);
  await share('project');
  await cli([...authorState, 'webhook', 'add', endpoint, '--out', 'author/key.json']);
  await cli([...authorState, 'webhook', 'test']);
  const authorList = async () => JSON.parse(await cli([...authorState, 'webhook', 'list', '--json']));
  await eventually(async () => (await authorList()).active, 'Author webhook did not activate');
  assert.equal((await authorList()).delivery, 'none');
  await cli([...reviewerState, 'send', 'project', '--request-id', 'project-wake'], { input: 'Project only' });
  await eventually(async () => (await authorList()).delivery === 'delivered', 'No project webhook');
  assert.equal(JSON.parse(await cli([...authorState, 'inbox', '--json'])).body, 'Project only');
  await cli([...authorState, 'room', 'remove', 'project', 'reviewer']);
  assert.equal((await list()).presence_room, undefined);
  await cli([...hook, 'presence', '--room', 'project'], { failure: /invalid_room/ });
  await cli([...authorState, 'room', 'add', 'project', 'reviewer']);
  assert.deepEqual((await presence('project')).reports, []);
  await share('main');
  await cli([...hook, 'remove']);
  assert.deepEqual(await list(), { configured: false });
  const file = join(cwd, 'reviewer/token');
  const bearer = [...add, '--auth', 'bearer', '--secret-file', file];
  await cli([...add, '--auth', 'bearer'], { failure: /Usage/ });
  await cli([...add, '--secret-file', file], { failure: /Usage/ });
  await cli([...bearer, '--out', 'reviewer/unused'], { failure: /Usage/ });
  await cli([...add, '--auth', 'other', '--secret-file', file], { failure: /Usage/ });
  writeFileSync(file, 'bad\nheader', { mode: 0o600 });
  chmodSync(file, 0o644);
  await cli(bearer, { failure: /owner-only/ });
  chmodSync(file, 0o600);
  symlinkSync(file, file + '.link');
  await cli([...add, '--auth', 'bearer', '--secret-file', file + '.link'], { failure: /ELOOP|symlink/i });
  await cli(bearer, { failure: /single Bearer token/ });
  assert.deepEqual(await list(), { configured: false });
  writeFileSync(file, 'routine.token_~+/==\r\n');
  const registered = JSON.parse(await cli([...bearer, '--json']));
  assert.deepEqual(registered, { ...saved, auth: 'bearer' });
  assert.deepEqual(await list(), registered);
  assert.match(await cli([...hook, 'list']), /· bearer \(inactive\)/);
  await cli([...hook, 'test']);
  await eventually(async () => (await list()).active, 'Bearer webhook did not activate');
  assert.deepEqual((await presence('main')).reports, []);
  await share('main');
  assert.deepEqual((await presence('main')).reports, [hint]);
  await cli([...authorState, 'send', 'main', '--request-id', 'bearer-test'], { input: 'Still private' });
  await eventually(async () => (await list()).delivery === 'delivered', 'Missing Bearer delivery');
  assert.equal(JSON.parse(await cli([...reviewerState, 'inbox', '--json'])).body, 'Still private');
  await cli([...admin, 'quarantine', 'reviewer']);
  assert.deepEqual((await presence('main')).reports, []);
  await cli([...hook, 'presence', '--room', 'main'], { failure: /sender_quarantined|quarantined/ });
  await cli([...hook, 'presence', '--off']);
  await cli([...admin, 'release', 'reviewer']);
  assert.deepEqual((await presence('main')).reports, []);
  await share('main');
  const follower = launch([...reviewerState, 'inbox', '--follow', '--share-presence', 'main', '--availability', 'away']);
  try {
    await eventually(async () => {
      const { reports } = await presence('main');
      return reports.length === 1 && reports[0].state === 'away' && reports[0].instance_id === reviewerId;
    }, 'A fresh follower report should take precedence over webhook presence');
  } finally {
    await follower.stop();
  }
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

const invalidTokens = ['', null, 123, 'Bearer token', 'a\r\nX-Other: 1', 'a\n', 'é', '=a', 'a=b', 'a'.repeat(4097)];

test('Bearer tokens allow RFC 6750 characters and trailing padding within 1–4096 bytes', () => {
  for (const token of ['a', 'Az09-._~+/==', 'a'.repeat(4096)]) {
    assert.equal(bearerToken(token), token);
  }
  for (const bad of invalidTokens) {
    assert.throws(() => bearerToken(bad), /single Bearer token/);
  }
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

test('existing webhooks upgrade privately and retain delivery issues until an inbox wake succeeds', async t => {
  const db = new DatabaseSync(':memory:');
  t.after(() => db.close());
  db.exec(`CREATE TABLE webhooks (recipient INTEGER PRIMARY KEY, url TEXT, secret TEXT, active INTEGER, test TEXT, delivery TEXT)`);
  db.prepare('INSERT INTO webhooks VALUES (0,?,?,1,?,?)').run(endpoint, randomBytes(32).toString('base64url'), 'delivered', 'failed');
  const sql = sqliteRoomContext(db).storage.sql;
  const hooks = new Webhooks(sql);
  const id = randomBytes(32).toString('base64url');
  const manage = action => hooks.manage(0, { action, room: id }, relayURL);
  const hint = () => hooks.presence(id)[0]?.state;
  assert.equal(hint(), undefined);
  assert.equal(manage('list').delivery_failed, true);
  manage('presence');
  assert.equal(hint(), 'delivery_issue');
  assert.equal(new Webhooks(sql).presence(id)[0].state, 'delivery_issue');
  let clock = Date.now();
  t.mock.method(Date, 'now', () => clock);
  t.mock.method(globalThis, 'fetch', async () => new Response(null, { headers: { 'X-Darkband-Accept': 'v1' } }));
  const room = { peers: [{}], cutoff: Infinity, trust: { verify: async () => ({ expiresAt: Infinity }) } };
  manage('test');
  await hooks.dispatch(room, () => true);
  assert.equal(manage('list').last_delivered_at, undefined);
  hooks.queue(0);
  const queued = manage('list');
  assert.equal(queued.delivery, 'queued');
  assert.equal(queued.delivery_failed, true);
  assert.equal(hint(), 'delivery_issue');
  clock += 1000;
  await hooks.dispatch(room, () => true);
  assert.equal(hint(), 'on_demand');
  const recovered = manage('list');
  assert.equal(recovered.delivery, 'delivered');
  assert.equal(Object.hasOwn(recovered, 'delivery_failed'), false);
  assert.equal(recovered.last_delivered_at, Math.floor(clock / 1000));
  manage('remove');
  assert.equal(hint(), undefined);
});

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
  const presenceRoom = randomBytes(32).toString('base64url');
  hooks.manage(0, { action: 'presence', room: presenceRoom }, relayURL);
  requests.length = 0;
  hooks.queue(0);
  hooks.queue(0);
  respond = () => Response.redirect('https://other.example.com/');
  for (const delay of [1000, 1000, 2000, 4000, 8000, 16000]) {
    assert.equal(hooks.presence(presenceRoom)[0].state, 'on_demand');
    assert.equal(hooks.nextDeadline(), Date.now() + delay);
    advance(delay);
    await dispatch();
  }
  assert.equal(hooks.nextDeadline(), Infinity);
  assert.equal(manage('list').delivery, 'failed');
  assert.equal(hooks.presence(presenceRoom)[0].state, 'delivery_issue');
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

test('only add-bearer registers a Bearer credential, even when a token resembles a signing key', t => {
  const { hooks, manage, secret } = fixture(t);
  const register = (action, value) => hooks.manage(0, { action, url: endpoint, secret: value }, relayURL);
  assert.equal(manage('list').auth, undefined);
  manage('remove');
  const token = 'routine.token_~+/==';
  assert.throws(() => register('add', token), /invalid_webhook/);
  assert.throws(() => register('add', 'Bearer ' + secret), /invalid_webhook/);
  assert.throws(() => register('add-bearer', 'Bearer ' + secret), /invalid_webhook/);
  assert.deepEqual(manage('list'), { configured: false });
  for (const value of [token, secret]) {
    assert.equal(register('add-bearer', value).auth, 'bearer');
    manage('remove');
  }
});

test('Bearer hooks reject unsafe credentials, redirects and failed tests without falling back to signed mode', async t => {
  const { hooks, manage, dispatch, advance } = fixture(t);
  manage('remove');
  const add = secret => hooks.manage(0, { action: 'add-bearer', url: endpoint, secret }, relayURL);
  for (const bad of invalidTokens) {
    assert.throws(() => add(bad), /invalid_webhook/);
  }
  const token = 'a'.repeat(4096);
  add(token);
  const fetch = t.mock.method(globalThis, 'fetch', async () => new Response(null, { status: 204 }));
  for (const status of [401, 307]) {
    fetch.mock.mockImplementationOnce(async () => new Response(null, {
      status, headers: { Location: 'https://other.example.com/', 'X-Darkband-Accept': 'v1' },
    }));
    manage('test');
    await dispatch();
    assert.equal(manage('list').active, false);
    assert.equal(manage('list').test, 'failed');
    advance(30000);
  }
  manage('test');
  await dispatch();
  assert.equal(manage('list').active, true);
  hooks.queue(0);
  advance(1000);
  await dispatch();
  assert.equal(manage('list').delivery, 'delivered');
  assert.equal(fetch.mock.calls.length, 4);
  for (const { arguments: [url, init] } of fetch.mock.calls) {
    assert.equal(url, endpoint);
    assert.equal(init.redirect, 'manual');
    assert.deepEqual(init.headers, { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token });
    assert.deepEqual(Object.keys(JSON.parse(init.body)), ['event', 'event_id', 'timestamp']);
  }
});
