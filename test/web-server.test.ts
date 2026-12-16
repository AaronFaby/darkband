import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request, type IncomingHttpHeaders, type OutgoingHttpHeaders, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { nowSeconds, pinRoom, randomId } from '../cli/provision.ts';
import { openState, setMetadata, storeMetadata } from '../cli/state.ts';
import { startWeb } from '../cli/web.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { encode, issue, prove, verifyRoom } from '../src/local.ts';

function temporary(t: TestContext) {
  const path = mkdtempSync(join(tmpdir(), 'darkband-web-'));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
}

function close(t: TestContext, server: Server) {
  t.after(() => new Promise<void>((resolve, reject) => {
    server.close((error) => error ? reject(error) : resolve());
  }));
}

async function enroll(path: string) {
  const [master, admin, revoker, ...members] = Array.from({ length: 5 }, () => generateSigningKeyPair());
  const now = nowSeconds();
  const grants = members.map(() => ({
    master: encode(master.publicKey), relay: 'http://127.0.0.1:1', agentId: randomId(), instanceId: randomId(), nonce: randomId(),
    expiresAt: now + 3600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, members[index].privateSeed, now));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, now);
  const room = await verifyRoom(manifest, now);
  using db = openState(path);
  storeMetadata(db, 'enrollment', { proof: proofs[0], seed: encode(members[0].privateSeed) });
  pinRoom(db, room, manifest, 'handoff');
}

function http(origin: string, path: string, method: string, headers: OutgoingHttpHeaders = {}, body = '') {
  return new Promise<{ status: number | undefined; headers: IncomingHttpHeaders; body: string }>((resolve, reject) => {
    const req = request(origin, { path, method, agent: false, headers }, (res) => {
      let body = '';
      res.setEncoding('utf8').on('data', (chunk) => { body += chunk; });
      res.on('error', reject);
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.setTimeout(5_000, () => req.destroy(new Error('Web request timed out')));
    req.on('error', reject);
    req.end(body);
  });
}

function post(origin: string, action: string, token: string, body = '{}', extra?: OutgoingHttpHeaders) {
  return http(origin, `/api/${action}`, 'POST', {
    Origin: origin, 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Mode': 'same-origin', 'Sec-Fetch-Dest': 'empty',
    Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), ...extra,
  }, body);
}

test('web startup refuses missing, administrator and incomplete enrollment state without changing it', async (t) => {
  const path = temporary(t);
  const file = join(path, 'state.sqlite');
  const absent = join(path, 'absent');
  await assert.rejects(startWeb(absent), /Enroll an agent and accept a room/);
  assert.equal(existsSync(absent), false);
  await assert.rejects(startWeb(path), /Enroll an agent and accept a room/);
  assert.equal(existsSync(file), false);
  {
    using db = openState(path);
    storeMetadata(db, 'hosted:admin', { masterSeed: 'private' });
  }
  const administrator = readFileSync(file);
  await assert.rejects(startWeb(path), /enrolled agent state/);
  assert.deepEqual(readFileSync(file), administrator);
  {
    using db = openState(path);
    db.prepare("DELETE FROM metadata WHERE name = 'hosted:admin'").run();
    storeMetadata(db, 'hosted:enrollment', { hosted: true, invite: {} });
  }
  const pending = readFileSync(file);
  await assert.rejects(startWeb(path), /Resume hosted enrollment/);
  assert.deepEqual(readFileSync(file), pending);
  {
    using db = openState(path);
    setMetadata(db, 'hosted:enrollment', { hosted: true });
  }
  await assert.rejects(startWeb(path), /Complete hosted enrollment/);
});

test('live web API checks request provenance and authenticates exactly one session', async (t) => {
  const path = temporary(t);
  await enroll(path);
  const file = join(path, 'state.sqlite');
  const before = readFileSync(file);
  const { server, url } = await startWeb(path);
  close(t, server);
  const { origin, hash } = new URL(url);
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+\/#[-_\w]{43}$/);
  const token = hash.slice(1);

  const page = await http(origin, '/', 'GET');
  assert.equal(page.status, 200);
  assert.equal(page.headers['cache-control'], 'no-store');
  assert.equal(page.headers['x-content-type-options'], 'nosniff');
  assert.equal(page.headers['cross-origin-opener-policy'], 'same-origin');
  assert.match(String(page.headers['content-security-policy']), /default-src 'none'.*frame-ancestors 'none'/);
  assert.ok(!page.body.includes(token));
  assert.equal((await http(origin, '/', 'GET', { Host: 'other.example' })).status, 403);
  for (const route of ['/app.js?debug', '/cli/state.ts', '/%2e%2e/package.json', '/api/rooms?debug']) {
    assert.equal((await http(origin, route, 'GET')).status, 404);
  }
  assert.equal((await http(origin, '/api/open', 'OPTIONS')).status, 405);
  assert.equal((await post(origin, 'open', token, '{}', { Origin: 'https://other.example' })).status, 403);
  assert.equal((await http(origin, '/api/open', 'POST')).status, 403);
  assert.equal((await post(origin, 'open', token, '{}', { 'Sec-Fetch-Mode': 'cors' })).status, 403);
  assert.equal((await post(origin, 'open', token, '{}', { 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  assert.equal((await post(origin, 'open', token, '{}', { 'Sec-Fetch-Dest': 'script' })).status, 403);
  assert.equal((await post(origin, 'open', token, '{}', { Cookie: 'ignore=1' })).status, 403);
  assert.equal((await post(origin, 'open', token, '{}', { 'Content-Type': 'text/plain' })).status, 415);
  assert.equal((await post(origin, 'open', token, '{invalid}')).status, 400);
  assert.equal((await post(origin, 'open', token, '{}'.padEnd(4097))).status, 413);
  assert.equal((await post(origin, 'open', 'A'.repeat(43))).status, 401);
  assert.equal((await post(origin, 'rooms', token)).status, 401);
  assert.deepEqual(readFileSync(file), before);

  const result = await Promise.all([post(origin, 'open', token), post(origin, 'open', token)]);
  assert.deepEqual(result.map((response) => response.status).sort(), [200, 401]);
  const opened = result.find((response) => response.status === 200)!;
  assert.equal(opened.headers['access-control-allow-origin'], undefined);
  assert.equal(opened.headers['set-cookie'], undefined);
  const { token: bearer } = JSON.parse(opened.body);
  assert.match(bearer, /^[-_\w]{43}$/);
  assert.notEqual(bearer, token);
  const rooms = await post(origin, 'rooms', bearer);
  assert.equal(rooms.status, 200, rooms.body);
  assert.deepEqual(JSON.parse(rooms.body).rooms.map((room: { alias: string }) => room.alias), ['handoff']);
  assert.equal((await post(origin, 'send', bearer, '{}', { 'Content-Length': 512 * 1024 + 1 })).status, 413);
  assert.equal((await post(origin, 'lock', bearer)).status, 200);
  assert.equal((await post(origin, 'rooms', bearer)).status, 401);
  assert.equal((await post(origin, 'open', token)).status, 401);
});

test('web launch and session credentials expire at their monotonic deadlines', async (t) => {
  const path = temporary(t);
  await enroll(path);
  let now = performance.now();
  t.mock.method(performance, 'now', () => now);

  const unopened = await startWeb(path);
  close(t, unopened.server);
  const launch = new URL(unopened.url);
  now += 5 * 60 * 1000;
  assert.equal((await post(launch.origin, 'open', launch.hash.slice(1))).status, 401);

  const active = await startWeb(path);
  close(t, active.server);
  const session = new URL(active.url);
  const opened = await post(session.origin, 'open', session.hash.slice(1));
  assert.equal(opened.status, 200, opened.body);
  const { token } = JSON.parse(opened.body);
  now += 60 * 60 * 1000;
  assert.equal((await post(session.origin, 'rooms', token)).status, 401);
});
