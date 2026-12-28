import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createDecipheriv, hash as digestFile } from 'node:crypto';
import { existsSync, writeFileSync, mkdtempSync, readFileSync, renameSync, rmSync } from 'node:fs';
import { request, type IncomingHttpHeaders, type OutgoingHttpHeaders, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { test, type TestContext } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { recoveryDirectory } from '../cli/backup.ts';
import { approveHosted, backupRecords, createInvitation, initializeHosted, inviteEnrollment, publishHosted, setSenderQuarantine } from '../cli/hosted-admin.ts';
import { fingerprint, initialize, nowSeconds, pinRoom, randomId } from '../cli/provision.ts';
import { directoryKey, enrollmentPublicationKey, publicationKey } from '../cli/signer.ts';
import { lockInbox, metadata, openState, readDocument, setMetadata, storeMetadata } from '../cli/state.ts';
import { startWeb } from '../cli/web.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { createDirectory, directoryVersion, verifyDirectory, type Directory } from '../src/directory.ts';
import type { Invite } from '../src/enrollment.ts';
import { decode, encode, issue, issueWithAdmin, prove, verifyRoom } from '../src/local.ts';
// @ts-expect-error Reuse the untyped CLI integration fixture.
import { alias, cli, fixture } from './fixtures/send.mjs';

function temporary(t: TestContext) {
  const path = mkdtempSync(join(tmpdir(), 'darkband-web-'));
  t.after(() => rmSync(path, { recursive: true, force: true }));
  return path;
}

function close(t: TestContext, server: Server) {
  t.after(() => server.listening ? server[Symbol.asyncDispose]() : undefined);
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
    req.setTimeout(30_000, () => req.destroy(new Error('Web request timed out')));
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
  await assert.rejects(startWeb(absent), /Enroll an instance and accept a room/);
  assert.equal(existsSync(absent), false);
  await assert.rejects(startWeb(path), /Enroll an instance and accept a room/);
  assert.equal(existsSync(file), false);
  {
    using db = openState(path);
    storeMetadata(db, 'hosted:admin', { masterSeed: 'private' });
  }
  const administrator = readFileSync(file);
  await assert.rejects(startWeb(path), /enrolled instance state/);
  assert.deepEqual(readFileSync(file), administrator);
  {
    using db = openState(path);
    db.prepare("DELETE FROM metadata WHERE name = 'hosted:admin'").run();
    storeMetadata(db, 'hosted:enrollment', { hosted: true, invite: {} });
  }
  await assert.rejects(startWeb(path, true), /Initialize hosted administrator/);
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
  assert.equal((await post(origin, 'open', token, '{}', { Origin: 'null' })).status, 403);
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

  {
    using cliInbox = lockInbox(path);
    const blocked = await post(origin, 'open', token);
    assert.equal(blocked.status, 409);
    assert.deepEqual(JSON.parse(blocked.body), { error: 'Another inbox is running for this state directory.' });
  }
  const result = await Promise.all([post(origin, 'open', token), post(origin, 'open', token)]);
  assert.deepEqual(result.map((response) => response.status).sort(), [200, 401]);
  const opened = result.find((response) => response.status === 200)!;
  assert.equal(opened.headers['access-control-allow-origin'], undefined);
  assert.equal(opened.headers['set-cookie'], undefined);
  const { token: bearer } = JSON.parse(opened.body);
  for (const action of ['pending', 'approve']) assert.equal((await post(origin, action, bearer)).status, 404);
  assert.match(bearer, /^[-_\w]{43}$/);
  assert.notEqual(bearer, token);
  assert.equal((await post(origin, 'confirm', bearer)).status, 409);
  for (const action of ['send', 'inbox', 'status', 'idle', 'history']) assert.equal((await post(origin, action, bearer)).status, 403);
  const rooms = await post(origin, 'rooms', bearer);
  assert.equal(rooms.status, 200, rooms.body);
  assert.deepEqual(JSON.parse(rooms.body).rooms.map((room: { alias: string }) => room.alias), ['handoff']);
  assert.equal((await post(origin, 'inbox', bearer)).status, 403);
  assert.equal((await post(origin, 'confirm', bearer)).status, 200);
  assert.equal((await post(origin, 'send', bearer, '{}', { 'Content-Length': 34 * 1024 * 1024 + 1 })).status, 413);
  assert.equal((await post(origin, 'lock', bearer)).status, 200);
  lockInbox(path).close();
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
  lockInbox(path).close();
});

test('web open releases the inbox lock if state initialization fails', async (t) => {
  const path = temporary(t);
  await enroll(path);
  const { server, url } = await startWeb(path);
  close(t, server);
  const { origin, hash } = new URL(url);
  {
    using db = openState(path);
    db.exec('DROP TABLE prekeys; CREATE VIEW prekeys AS SELECT 1 AS key_id');
  }
  const failed = await post(origin, 'open', hash.slice(1));
  assert.equal(failed.status, 500);
  lockInbox(path).close();
});

test('an open web inbox excludes the CLI and other web sessions until an in-flight poll finishes', { timeout: 90_000 }, async (t) => {
  const [, reviewer] = await fixture(t);
  const first = await startWeb(reviewer.state);
  close(t, first.server);
  const second = await startWeb(reviewer.state);
  close(t, second.server);
  const active = new URL(first.url);
  const competing = new URL(second.url);
  const openCompeting = () => post(competing.origin, 'open', competing.hash.slice(1));
  const opened = await post(active.origin, 'open', active.hash.slice(1));
  assert.equal(opened.status, 200, opened.body);
  const { token } = JSON.parse(opened.body);
  assert.equal((await post(active.origin, 'rooms', token)).status, 200);
  assert.equal((await post(active.origin, 'confirm', token)).status, 200);
  const cliResult = await cli(reviewer.state, ['inbox']);
  assert.equal(cliResult.code, 1);
  assert.match(cliResult.stderr, /An inbox is already running for this state directory/);
  assert.equal((await openCompeting()).status, 409);

  const pullStarted = Promise.withResolvers<void>();
  const resumePull = Promise.withResolvers<void>();
  const fetchRelay = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (...args: Parameters<typeof fetch>) => {
    if (String(args[0]).endsWith('/pull')) {
      pullStarted.resolve();
      await resumePull.promise;
    }
    return fetchRelay(...args);
  });
  const polling = post(active.origin, 'inbox', token);
  try {
    await Promise.race([pullStarted.promise, polling.then(({ body }) => assert.fail(`Poll finished early: ${body}`))]);
    assert.equal((await post(active.origin, 'lock', token)).status, 200);
    assert.equal((await openCompeting()).status, 409);
  } finally {
    resumePull.resolve();
  }
  assert.equal((await polling).status, 401);

  const replacement = await openCompeting();
  assert.equal(replacement.status, 200, replacement.body);
  await second.server[Symbol.asyncDispose]();
  lockInbox(reviewer.state).close();
});

test('a completed web send upload can wait for a relay response beyond the receive timeout', { timeout: 90_000 }, async (t) => {
  const [author] = await fixture(t);
  const { server, url } = await startWeb(author.state);
  close(t, server);
  const { origin, hash } = new URL(url);
  const opened = await post(origin, 'open', hash.slice(1));
  assert.equal(opened.status, 200, opened.body);
  const { token } = JSON.parse(opened.body);
  assert.equal((await post(origin, 'rooms', token)).status, 200);
  assert.equal((await post(origin, 'confirm', token)).status, 200);
  server.headersTimeout = 100;
  server.requestTimeout = 250;

  let sends = 0;
  const fetchRelay = globalThis.fetch;
  t.mock.method(globalThis, 'fetch', async (...args: Parameters<typeof fetch>) => {
    const response = await fetchRelay(...args);
    if (String(args[0]).endsWith('/send')) {
      sends++;
      // Include one full connection timeout check after the receive deadline.
      await delay(1_500);
    }
    return response;
  });
  const sent = await post(origin, 'send', token, JSON.stringify({ alias, requestId: 'slow-relay', type: 'text/plain', text: 'hello' }));
  assert.equal(sent.status, 200, sent.body);
  const receipt = JSON.parse(sent.body);
  assert.equal(receipt.status, 'accepted');
  assert.equal(receipt.seq, 1);
  assert.equal(sends, 1);
});

test('guided setup reserves its directory and allows only one active session', async t => {
  const path = temporary(t);
  const first = await startWeb(path, 'setup');
  close(t, first.server);
  await assert.rejects(startWeb(path, 'setup'), /Setup is already running/);
  using db = openState(path);
  const grants = join(path, 'grants');
  await assert.rejects(initializeHosted(db, path, 'https://relay.example', grants), /Resume with darkband setup/);
  assert.throws(() => initialize(db, 'http://127.0.0.1:1234', grants), /Resume with darkband setup/);
  assert.equal(metadata(db, 'hosted:admin'), undefined);
  assert.equal(existsSync(join(path, 'master.json')), false);
  await first.server[Symbol.asyncDispose]();
  const second = await startWeb(path, 'setup');
  close(t, second.server);
  const { origin, hash } = new URL(second.url);
  const { token } = JSON.parse((await post(origin, 'open', hash.slice(1))).body);
  await assert.rejects(startWeb(path, 'setup'), /Setup is already running/);
  // A workspace mixed by an older build should explain how to recover.
  storeMetadata(db, 'hosted:admin', { relay: 'https://relay.example' });
  const conflict = await post(origin, 'setup', token);
  assert.equal(conflict.status, 409);
  assert.match(conflict.body, /darkband admin/);
});

test('guided setup rejects foreign state, protects secrets and resumes owner publication', async t => {
  const root = temporary(t);
  const path = join(root, 'setup');
  const existing = join(root, 'existing');
  const foreign = await startWeb(existing, 'setup');
  await foreign.server[Symbol.asyncDispose]();
  const swapped = await startWeb(path, 'setup');
  close(t, swapped.server);
  renameSync(path, join(root, 'prior'));
  renameSync(existing, path);
  const link = new URL(swapped.url);
  assert.equal((await post(link.origin, 'open', link.hash.slice(1))).status, 409);
  const agent = temporary(t);
  await enroll(agent);
  await assert.rejects(startWeb(agent, 'setup'), /empty private/);

  let clock = Date.now();
  t.mock.method(Date, 'now', () => clock);
  async function session() {
    const { url, server } = await startWeb(path, 'setup');
    close(t, server);
    const { origin, hash } = new URL(url);
    const launch = hash.slice(1);
    assert.equal((await post(origin, 'open', launch, '{}', { Origin: 'https://other.example' })).status, 403);
    const opened = await post(origin, 'open', launch);
    const { token, setup } = JSON.parse(opened.body);
    assert.equal(setup, true);
    assert.equal((await post(origin, 'open', launch)).status, 401);
    return async (action: string, body = {}, status = 200) => {
      const response = await post(origin, action, token, JSON.stringify(body));
      assert.equal(response.status, status, action + ' ' + response.body.slice(0, 100));
      assert.doesNotMatch(response.body, /masterSeed|adminSeed|revokerSeed/);
      return JSON.parse(response.body);
    };
  }
  const call = await session();
  const relay = 'https://relay.example';
  const options = { label: 'Test', provider: 'standalone', relay, owner: 'alice', policy: 'persistent',
    coHosted: true, allowCoHosted: true };
  assert.equal((await call('setup')).stage, 'new');
  await call('initialize', { ...options, owner: 'everyone' }, 400);
  await call('initialize', { ...options, relay: relay + '/web/' }, 400);
  await call('initialize', { ...options, allowCoHosted: false }, 400);
  assert.equal(existsSync(join(path, 'master.json')), false);
  const initial = await call('initialize', options);
  assert.equal(initial.stage, 'backup');
  await call('backup', { confirmed: true }, 409);
  await call('owner-invite', {}, 400);
  await call('snapshot', {}, 400);
  renameSync(join(path, 'master.json'), join(root, 'offline.json'));
  await call('backup', { confirmed: false }, 400);
  assert.equal((await call('backup', { confirmed: true })).stage, 'deploy');
  await call('deploy', { relay, confirmed: true }, 400);
  let pin: string | undefined;
  let duringPending: (() => Promise<void>) | undefined;
  let proof: ReturnType<typeof prove>;
  const publications: string[] = [];
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    if (url === relay + '/health') return Response.json({ ok: true, version: 'dev', compatibility: 1 }, { headers: {
      'X-Darkband-Event-Revocation': '1', 'X-Darkband-Persistent-Identities': '1',
    } });
    if (url === relay + '/web/') return new Response(pin === undefined ? null : `<meta name="darkband-master" content="${pin}">`);
    if (url === relay + '/v1/hosted/pending') {
      await duringPending?.();
      return Response.json({ proofs: [proof] });
    }
    assert.equal(url, relay + '/v1/hosted/publish');
    publications.push(String(init.body));
    return publications.length === 1 ? Response.json({}, { status: 503 }) : Response.json({ ok: true, version: 1 });
  });
  assert.match((await call('verify', {}, 503)).error, /unavailable.*Retry verification/);
  pin = '0'.repeat(64);
  assert.match((await call('verify', {}, 409)).error, /fingerprint.*does not match/);
  pin = initial.masterHash;
  assert.equal((await call('verify')).stage, 'enroll');
  await call('replace', { instance: initial.instance }, 409);
  const original = (await call('owner-invite')).invite;
  clock += 3601_000;
  await call('owner-invite', {}, 401);
  const resume = await session();
  assert.equal((await resume('setup')).stage, 'enroll');
  await resume('owner-invite', {}, 409);
  const renewed = await resume('replace', { instance: initial.instance });
  assert.equal(renewed.masterHash, pin);
  assert.notEqual(renewed.instance, initial.instance);
  const { invite } = await resume('owner-invite');
  assert.notEqual(invite.grant.nonce, original.grant.nonce);
  assert.equal(invite.grant.agentId, original.grant.agentId);
  proof = prove(invite.grant, generateSigningKeyPair().privateSeed, nowSeconds());
  const confirmation = { instance: renewed.instance, fingerprint: fingerprint(decode(proof.publicKey)) };
  await resume('approve-owner', { ...confirmation, instance: initial.instance }, 400);
  // Simulate a concurrent invitation change while the first proof is in flight.
  {
    using db = openState(path);
    const admin = metadata<{ invites: Invite[] }>(db, 'hosted:admin')!;
    duringPending = async () => setMetadata(db, 'hosted:admin', { ...admin, invites: [original] });
    await assert.rejects(approveHosted(db, [], confirmation.fingerprint), /Initial approval is no longer active/);
    assert.equal(metadata(db, directoryKey), undefined);
    setMetadata(db, 'hosted:admin', admin);
  }
  // Lock while the relay is returning a valid proof. A 401 alone could hide a committed approval.
  duringPending = async () => { await resume('lock'); };
  await resume('approve-owner', confirmation, 401);
  duringPending = undefined;
  {
    using db = openState(path);
    assert.equal(metadata(db, directoryKey), undefined);
    assert.equal(publications.length, 0);
  }
  const reopened = await session();
  assert.equal((await reopened('setup')).stage, 'enroll');
  assert.equal((await reopened('approve-owner', confirmation)).stage, 'publish');
  await reopened('owner-invite', {}, 400);
  await reopened('lock');
  const retry = await session();
  assert.equal((await retry('setup')).stage, 'publish');
  assert.equal((await retry('publish')).stage, 'ready');
  assert.equal(publications.length, 2);
  assert.equal(publications[0], publications[1]);
});

test('agent approvals isolate administrator actions and expire after five minutes', async t => {
  const path = temporary(t);
  await assert.rejects(startWeb(undefined, true), /administrator/);
  {
    using db = openState(path);
    storeMetadata(db, 'hosted:admin', { relay: 'https://relay.example', masterHash: 'a'.repeat(64) });
  }
  let now = performance.now();
  t.mock.method(performance, 'now', () => now);
  const { server, url } = await startWeb(path, true);
  close(t, server);
  const { origin, hash } = new URL(url);
  const launch = hash.slice(1);
  assert.equal((await post(origin, 'open', launch, '{}', { Origin: 'https://relay.example' })).status, 403);
  assert.equal((await post(origin, 'open', launch, '{}', { Origin: 'null' })).status, 403);
  const opened = await post(origin, 'open', launch);
  assert.equal(opened.status, 200);
  const { token } = JSON.parse(opened.body);
  assert.equal((await post(origin, 'open', launch)).status, 401);
  for (const action of ['rooms', 'confirm', 'history', 'inbox', 'send', 'snapshot', 'invite', 'download', 'deny', 'revoke']) {
    assert.equal((await post(origin, action, token)).status, 404);
  }
  assert.equal((await post(origin, 'approve', token, '{}')).status, 400);
  const input = JSON.stringify({ instance: randomId(), fingerprint: 'a'.repeat(64) });
  assert.equal((await post(origin, 'approve', token, input)).status, 409);
  now += 5 * 60 * 1000;
  assert.equal((await post(origin, 'pending', token)).status, 401);
});

test('approval retries keep the reviewed key and recheck the current proof', async t => {
  const path = temporary(t);
  const grants = join(path, 'grants');
  const proofFor = (name: string) => prove(readDocument<Invite>(join(grants, name)).grant,
    generateSigningKeyPair().privateSeed, nowSeconds());
  const digest = (proof: ReturnType<typeof prove>) => fingerprint(decode(proof.publicKey));
  using db = openState(path);
  await initializeHosted(db, path, 'https://relay.example', grants, undefined, undefined, undefined, false, false, false, 'persistent');
  let eventSupport = false;
  let persistentSupport = false;
  let proofs = ['author.json', 'reviewer.json'].map(proofFor);
  let failure: Response | undefined;
  let version = 0;
  t.mock.method(globalThis, 'fetch', async (url: string) => {
    if (url.endsWith('/health')) return new Response(null, { headers: {
      'X-Darkband-Event-Revocation': eventSupport ? '1' : '0',
      'X-Darkband-Persistent-Identities': persistentSupport ? '1' : '0',
    } });
    if (url.endsWith('/publish')) return Response.json({ ok: true, version: ++version });
    assert.equal(url, 'https://relay.example/v1/hosted/pending');
    return failure ?? Response.json({ proofs });
  });
  await assert.rejects(approveHosted(db, proofs.map(digest)), /Upgrade the relay/);
  assert.equal(version, 0);
  eventSupport = true;
  await assert.rejects(approveHosted(db, proofs.map(digest)), /Upgrade the relay for persistent/);
  assert.equal(version, 0);
  persistentSupport = true;
  await approveHosted(db, proofs.map(digest));
  inviteEnrollment(db, 'builder', join(grants, 'builder.json'), true);
  const proof = proofFor('builder.json');
  proofs = [proof];
  const { server, url } = await startWeb(path, true);
  close(t, server);
  const { origin, hash } = new URL(url);
  const { token } = JSON.parse((await post(origin, 'open', hash.slice(1))).body);
  const pending = await post(origin, 'pending', token);
  assert.equal(pending.status, 200, pending.body);
  assert.ok(!pending.body.includes(digest(proof)));
  const approve = () => post(origin, 'approve', token,
    JSON.stringify({ instance: proof.grant.instanceId, fingerprint: digest(proof) }));

  failure = Response.json({ error: 'private_diagnostic' }, { status: 500 });
  const unavailable = await approve();
  assert.equal(unavailable.status, 503);
  assert.ok(!unavailable.body.includes('private_diagnostic'));
  failure = Response.json({ error: 'enrollment_denied' }, { status: 403 });
  const denied = await approve();
  assert.equal(denied.status, 403, denied.body);
  assert.match(denied.body, /denied/);
  failure = undefined;
  proofs = [proofFor('builder.json')];
  const changed = await approve();
  assert.equal(changed.status, 409);
  assert.match(changed.body, /fingerprint.*changed/i);
  assert.equal(version, 1);
  proofs = [proof];
  const accepted = await approve();
  assert.equal(accepted.status, 200, accepted.body);
  assert.equal(version, 2);
  assert.equal((await approve()).status, 409);
});

test('local administrator dashboard manages enrollment and membership without exposing private state', async t => {
  const path = temporary(t);
  const grants = join(path, 'grants');
  const relay = 'https://relay.example';
  using db = openState(path);
  await initializeHosted(db, path, relay, grants, undefined, undefined, undefined, true, true, false, 'persistent');
  await assert.rejects(startWeb(path, 'admin'), /Approve hosted enrollment first/);
  const admin = metadata<{ adminCert: string; adminSeed: string; revokerSeed: string; masterHash: string }>(db, 'hosted:admin')!;
  const { masterSeed } = readDocument<{ masterSeed: string }>(join(path, 'master.json'));
  const proofFor = (invite: Invite) => prove(invite.grant, generateSigningKeyPair().privateSeed, nowSeconds());
  const digest = (proof: ReturnType<typeof prove>) => fingerprint(decode(proof.publicKey));
  const initial = ['author.json', 'reviewer.json'].map(name => proofFor(readDocument<Invite>(join(grants, name))));
  const proofs = new Map(initial.map(proof => [proof.grant.instanceId, proof]));
  const denied = new Set<string>();
  let published = 0;
  let publicationRequests = 0;
  let relayUnavailable = false;
  let failPublication = false;
  let pendingError: string | undefined;
  let denialError: string | undefined;
  let onRecovery: (() => Response) | undefined;
  let onPending: (() => void) | undefined;
  t.mock.method(globalThis, 'fetch', async (url: string, options?: RequestInit) => {
    if (relayUnavailable) return Response.json({ error: 'private_relay_diagnostic' }, { status: 503 });
    if (url === relay + '/health') {
      return Response.json({ ok: true, version: 'v0.1.0-alpha.7', compatibility: 1 }, { headers: {
        'X-Darkband-Event-Revocation': '1', 'X-Darkband-Persistent-Identities': '1',
      } });
    }
    assert.ok(url.startsWith(relay + '/v1/hosted/'));
    const payload = JSON.parse(String(options?.body));
    if (url.endsWith('/publish')) {
      publicationRequests++;
      if (failPublication) return Response.json({ error: 'private_relay_diagnostic' }, { status: 503 });
      published = directoryVersion(payload.directory as Directory);
      return Response.json({ ok: true, version: published });
    }
    if (url.endsWith('/recovery')) {
      assert.deepEqual(Object.keys(JSON.parse(payload.body)), ['adminCert']);
      return onRecovery?.() ?? Response.json({ directory: metadata(db, directoryKey) });
    }
    const input = JSON.parse(payload.body) as { invites: Invite[]; target: number };
    if (url.endsWith('/deny')) {
      if (denialError) return Response.json({ error: denialError }, { status: 403 });
      denied.add(input.invites[input.target].grant.instanceId);
      return Response.json({ ok: true });
    }
    assert.equal(url, relay + '/v1/hosted/pending');
    if (pendingError) return Response.json({ error: pendingError }, { status: 403 });
    onPending?.();
    return Response.json({ proofs: input.invites.map(({ grant }) => proofs.get(grant.instanceId) ?? null) });
  });
  await approveHosted(db, initial.map(digest));
  assert.equal(published, 1);

  let now = performance.now();
  t.mock.method(performance, 'now', () => now);
  const { server, url } = await startWeb(path, 'admin');
  close(t, server);
  const { origin, hash } = new URL(url);
  const launch = hash.slice(1);
  const page = await http(origin, '/', 'GET');
  assert.equal(page.status, 200);
  assert.equal(page.headers['cache-control'], 'no-store');
  assert.match(String(page.headers['content-security-policy'] ?? ''), /frame-ancestors 'none'/);
  assert.ok(!page.body.includes(launch));
  assert.equal((await post(origin, 'open', launch, '{}', { Origin: relay })).status, 403);
  assert.equal((await post(origin, 'open', launch, '{}', { Origin: 'null' })).status, 403);
  const opened = await post(origin, 'open', launch);
  assert.equal(opened.status, 200, opened.body);
  const { token } = JSON.parse(opened.body);
  assert.equal((await post(origin, 'open', launch)).status, 401);
  const locked = await post(origin, 'snapshot', launch);
  assert.equal(locked.status, 401);
  assert.equal(JSON.parse(locked.body).error, 'The administration dashboard is locked.');
  for (const action of ['rooms', 'inbox', 'send', 'renew', 'deploy']) {
    assert.equal((await post(origin, action, token)).status, 404, action);
  }
  const action = (name: string, data = {}) => post(origin, name, token, JSON.stringify(data));
  assert.equal((await action('restore-review')).status, 404);
  const inviteOptions = { revision: published, kind: 'agent', name: 'cancel-me', coHosted: false };
  assert.equal((await action('invite', inviteOptions)).status, 409);
  const success = async (name: string, data = {}) => {
    const response = await action(name, data);
    assert.equal(response.status, 200, response.body);
    assert.equal(response.headers['cache-control'], 'no-store');
    for (const secret of [launch, token, masterSeed, admin.adminSeed, admin.revokerSeed, path, 'private_relay_diagnostic']) {
      assert.ok(!response.body.includes(secret), 'The response must omit private state and diagnostics');
    }
    return JSON.parse(response.body);
  };
  const snapshot = async () => {
    const view = await success('snapshot');
    assert.equal(view.relay, relay);
    assert.equal(view.masterHash, admin.masterHash);
    assert.equal(view.revision, published);
    assert.equal(view.policy, 'persistent');
    assert.equal(view.eventDriven, true);
    assert.equal(view.blocked, null);
    assert.deepEqual(view.health, relayUnavailable ? null : { version: 'v0.1.0-alpha.7', compatibility: 1 });
    return view;
  };

  let savedBackup!: { file: string; key: string; id: string; revision: number };
  const requestBackup = () => action('backup', { revision: published });
  assert.equal((await requestBackup()).status, 409);
  let view = await snapshot();
  assert.equal((await action('backup', { revision: published, key: 'chosen' })).status, 400);
  const author = initial[0].grant.instanceId;
  const nameInput = { revision: view.revision, instance: author };
  const signedDirectory = metadata(db, directoryKey);
  const priorPublications = publicationRequests;
  assert.equal((await post(origin, 'device-name', launch, JSON.stringify({ ...nameInput, name: 'Laptop' }))).status, 401);
  for (const name of [undefined, 7, 'x'.repeat(49), '🖥'.repeat(25), 'Desk\nTop', 'Desk\u202eTop', '\ud800']) {
    assert.equal((await action('device-name', { ...nameInput, name })).status, 400, JSON.stringify(name));
  }
  assert.equal((await action('device-name', { ...nameInput, instance: randomId(), name: 'Laptop' })).status, 409);
  assert.equal((await action('device-name', { ...nameInput, revision: view.revision - 1, name: 'Laptop' })).status, 409);
  assert.deepEqual(await success('device-name', { ...nameInput, name: '  Cafe\u0301 laptop  ' }), { ok: true });
  view = await snapshot();
  assert.deepEqual(view.instances.map((entry: { deviceName?: string }) => entry.deviceName), ['Café laptop', undefined]);
  setMetadata(db, 'dashboard:device-names', { [author]: 'Renamed elsewhere' });
  assert.equal((await action('device-name', { ...nameInput, name: 'Stale rename' })).status, 409);
  view = await snapshot();
  assert.equal(view.instances[0].deviceName, 'Renamed elsewhere');
  const privateDeviceName = '🖥'.repeat(24);
  assert.deepEqual(await success('device-name', { ...nameInput, name: privateDeviceName }), { ok: true });
  view = await snapshot();
  assert.equal(view.instances[0].deviceName, privateDeviceName);
  const instanceList = spawnSync(process.execPath, ['cli/darkband.ts', 'instance', 'list', '--state-dir', path, '--json'], { encoding: 'utf8' });
  assert.equal(instanceList.status, 0, instanceList.stderr);
  assert.equal(JSON.parse(instanceList.stdout)[0].deviceName, undefined);
  const tty = Object.getOwnPropertyDescriptor(process.stderr, 'isTTY');
  const lines: string[] = [];
  const write = process.stderr.write.bind(process.stderr);
  const capture = t.mock.method(process.stderr, 'write', (text: string, callback: () => void) => {
    if (!String(text).startsWith('Darkband backup ')) return write(text, callback);
    lines.push(text);
    callback();
    return true;
  });
  try {
    Object.defineProperty(process.stderr, 'isTTY', { configurable: true, value: false });
    const redirected = await requestBackup();
    assert.equal(redirected.status, 409);
    assert.match(redirected.body, /interactive terminal/);
    Object.defineProperty(process.stderr, 'isTTY', { configurable: true, value: true });
    storeMetadata(db, 'hosted:admin-rotation', { seed: 'pending' });
    const pending = await requestBackup();
    assert.equal(pending.status, 409);
    assert.match(pending.body, /rotation/);
    db.prepare("DELETE FROM metadata WHERE name = 'hosted:admin-rotation'").run();
    const keys = new Set<string>();
    for (let index = 0; index < 2; index++) {
      const response = await success('backup', { revision: published });
      assert.deepEqual(Object.keys(response).sort(), ['file', 'id']);
      const file = Buffer.from(response.file, 'base64');
      assert.equal(response.id, digestFile('sha256', file).slice(0, 16));
      assert.equal(lines.length, index + 1);
      const match = /^Darkband backup ([a-f0-9]{16}) recovery key: ([a-f0-9]{64})\n$/.exec(lines[index]);
      assert.ok(match);
      const [, id, key] = match;
      assert.equal(id, response.id);
      assert.ok(!JSON.stringify(response).includes(key));
      keys.add(key);
      if (index) continue;
      savedBackup = { file: response.file, key, id, revision: published };
      // Read the documented format independently and reconstruct an isolated workspace.
      const header = Buffer.from('Darkband-admin-v1\n');
      const offset = header.length + 12;
      const cipher = createDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), file.subarray(header.length, offset));
      cipher.setAAD(header);
      cipher.setAuthTag(file.subarray(-16));
      const plaintext = Buffer.concat([cipher.update(file.subarray(offset, -16)), cipher.final()]).toString();
      assert.ok(!plaintext.includes(masterSeed) && !plaintext.includes(path));
      assert.ok(!plaintext.includes(privateDeviceName));
      const { records } = JSON.parse(plaintext);
      using copy = openState(temporary(t));
      for (const [name, value] of Object.entries(records)) storeMetadata(copy, name, value);
      assert.deepEqual(metadata(copy, 'hosted:admin'), admin);
      assert.deepEqual(metadata(copy, directoryKey), metadata(db, directoryKey));
      assert.equal(metadata(copy, publicationKey), published);
      await t.test('recovery requires a scoped denial list for pending invitations', async t => {
        const directory = metadata<Directory>(copy, directoryKey)!;
        const [keep, drop] = ['keep', 'drop'].map(name => createInvitation(copy, name, true, false, false));
        const records = backupRecords(copy, directory, () => {})!;
        const backup = { records, relay, masterHash: admin.masterHash, id, revision: published, createdAt: nowSeconds() };
        let reply = Response.json({ directory });
        t.mock.method(globalThis, 'fetch', async () => reply);
        const recover = () => recoveryDirectory(backup, published);
        const upgrade = { status: 409, message: /update the relay to the same release as the CLI and retry/i };
        await assert.rejects(recover, upgrade);
        reply = Response.json({ directory, denied: 'invalid' });
        await assert.rejects(recover, upgrade);
        reply = Response.json({ error: 'invalid_request' }, { status: 400 });
        await assert.rejects(recover, upgrade);
        const denied = drop.grant.instanceId;
        for (const ids of [[randomId()], [denied, denied, denied]]) {
          reply = Response.json({ directory, denied: ids });
          await assert.rejects(recover, { status: 409 });
        }
        reply = Response.json({ directory, denied: [denied] });
        assert.deepEqual((await recover()).invitations.map(entry => entry.invite), [keep]);
      });
      const from = join(path, 'download.dbak');
      writeFileSync(from, file);
      const verify = (input: string) => spawnSync(process.execPath, ['cli/darkband.ts', 'backup', 'verify', '--from', from],
        { input: input + '\n', encoding: 'utf8', timeout: 15000 });
      const result = verify(key);
      assert.equal(result.status, 0, result.stderr);
      assert.ok(result.stdout.includes(id) && result.stdout.includes(admin.masterHash));
      assert.ok(!(result.stdout + result.stderr).includes(key));
      if (process.platform !== 'win32') {
        const interactive = spawnSync(process.env.PYTHON || 'python3',
          ['test/fixtures/backup-terminal.py', process.execPath, from, id], { input: key, encoding: 'utf8', timeout: 30000 });
        assert.equal(interactive.status, 0, interactive.stderr);
      }
      assert.equal(verify('0'.repeat(64)).status, 1);
      file[offset] ^= 1;
      writeFileSync(from, file);
      assert.equal(verify(key).status, 1);
    }
    assert.equal(keys.size, 2);

    // Expire a separate session between preparing the ciphertext and the final HTTP authorization check.
    const other = await startWeb(path, 'admin');
    close(t, other.server);
    const target = new URL(other.url);
    const session = JSON.parse((await post(target.origin, 'open', target.hash.slice(1))).body).token;
    const reopened = await post(target.origin, 'snapshot', session);
    assert.equal(reopened.status, 200, reopened.body);
    assert.equal(JSON.parse(reopened.body).instances[0].deviceName, privateDeviceName);
    const encodeBuffer = Buffer.prototype.toString;
    const encoding = t.mock.method(Buffer.prototype, 'toString', function (this: Buffer, ...args: Parameters<typeof encodeBuffer>) {
      if (args[0] === 'base64' && this.indexOf('Darkband-admin-v1\n') === 0) {
        queueMicrotask(() => { now += 5 * 60 * 1000; });
      }
      return encodeBuffer.apply(this, args);
    });
    const expired = await post(target.origin, 'backup', session, JSON.stringify({ revision: published }));
    encoding.mock.restore();
    now -= 5 * 60 * 1000;
    assert.equal(expired.status, 401);
    assert.equal(lines.length, 2);

    // Once the server commits the 200, expiry must not strand the encrypted file.
    const delivered = await startWeb(path, 'admin');
    close(t, delivered.server);
    const url = new URL(delivered.url);
    const credential = JSON.parse((await post(url.origin, 'open', url.hash.slice(1))).body).token;
    assert.equal((await post(url.origin, 'snapshot', credential)).status, 200);
    delivered.server.once('request', (_, response) => {
      response.once('finish', () => { now += 5 * 60 * 1000; });
    });
    const saved = await post(url.origin, 'backup', credential, JSON.stringify({ revision: published }));
    assert.equal(saved.status, 200);
    assert.equal((await post(url.origin, 'snapshot', credential)).status, 401);
    now -= 5 * 60 * 1000;
    assert.equal(lines.length, 3);
    assert.ok(lines[2].startsWith('Darkband backup ' + JSON.parse(saved.body).id + ' recovery key: '));
  } finally {
    capture.mock.restore();
    if (tty) Object.defineProperty(process.stderr, 'isTTY', tty);
    else Reflect.deleteProperty(process.stderr, 'isTTY');
  }
  assert.deepEqual(view.instances.map((instance: { role: string }) => instance.role), ['author', 'reviewer']);
  assert.deepEqual(view.invitations, []);
  assert.equal((await action('invite', { ...inviteOptions, output: path })).status, 400);
  assert.deepEqual(await success('device-name', { ...nameInput, name: '   ' }), { ok: true });
  view = await snapshot();
  assert.equal(view.instances[0].deviceName, undefined);
  assert.deepEqual(metadata(db, directoryKey), signedDirectory);
  assert.equal(publicationRequests, priorPublications);
  await setSenderQuarantine(db, author, 'quarantine');
  assert.equal(published, view.revision + 1);
  assert.equal((await action('backup', { revision: view.revision })).status, 409);
  assert.equal((await action('revoke', { revision: view.revision, instance: author })).status, 409);
  view = await snapshot();
  assert.equal(view.instances.find((entry: { instance_id: string }) => entry.instance_id === author).quarantined, true);
  const enrollFromDashboard = async (kind: 'human' | 'instance', name: string) => {
    let { revision } = await snapshot();
    const { instance } = await success('invite', { revision, kind, name, coHosted: true });
    const waiting = await snapshot();
    revision = waiting.revision;
    assert.equal(waiting.invitations.length, 1);
    assert.equal(waiting.invitations[0].instance, instance);
    assert.equal(waiting.invitations[0].kind, 'human');
    assert.equal(waiting.invitations[0].additional, kind === 'instance');
    assert.equal(waiting.invitations[0].coHosted, true);
    assert.equal(waiting.invitations[0].ready, false);
    const { invite } = await success('download', { revision, instance }) as { invite: Invite };
    assert.equal(invite.grant.instanceId, instance);
    assert.equal(invite.grant.coHosted, true);
    assert.equal(invite.grant.kind, 'human');
    assert.ok(!JSON.stringify(waiting).includes(invite.grant.nonce));
    const proof = proofFor(invite);
    proofs.set(instance, proof);
    const submitted = await snapshot();
    assert.equal(submitted.invitations[0].ready, true);
    const keyFingerprint = digest(proof);
    assert.ok(!JSON.stringify(submitted).includes(keyFingerprint));
    assert.equal((await action('approve', { revision, instance, fingerprint: 'f'.repeat(64) })).status, 409);
    revision = (await snapshot()).revision;
    if (kind === 'instance') {
      // Reproduce the state left by another publisher between staging and the dashboard's next read.
      db.exec(`CREATE TRIGGER finish_approval AFTER INSERT ON metadata WHEN NEW.name = '${enrollmentPublicationKey}'
        BEGIN
          UPDATE metadata SET value = NEW.value WHERE name = '${directoryKey}';
          UPDATE metadata SET value = '${revision + 1}' WHERE name = '${publicationKey}';
          DELETE FROM metadata WHERE name = NEW.name;
        END`);
    }
    await success('approve', { revision, instance, fingerprint: keyFingerprint });
    if (kind === 'instance') {
      db.exec('DROP TRIGGER finish_approval');
      assert.equal(published, revision, 'the dashboard must not republish a cleared draft');
      published = revision + 1;
    }
    const enrolled = await snapshot();
    assert.deepEqual(enrolled.invitations, []);
    assert.ok(enrolled.instances.some((entry: { instance_id: string; status: string; kind: string }) =>
      entry.instance_id === instance && entry.status === 'active' && entry.kind === 'human'));
    return invite.grant;
  };
  const human = await enrollFromDashboard('human', 'operator-human');
  const sibling = await enrollFromDashboard('instance', 'operator-human');
  assert.equal(sibling.agentId, human.agentId);
  assert.notEqual(sibling.instanceId, human.instanceId);

  view = await snapshot();
  await success('device-name', { revision: view.revision, instance: sibling.instanceId, name: 'Second browser' });
  view = await snapshot();
  const siblingNames = view.instances.filter((entry: { agent_id: string }) => entry.agent_id === human.agentId)
    .map((entry: { instance_id: string; deviceName?: string }) => [entry.instance_id, entry.deviceName]);
  assert.deepEqual(siblingNames, [[human.instanceId, undefined], [sibling.instanceId, 'Second browser']]);
  const { instance: cancel } = await success('invite', { ...inviteOptions, revision: view.revision });
  assert.equal((await action('deny', { revision: view.revision, instance: cancel })).status, 409);
  proofs.set(cancel, initial[0]);
  assert.equal((await action('snapshot')).status, 503, 'reject a proof for the wrong grant');
  proofs.delete(cancel);
  pendingError = 'unauthorized';
  assert.equal((await action('snapshot')).status, 503);
  assert.equal((await action('deny', { revision: view.revision, instance: cancel })).status, 409);
  for (const code of ['enrollment_expired', 'agent_revoked']) {
    pendingError = code;
    assert.deepEqual((await snapshot()).invitations, []);
  }
  pendingError = undefined;
  for (const code of ['enrollment_expired', 'enrollment_denied']) {
    denialError = code;
    const { revision } = await snapshot();
    const result = await action('deny', { revision, instance: cancel });
    assert.equal(result.status, 403);
    assert.match(JSON.parse(result.body).error, code === 'enrollment_expired' ? /invitation expired/i : /invitation was denied/i);
  }
  denialError = undefined;
  relayUnavailable = true;
  const unavailable = await snapshot();
  assert.equal(unavailable.invitations[0].instance, cancel);
  assert.equal(unavailable.invitations[0].ready, null);
  const unconfirmed = await action('deny', { revision: unavailable.revision, instance: cancel });
  assert.equal(unconfirmed.status, 503);
  assert.ok(!unconfirmed.body.includes('private_relay_diagnostic'));
  assert.equal(denied.has(cancel), false);
  relayUnavailable = false;
  view = await snapshot();
  await success('deny', { revision: view.revision, instance: cancel });
  view = await snapshot();
  assert.ok(denied.has(cancel));
  assert.deepEqual(view.invitations, []);
  const history = metadata<{ invite: Invite; denied?: true }[]>(db, 'hosted:sibling-invites')!;
  const expired = { ...history[0].invite, grant: { ...history[0].invite.grant, instanceId: randomId(), expiresAt: nowSeconds() - 1 } };
  setMetadata(db, 'hosted:sibling-invites', [...history, ...Array(100).fill({ invite: expired })]);
  const compact = backupRecords(db, metadata<Directory>(db, directoryKey)!, () => {});
  assert.deepEqual(compact?.['hosted:sibling-invites'], [], 'omit approved, denied and expired invitations');
  setMetadata(db, 'hosted:sibling-invites', history);
  assert.equal((await action('download', { revision: view.revision, instance: cancel })).status, 409);

  const change = async (name: string, data: object) => {
    const { revision } = await snapshot();
    await success(name, { revision, ...data });
    const updated = await snapshot();
    assert.equal(updated.revision, revision + 1);
    return updated.instances;
  };
  type Member = { instance_id: string; status: string; quarantined: boolean; identityRevoked: boolean };
  const find = (instances: Member[], instance: string) => instances.find(entry => entry.instance_id === instance)!;
  const instance = sibling.instanceId;
  const beforeQuarantine = await snapshot();
  failPublication = true;
  const pendingQuarantine = await action('quarantine', { revision: beforeQuarantine.revision, instance });
  assert.equal(pendingQuarantine.status, 503);
  assert.ok(!pendingQuarantine.body.includes('private_relay_diagnostic'));
  assert.equal(published, beforeQuarantine.revision);
  const blocked = await success('snapshot');
  assert.match(blocked.blocked, /publication pending/i);
  assert.equal(blocked.revision, beforeQuarantine.revision + 1);
  assert.equal((await action('release', { revision: blocked.revision, instance })).status, 409);
  failPublication = false;
  await publishHosted(db);
  const recovered = await snapshot();
  assert.equal(recovered.revision, blocked.revision);
  assert.equal(find(recovered.instances, instance).quarantined, true);
  assert.equal(find(await change('release', { instance }), instance).quarantined, false);
  assert.equal(find(await change('revoke', { instance }), instance).status, 'revoked');
  const members = await change('revoke-agent', { agent: human.agentId });
  for (const id of [human.instanceId, sibling.instanceId]) {
    assert.equal(find(members, id).status, 'revoked');
    assert.equal(find(members, id).identityRevoked, true);
  }

  await t.test('guided restore verifies the key, catches up revocations and refuses overwrite', async t => {
    const root = temporary(t);
    const service = await startWeb(root, 'setup');
    close(t, service.server);
    const target = new URL(service.url);
    const session = JSON.parse((await post(target.origin, 'open', target.hash.slice(1))).body).token;
    const call = async (action: string, input = {}, status = 200) => {
      const result = await post(target.origin, action, session, JSON.stringify(input));
      assert.equal(result.status, status, result.body);
      for (const secret of [savedBackup.key, admin.adminSeed, admin.revokerSeed, masterSeed, savedBackup.file]) {
        assert.ok(!result.body.includes(secret));
      }
      return JSON.parse(result.body);
    };
    assert.equal((await call('setup')).stage, 'new');
    using restored = openState(root);
    const original = Object.getOwnPropertyDescriptor(process, 'stdin')!;
    const terminal = new PassThrough();
    let raw = false;
    let enter = savedBackup.key;
    Object.assign(terminal, { isTTY: true, setRawMode(enabled: boolean) {
      raw = enabled;
      if (enabled && enter) setImmediate(() => terminal.write(enter + '\r'));
    } });
    Object.defineProperty(process, 'stdin', { configurable: true, value: terminal });
    Object.defineProperty(process.stderr, 'isTTY', { configurable: true, value: true });
    t.after(() => {
      Object.defineProperty(process, 'stdin', original);
      if (tty) Object.defineProperty(process.stderr, 'isTTY', tty);
      else Reflect.deleteProperty(process.stderr, 'isTTY');
      terminal.destroy();
    });
    const upload = { file: savedBackup.file };
    const confirm = { id: savedBackup.id, retired: true, fingerprint: admin.masterHash, minimum: savedBackup.revision };
    await call('restore', confirm, 400);
    await call('restore-review', { file: 'bad' }, 400);
    enter = '0'.repeat(64);
    await call('restore-review', upload, 409);
    assert.equal(raw, false);
    enter = savedBackup.key;
    const reviewed = await call('restore-review', upload);
    assert.equal(raw, false);
    assert.equal(reviewed.stage, 'restore');
    assert.ok(!Object.hasOwn(reviewed, 'masterHash'));
    assert.deepEqual(await call('setup'), reviewed);
    assert.equal(reviewed.revision, savedBackup.revision);
    assert.equal((await call('restore-cancel')).stage, 'new');
    await call('restore', confirm, 400);
    await call('restore-review', upload);
    await call('restore', { ...confirm, retired: false }, 400);
    await call('restore', { ...confirm, minimum: 0 }, 400);
    await call('restore', { ...confirm, fingerprint: '0'.repeat(64) }, 409);
    await call('restore', { ...confirm, minimum: published + 1 }, 409);
    relayUnavailable = true;
    await call('restore', confirm, 409);
    relayUnavailable = false;
    onRecovery = () => Response.json({ error: 'rotation_pending' }, { status: 409 });
    assert.match((await call('restore', confirm, 409)).error, /rotation is pending/i);

    // Same authority and revision, independently valid signatures, different room genesis.
    const at = nowSeconds();
    const fork = await createDirectory(await issueWithAdmin(decode(admin.adminCert), decode(admin.adminSeed),
      decode(admin.revokerSeed), initial.map(p => p.grant), initial, at, 0, undefined, true, true, true), admin, at);
    await verifyDirectory(fork, admin.masterHash, at);
    assert.equal(directoryVersion(fork), savedBackup.revision);
    onRecovery = () => Response.json({ directory: fork });
    await call('restore', confirm, 409);
    assert.equal(metadata(restored, 'hosted:admin'), undefined);

    onRecovery = () => {
      storeMetadata(restored, 'concurrent', true);
      return Response.json({ directory: metadata(db, directoryKey) });
    };
    await call('restore', confirm, 409);
    onRecovery = undefined;
    assert.equal(metadata(restored, 'hosted:admin'), undefined);
    restored.prepare("DELETE FROM metadata WHERE name = 'concurrent'").run();
    const complete = await call('restore', { ...confirm, minimum: published });
    assert.equal(complete.stage, 'restored');
    assert.equal(complete.masterHash, admin.masterHash);
    assert.equal(complete.revision, published);
    assert.ok(complete.revision > savedBackup.revision);
    assert.deepEqual(metadata(restored, 'hosted:admin'), admin);
    assert.deepEqual(metadata(restored, directoryKey), metadata(db, directoryKey));
    assert.equal(metadata(restored, publicationKey), published);
    assert.equal(existsSync(join(root, 'master.json')), false);
    const current = await call('snapshot');
    assert.equal(find(current.instances, instance).status, 'revoked');
    assert.ok((await call('invite', { ...inviteOptions, revision: published, name: 'after-recovery' })).instance);
    await call('restore-review', upload, 409);

    const aborted = await startWeb(temporary(t), 'setup');
    close(t, aborted.server);
    const link = new URL(aborted.url);
    const auth = JSON.parse((await post(link.origin, 'open', link.hash.slice(1))).body).token;
    await post(link.origin, 'setup', auth);
    enter = '';
    const prompt = post(link.origin, 'restore-review', auth, JSON.stringify(upload));
    for (let i = 0; i < 100 && !raw; i++) await delay(10);
    assert.equal(raw, true);
    assert.equal((await post(link.origin, 'lock', auth)).status, 200);
    assert.equal((await prompt).status, 401);
    assert.equal(raw, false);
  });

  view = await snapshot();
  const { instance: expiring } = await success('invite', { revision: view.revision, kind: 'agent', name: 'expiring', coHosted: false });
  view = await snapshot();
  const { invite } = await success('download', { revision: view.revision, instance: expiring }) as { invite: Invite };
  const proof = proofFor(invite);
  proofs.set(expiring, proof);
  view = await snapshot();
  assert.equal(view.invitations[0].ready, true);
  onPending = () => { now += 5 * 60 * 1000; };
  assert.equal((await action('approve', { revision: view.revision, instance: expiring, fingerprint: digest(proof) })).status, 401);
  assert.equal(published, view.revision);
  assert.equal((await action('snapshot')).status, 401);
});
