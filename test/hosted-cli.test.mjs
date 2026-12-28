import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, closeSync, existsSync, openSync, readFileSync, readdirSync, renameSync,
  unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createSecureServer } from 'node:https';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { createInvitation, dashboardRoster, inviteEnrollment, pendingEnrollments } from '../cli/hosted-admin.ts';
import { createHostedRoom } from '../cli/hosted-rooms.ts';
import { authenticatedHostedRequest, hostedRequest, request } from '../cli/http.ts';
import { randomId, requireEnrollment } from '../cli/provision.ts';
import { metadata, openState, SESSION_AGE, setMetadata } from '../cli/state.ts';
import { certificateMetadata, CLOCK_SKEW, MAX_HISTORICAL_AGE, signRevocations } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, sign } from '../src/crypto/mldsa.ts';
import { parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { verifyPrekey } from '../src/crypto/prekey.ts';
import { createDirectory, directoryAdmin, directoryBaseline, directoryCertificate, directoryDeadlines, directoryRotation, directoryVersion, reviseDirectory, sameDirectory, verifyDirectory } from '../src/directory.ts';
import { invite } from '../src/enrollment.ts';
import { authenticate, decode, encode, issueWithAdmin, prove } from '../src/local.ts';
import { membershipId } from '../src/membership.ts';
import { childProcess, eventually, initializedMasterPin, startWorkerd, workspace } from './fixtures/hosted-cli.mjs';

const relayScript = fileURLToPath(new URL('../relay/serve.mjs', import.meta.url));
const seconds = () => Math.floor(Date.now() / 1000);
const admin = ['--state-dir', 'admin'];
const author = ['--state-dir', 'author'];
const reviewer = ['--state-dir', 'reviewer'];
const fingerprint = /Enrollment key SHA-256 ([a-f0-9]{64})/;
const send = (state, id) => [...state, 'send', 'review', '--request-id', id, '--json'];
const jsonType = ['--type', 'application/json'];
const inbox = (state) => [...state, 'inbox', '--json'];
const install = (state, path) => [...state, 'cert', 'install', '--from', path];

const binary = process.env.DARKBAND_BIN;
const workerBundle = process.env.DARKBAND_WORKER_BUNDLE;
const transport = workerBundle ? ' over HTTPS against the built Worker' : '';

async function buildLoopbackWorker() {
  const { outputFiles: [{ text }] } = await build({
    entryPoints: [fileURLToPath(new URL('../relay/worker.mjs', import.meta.url))],
    external: ['cloudflare:workers'], define: { DARKBAND_LOOPBACK_RELAY: 'true' },
    bundle: true, format: 'esm', write: false,
  });
  return text;
}

async function clockedHosted(t, { offlineMaster, allowCoHosted, allowHumans, identityPolicy, dailyRefresh = true } = {}) {
  const harness = await workspace(t);
  const { cwd, origin, launch, cli } = harness;
  const clock = join(cwd, 'clock');
  const bundle = await buildLoopbackWorker();
  let now = seconds();
  const setTime = (value) => {
    now = value;
    writeFileSync(clock + '.next', String(now));
    renameSync(clock + '.next', clock);
  };
  setTime(now);
  const run = (args, options) => cli(args, { ...options, clock });
  const start = (args, env) => launch(args, { env, clock });
  const pin = await initializedMasterPin(start([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants',
    ...(dailyRefresh ? ['--daily-refresh'] : []), ...(allowCoHosted ? ['--allow-co-hosted'] : []),
    ...(allowHumans ? ['--allow-humans'] : []), ...(identityPolicy ? ['--identity-policy', identityPolicy] : [])]));
  const master = join(cwd, 'admin/master.json');
  if (offlineMaster) renameSync(master, join(cwd, offlineMaster));
  else unlinkSync(master);
  const startRelay = () => startWorkerd(harness, bundle, pin, { now });
  const relay = await startRelay();
  const agents = [author, reviewer].map((state) => start([...state, 'enroll', '--from', `grants/${state[1]}.json`, '--as', 'review']));
  const [[, authorKey], [, reviewerKey]] = await Promise.all(agents.map((agent) => agent.match('stderr', fingerprint)));
  await eventually(async () => JSON.parse(await run([...admin, 'pending'])).every(({ fingerprint }) => fingerprint),
    'Enrollment proofs did not arrive');
  await run([...admin, 'approve', '--author', authorKey, '--reviewer', reviewerKey]);
  for (const { status, stderr } of await Promise.all(agents.map(({ done }) => done))) assert.equal(status, 0, stderr);
  return { ...harness, run, start, setTime, startRelay, relay, pin };
}

async function inviteAndApprove({ cwd, meta, run, start }, state, file, { name = 'reviewer', newAgent = false, coHosted = false } = {}) {
  const scope = newAgent ? 'agent' : 'instance';
  const id = (await run([...admin, scope, 'invite', name, '--out', file, ...(coHosted ? ['--co-hosted'] : [])])).trim();
  const enrollment = start([...state, 'enroll', '--from', file, '--as', 'review']);
  const [, digest] = await enrollment.match('stderr', fingerprint);
  await eventually(async () => JSON.parse(await run([...admin, scope, 'pending']))
    .some(({ instance_id, fingerprint }) => instance_id === id && fingerprint === digest), 'Enrollment proof did not arrive');
  await run([...admin, scope, 'approve', '--fingerprint', digest, '--', id]);
  const { status, stderr } = await enrollment.done;
  assert.equal(status, 0, stderr);
  const { proof, seed } = meta(state[1], 'hosted:enrollment');
  const invitation = JSON.parse(readFileSync(join(cwd, file)));
  return { id, proof, seed, invitation };
}

test('hosted CLI handles denial after a day without refreshing a new organization', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const { origin, meta, run, setTime, startRelay, relay } = await clockedHosted(t, { dailyRefresh: false });
  const directory = () => meta('admin', 'hosted:admin-directory');
  const initial = directory();
  assert.equal(directoryVersion(initial), 1);
  assert.equal(directoryDeadlines(initial).eventDriven, true);
  await run([...admin, 'signer', 'init', '--out', 'signer'],
    { failure: /does not use a refresh signer workspace/i });
  await run([...admin, 'init', '--remote', '--daily-refresh', '--relay', origin, '--out', 'grants'],
    { failure: /event-driven/i });

  await relay.stop();
  setTime(directoryDeadlines(initial).issuedAt + 86401);
  await startRelay();
  const body = 'Delivered more than a day after initial approval';
  await run([...admin, 'refresh'], { failure: /event-driven/i });
  await run(send(author, 'after-day'), { input: body });
  assert.equal(JSON.parse(await run(inbox(reviewer))).body, body);
  assert.ok(sameDirectory(directory(), initial));
  await run([...admin, 'revoke', 'reviewer']);
  const revoked = directory();
  assert.equal(directoryVersion(revoked), directoryVersion(initial) + 1);
  assert.equal(meta('admin', 'hosted:published-version'), directoryVersion(revoked));
  const { list, signer, eventDriven } = directoryDeadlines(revoked);
  assert.equal(eventDriven, true);
  assert.equal(list, signer);
  await run(inbox(reviewer), { failure: /revoked/i });
});

test('hosted CLI handles denial of scheduled refresh and recovers event lists at cutoff and after expiry', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const { meta, run, setTime, startRelay, relay } = await clockedHosted(t, { dailyRefresh: false });
  const directory = () => meta('admin', 'hosted:admin-directory');
  let current = relay;
  for (const offset of [-CLOCK_SKEW, 1]) {
    const before = directory();
    const { list } = directoryDeadlines(before);
    await current.stop();
    setTime(list + offset);
    current = await startRelay();
    await run([...admin, 'refresh', '--follow'], { failure: /event-driven/i });
    await run([...admin, 'refresh']);
    const recovered = directory();
    const deadlines = directoryDeadlines(recovered);
    assert.equal(directoryVersion(recovered), directoryVersion(before) + 1);
    assert.equal(meta('admin', 'hosted:published-version'), directoryVersion(recovered));
    assert.equal(deadlines.eventDriven, true);
    assert.equal(deadlines.list, deadlines.signer);
    assert.ok(deadlines.list > list);

    // Refresh restores the directory only. Both 30-day instance certificates have expired.
    for (const state of [author, reviewer]) {
      const file = `${state[1]}-${list}.json`;
      await run([...admin, 'renew', state[1], '--out', file]);
      await run(install(state, file));
    }
    await run(inbox(reviewer)); // Replenish expired one-time prekeys before sending.
    const body = `Recovered after list ${list}`;
    await run(send(author, `recovered-${list}`), { input: body });
    assert.equal(JSON.parse(await run(inbox(reviewer))).body, body);
  }
});

test('hosted CLI handles denial and keeps persistent identities usable after two years', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const offlineMaster = 'offline-master.json';
  const { origin, meta, run, start, setTime, startRelay, relay } = await clockedHosted(t, {
    offlineMaster, identityPolicy: 'persistent', dailyRefresh: false,
  });
  const directory = () => meta('admin', 'hosted:admin-directory');
  const initial = directory();
  const { persistent, issuedAt } = directoryDeadlines(initial);
  assert.equal(persistent, true);
  const init = ['init', '--remote', '--relay', origin, '--out', 'grants', '--identity-policy'];
  await run([...admin, ...init, 'strict'], { failure: /different identity policy/i });
  await run(['--state-dir', 'invalid', ...init, 'invalid'], { failure: /identity-policy/i });
  await run(['--state-dir', 'invalid', ...init, 'persistent', '--daily-refresh'], { failure: /daily-refresh/i });
  await run([...admin, 'signer', 'init', '--out', 'signer'], { failure: /refresh signer/i });

  await relay.stop();
  setTime(issuedAt + 2 * 365 * 86400);
  await startRelay();
  await run([...admin, 'refresh'], { failure: /persistent/i });
  await run([...admin, 'renew', 'reviewer', '--out', 'renewal.json'], { failure: /persistent/i });
  await run([...admin, 'renew', '--due']);
  await run(inbox(reviewer)); // Replenish expired one-time prekeys before sending.
  const body = 'Delivered two years after initial approval';
  await run(send(author, 'after-two-years'), { input: body });
  assert.equal(JSON.parse(await run(inbox(reviewer))).body, body);
  assert.ok(sameDirectory(directory(), initial));
  assert.ok(sameDirectory(meta('reviewer', 'hosted:accepted-directory'), initial));

  await run([...admin, 'revoke', 'reviewer']);
  const revoked = directory();
  assert.equal(directoryVersion(revoked), directoryVersion(initial) + 1);
  await run(inbox(reviewer), { failure: /revoked/i });
  const preparation = start([...admin, 'admin', 'prepare', '--out', 'request.json']);
  const [, digest] = await preparation.match('stderr', /Administrator rotation request SHA-256 ([a-f0-9]{64})/i);
  assert.equal((await preparation.done).status, 0);
  await run(['admin', 'sign', '--from', 'request.json', '--master', offlineMaster, '--fingerprint', digest, '--out', 'cert.json']);
  await run([...admin, 'admin', 'install', '--from', 'cert.json']);
  const rotated = directory();
  assert.notEqual(directoryAdmin(rotated), directoryAdmin(revoked));
  assert.equal(directoryDeadlines(rotated).persistent, true);
  assert.equal(await run(inbox(author)), '');
  assert.ok(sameDirectory(meta('author', 'hosted:accepted-directory'), rotated));
  await run(inbox(reviewer), { failure: /revoked/i });
});

test('an unpublished renewal blocks administrator rotation preparation and installation', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const offlineMaster = 'offline-master.json';
  const { cwd, meta, run, start } = await clockedHosted(t, { offlineMaster });
  const prepare = (path) => [...admin, 'admin', 'prepare', '--out', path];
  const child = start(prepare('request.json'));
  const [, digest] = await child.match('stderr', /Administrator rotation request SHA-256 ([a-f0-9]{64})/i);
  assert.equal((await child.done).status, 0);
  await run(['admin', 'sign', '--from', 'request.json', '--master', offlineMaster, '--fingerprint', digest, '--out', 'cert.json']);
  const gate = join(cwd, 'renewal-gate');
  writeFileSync(gate, '503');
  await run([...admin, 'renew', 'reviewer', '--out', 'renewal.json'], {
    env: { DARKBAND_TEST_PUBLISH_GATE: gate }, failure: /HTTP 503/,
  });
  const staged = meta('admin', 'hosted:admin-directory');
  const published = meta('admin', 'hosted:published-version');
  assert.ok(directoryVersion(staged) > published);
  const failure = /Run publish to resolve the staged directory/;
  await t.test('prepare is blocked', () => run(prepare('blocked-request.json'), { failure }));
  await t.test('install is blocked', () => run([...admin, 'admin', 'install', '--from', 'cert.json'], {
    env: { DARKBAND_TEST_PUBLISH_GATE: gate }, failure,
  }));
  assert.ok(sameDirectory(meta('admin', 'hosted:admin-directory'), staged), 'The unpublished renewal must remain staged');
  assert.equal(meta('admin', 'hosted:published-version'), published);
});

test('hosted CLI recovers a rejected administrator rotation claim after a competing directory publication', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const offlineMaster = 'offline-master.json';
  const { cwd, origin, pin, meta, cli, run, start, setTime } = await clockedHosted(t, { offlineMaster });
  const signer = ['--state-dir', 'signer', 'signer', 'refresh'];
  await run([...admin, 'signer', 'init', '--out', 'signer']);
  const prepare = start([...admin, 'admin', 'prepare', '--out', 'request.json']);
  const [, digest] = await prepare.match('stderr', /Administrator rotation request SHA-256 ([a-f0-9]{64})/i);
  assert.equal((await prepare.done).status, 0);
  await run(['admin', 'sign', '--from', 'request.json', '--master', offlineMaster, '--fingerprint', digest, '--out', 'cert.json']);
  const installRotation = [...admin, 'admin', 'install', '--from', 'cert.json'];
  const directoryKey = 'hosted:admin-directory';
  const publishedKey = 'hosted:published-version';
  const claimKey = 'hosted:rotation-claim';
  const current = () => meta('signer', directoryKey);
  function assertPublished(directory) {
    for (const state of ['admin', 'signer']) {
      assert.equal(meta(state, claimKey), undefined, state);
      assert.ok(sameDirectory(meta(state, directoryKey), directory), state);
      assert.equal(meta(state, publishedKey), directoryVersion(directory), state);
    }
  }
  const before = current();
  const old = meta('admin', 'hosted:admin');
  const { seed } = meta('admin', 'hosted:admin-rotation');
  const { adminCert } = JSON.parse(readFileSync(join(cwd, 'cert.json')));
  const now = directoryDeadlines(before).issuedAt;
  const rotationBase = (signingSeed, at = now) => authenticatedHostedRequest(origin, 'rotation-base', { adminCert }, signingSeed, at);
  const competingAt = now + 60;
  const competing = await reviseDirectory(before, old, 'refresh', undefined, competingAt);
  const gate = join(cwd, 'claim-gate');
  const claimGate = { DARKBAND_TEST_REQUEST_GATE: gate, DARKBAND_TEST_REQUEST_OPERATION: 'claim-rotation' };
  const installing = start(installRotation, { ...claimGate, DARKBAND_TEST_CORRUPT_ROTATION_BASE: '1' });
  await installing.match('stderr', /Waiting at \/v1\/hosted\/claim-rotation/);
  for (const state of ['admin', 'signer']) assert.ok(meta(state, claimKey), state);
  await hostedRequest(origin, 'publish', { directory: competing });
  writeFileSync(gate, '');
  const rejected = await installing.done;
  assert.equal(rejected.status, 1, rejected.stderr);
  const historyGuidance = /claim-rotation failed \(HTTP 409, directory_rollback\)\. Check the relay directory history before retrying admin install/;
  assert.match(rejected.stderr, historyGuidance);
  assert.equal(meta('admin', 'hosted:admin').adminCert, old.adminCert);
  assertPublished(before);

  const tooEarly = competingAt - CLOCK_SKEW - 1;
  assert.deepEqual(await rotationBase(seed, tooEarly), { directory: competing });
  setTime(tooEarly);
  await run(installRotation, { failure: historyGuidance });
  assertPublished(before);
  setTime(now);
  await run(installRotation, {
    failure: /claim-rotation failed \(HTTP 409, directory_rollback\)\. Retry admin install with the same certificate/,
  });
  assert.equal(meta('admin', 'hosted:admin').adminCert, old.adminCert);
  assert.ok(meta('admin', 'hosted:admin').adminSeed === old.adminSeed, 'The predecessor key must remain installed');
  await verifyDirectory(competing, pin, now, before);
  assertPublished(competing);
  await assert.rejects(hostedRequest(origin, 'rotation-base', { adminCert }), /HTTP 401, invalid_auth/);
  await assert.rejects(rotationBase(old.adminSeed), /HTTP 401, invalid_auth/);
  assert.deepEqual(await rotationBase(seed), { directory: competing });

  const signerClock = join(cwd, 'signer-clock');
  writeFileSync(signerClock, String(competingAt));
  await cli(signer, { clock: signerClock });
  const base = current();
  assert.ok(directoryVersion(base) > directoryVersion(competing));
  assert.equal(directoryDeadlines(base).issuedAt, competingAt);
  assert.ok(sameDirectory(directoryBaseline(base), competing));
  writeFileSync(gate, '503');
  await run(installRotation, { env: claimGate, failure: /claim-rotation failed \(HTTP 503\)/ });
  for (const state of ['admin', 'signer']) assert.ok(meta(state, claimKey), state);
  assert.equal(meta('admin', 'hosted:admin').adminCert, old.adminCert);
  assert.ok(sameDirectory(current(), base));
  await run(signer, { failure: /Run admin install to finish the pending administrator rotation/ });

  await run(installRotation);
  const installed = current();
  assert.equal(meta('admin', 'hosted:admin').adminCert, adminCert);
  assert.equal(directoryAdmin(installed), adminCert);
  assert.equal(directoryRotation(installed, base)?.direct, true);
  assert.equal(directoryDeadlines(installed).issuedAt, competingAt);
  await verifyDirectory(installed, pin, now, base);
  assertPublished(installed);
  await assert.rejects(rotationBase(seed), /HTTP 401, invalid_auth/);
});

test('hosted CLI rotates the administrator early and recovers after a multi-year outage', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const offlineMaster = 'offline-master.json';
  const harness = await clockedHosted(t, { offlineMaster, allowCoHosted: true });
  const { cwd, origin, meta, run, start, setTime, startRelay, pin } = harness;
  let { relay } = harness;
  const signer = ['--state-dir', 'signer', 'signer', 'refresh'];
  const current = () => meta('signer', 'hosted:admin-directory');
  const published = () => meta('signer', 'hosted:published-version');
  const authority = () => meta('admin', 'hosted:admin');
  await run([...admin, 'signer', 'init', '--out', 'signer']);
  await run(signer);
  await run([...author, 'room', 'create', 'private', '--members', 'author,reviewer']);
  async function prepare(label) {
    const request = label + '-request.json';
    const cert = label + '-cert.json';
    const child = start([...admin, 'admin', 'prepare', '--out', request]);
    const [, digest] = await child.match('stderr', /Administrator rotation request SHA-256 ([a-f0-9]{64})/i);
    assert.equal((await child.done).status, 0);
    const signRequest = (source) => ['admin', 'sign', '--from', source, '--master', offlineMaster, '--fingerprint', digest, '--out', cert];
    if (label === 'early') {
      const changed = JSON.parse(readFileSync(join(cwd, request)));
      changed.room = encode(new Uint8Array(32));
      writeFileSync(join(cwd, 'modified-request.json'), JSON.stringify(changed), { mode: 0o600 });
      await run(signRequest('modified-request.json'), { failure: /request fingerprint does not match/ });
    }
    await run(signRequest(request));
    return [...admin, 'admin', 'install', '--from', cert];
  }
  const existing = await inviteAndApprove(harness, ['--state-dir', 'existing'], 'existing.json');
  const before = current();
  const now = directoryDeadlines(before).issuedAt;
  const old = authority();
  const unapproved = generateSigningKeyPair();
  const staleGrant = { ...existing.proof.grant, instanceId: randomId(), nonce: randomId() };
  const stale = invite(staleGrant, decode(old.adminSeed), old.adminCert);
  const staleProof = prove(staleGrant, unapproved.privateSeed, now);
  const enrollStale = () => authenticatedHostedRequest(origin, 'enroll', { invite: stale, proof: staleProof },
    encode(unapproved.privateSeed), now);
  const pendingStale = () => authenticatedHostedRequest(origin, 'pending', { invites: [stale], adminCert: old.adminCert },
    old.adminSeed, now);
  const pendingOriginal = () => authenticatedHostedRequest(origin, 'pending', { invites: old.invites, adminCert: old.adminCert },
    old.adminSeed, now);
  assert.deepEqual(await enrollStale(), { status: 'pending' });
  assert.deepEqual(await pendingStale(), { proofs: [staleProof] });
  assert.deepEqual((await pendingOriginal()).proofs.map(({ grant }) => grant), old.invites.map(({ grant }) => grant));

  const queuedBody = 'Queued before the administrator changed';
  const queued = JSON.parse(await run(send(author, 'before-rotation'), { input: queuedBody }));
  const outstanding = (await run([...admin, 'instance', 'invite', 'reviewer', '--out', 'outstanding.json'])).trim();
  await run([...admin, 'admin', 'prepare', '--out', 'blocked-request.json'], { failure: /outstanding enrollment invitations/ });
  await run([...admin, 'instance', 'deny', '--', outstanding]);
  const early = await prepare('early');
  const staleRefresh = await reviseDirectory(before, old, 'refresh', undefined, now);
  await assert.rejects(hostedRequest(origin, 'claim-rotation', { directory: staleRefresh }), /HTTP 400, invalid_rotation/);
  const gate = join(cwd, 'rotation-gate');
  const claimGate = join(cwd, 'rotation-claim-gate');
  writeFileSync(gate, '503');
  const installing = start(early, {
    DARKBAND_TEST_PUBLISH_GATE: gate, DARKBAND_TEST_REQUEST_GATE: claimGate, DARKBAND_TEST_REQUEST_OPERATION: 'claim-rotation',
  });
  await installing.match('stderr', /Waiting at \/v1\/hosted\/claim-rotation/);
  const pendingClaim = { failure: /Run admin install to finish the pending administrator rotation/ };
  await run(signer, pendingClaim);
  await run([...admin, 'publish'], pendingClaim);
  writeFileSync(claimGate, '');
  const { status: installStatus, stderr: installError } = await installing.done;
  assert.equal(installStatus, 1, installError);
  assert.match(installError, /HTTP 503/);
  assert.equal(published(), directoryVersion(before));
  assert.deepEqual(await pendingStale(), { proofs: [staleProof] });
  await t.test('prepare is blocked until rotation publishes', () => run([...admin, 'admin', 'prepare', '--out', 'premature-request.json'], {
    failure: /Run publish to resolve the staged directory/,
  }));
  const stagedEarly = current();
  await relay.stop();
  relay = await startRelay();
  await t.test('the relay refuses a competing predecessor refresh after restart', () =>
    assert.rejects(hostedRequest(origin, 'publish', { directory: staleRefresh }), /HTTP 409, rotation_pending/));
  const recover = () => authenticatedHostedRequest(origin, 'recovery', { adminCert: old.adminCert }, old.adminSeed, now);
  await assert.rejects(recover(), /HTTP 409, rotation_pending/);
  assert.deepEqual(await hostedRequest(origin, 'claim-rotation', { directory: stagedEarly }), {
    ok: true, version: directoryVersion(stagedEarly),
  });
  await run([...admin, 'publish']);
  const after = current();
  assert.ok(sameDirectory(after, stagedEarly), 'The relay must publish the staged rotation');
  assert.notEqual(directoryAdmin(after), directoryAdmin(before));
  await assert.rejects(recover(), /HTTP 401, invalid_auth/);
  assert.deepEqual(after.manifest, before.manifest);
  assert.equal(published(), directoryVersion(after));
  for (const index of [0, 1, 2]) assert.equal(directoryCertificate(after, index), directoryCertificate(before, index));
  const delivery = JSON.parse(await run(inbox(reviewer)));
  assert.equal(delivery.msg_id, queued.msg_id);
  assert.equal(delivery.body, queuedBody);
  assert.equal((await authenticatedHostedRequest(origin, 'enroll', { invite: existing.invitation, proof: existing.proof },
    existing.seed, now)).status, 'approved');
  await assert.rejects(enrollStale(), /HTTP 403, invalid_invite/);
  await assert.rejects(pendingStale(), /HTTP 403, invalid_invite/);
  await assert.rejects(pendingOriginal(), /HTTP 401, invalid_auth/);
  const staleApproval = await reviseDirectory(after, authority(), 'enroll', undefined, now, staleProof);
  await assert.rejects(hostedRequest(origin, 'publish', { directory: staleApproval }), /HTTP 403, invalid_invite/);
  const staleRevocation = await reviseDirectory(staleRefresh, old, 'revoke', 1, now);
  assert.ok(directoryVersion(staleRevocation) > directoryVersion(after));
  await assert.rejects(hostedRequest(origin, 'publish', { directory: staleRevocation }), /HTTP 400, invalid_directory/);
  await run(signer);
  assert.deepEqual(directoryBaseline(current()), after);
  await run([...admin, 'revoke', '--', existing.id]);
  await run(inbox(['--state-dir', 'existing']), { failure: /Revoked instance/ });

  await relay.stop();
  setTime(now + 3 * 365 * 86400);
  const late = await prepare('late');
  const previous = current();
  await run(late, { failure: /fetch failed/ });
  assert.ok(sameDirectory(current(), previous), 'The local directory must wait for the relay rotation claim');
  for (const state of ['admin', 'signer']) assert.ok(meta(state, 'hosted:rotation-claim'), state);
  relay = await startRelay();
  await run(late, { env: { DARKBAND_TEST_PUBLISH_GATE: gate }, failure: /HTTP 503/ });
  const staged = current();
  await relay.stop();
  setTime(directoryDeadlines(staged).list + 1);
  await startRelay();
  await run(late);
  const recovered = current();
  const recoveredTime = directoryDeadlines(recovered).issuedAt;
  assert.equal(directoryAdmin(recovered), directoryAdmin(staged));
  assert.notEqual(directoryAdmin(recovered), directoryAdmin(after));
  assert.deepEqual(recovered.manifest, before.manifest);
  const room = await verifyDirectory(recovered, pin, recoveredTime, after);
  assert.deepEqual(room.trust.revocations.deniedInstanceIds.map(encode), [existing.id]);
  await run([...admin, 'renew', '--due']);
  for (const state of [author, reviewer]) {
    await run([...admin, 'renew', state[1], '--out', state[1] + '-recovery.json']);
    await run(inbox(state));
  }
  const nextState = ['--state-dir', 'next'];
  const next = await inviteAndApprove(harness, nextState, 'next.json', { coHosted: true });
  assert.equal(next.invitation.adminCert, directoryAdmin(recovered));
  assert.equal(next.invitation.grant.coHosted, true);
  const roomListPath = `/v1/${room.id}/rooms`;
  const auth = await authenticate(roomListPath, '{}', next.id, decode(next.seed), recoveredTime);
  assert.deepEqual(await request(origin, roomListPath, { body: '{}', auth }), { rooms: [] });
  await run([...admin, 'renew', '--out', 'next-renewal.json', '--', next.id]);
  await run(install(nextState, 'next-renewal.json'));
  const body = 'Delivered after recovering the expired administrator';
  await run(send(author, 'after-recovery'), { input: body });
  assert.equal(JSON.parse(await run(inbox(reviewer))).body, body);
  assert.equal(JSON.parse(await run(inbox(nextState))).body, body);
  const reply = JSON.parse(await run(send(nextState, 'renewed-co-hosted'), { input: 'From the renewed co-hosted instance' }));
  const authorId = meta('author', 'hosted:enrollment').proof.grant.instanceId;
  assert.ok(reply.recipients.some(({ instance_id, status }) => instance_id === authorId && status === 'queued'));
  const received = JSON.parse(await run(inbox(author)));
  assert.equal(received.msg_id, reply.msg_id);
  assert.equal(received.co_hosted, true);
});

test('hosted CLI enforces independent and co-hosted project policies for siblings', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const harness = await clockedHosted(t, { allowCoHosted: true });
  const { origin, meta, run } = harness;
  await run([...admin, 'agent', 'invite', 'human', '--human', '--out', 'human.json'],
    { failure: /does not allow human identities/ });
  const coHosted = ['--state-dir', 'co-hosted'];
  const independent = ['--state-dir', 'independent'];
  const sibling = ['--state-dir', 'sibling'];
  const auditor = ['--state-dir', 'auditor'];
  const name = 'runner';
  const home = await inviteAndApprove(harness, coHosted, 'hosted.json', { name, newAgent: true, coHosted: true });
  const audit = await inviteAndApprove(harness, auditor, 'auditor.json', { name: 'auditor', newAgent: true });
  const originalSibling = await inviteAndApprove(harness, independent, 'independent.json', { name });
  const create = (state, alias, ...args) => [...state, 'room', 'create', alias, '--members', 'author,runner,auditor', ...args];
  const restricted = (await run(create(author, 'restricted'))).trim();
  await run(create(coHosted, 'excluded'), { failure: /independently hosted/i });
  const mixed = (await run(create(coHosted, 'mixed', '--allow-co-hosted'))).trim();
  const list = async (state) => JSON.parse(await run([...state, 'room', 'list', '--json']));
  assert.ok(!(await list(coHosted)).some(({ id }) => id === restricted));
  assert.equal((await list(coHosted)).find(({ id }) => id === mixed).allow_co_hosted, true);
  assert.equal((await list(independent)).find(({ id }) => id === restricted).allow_co_hosted, false);
  await run([...author, 'room', 'invite', 'restricted', '--out', 'excluded.json', '--', home.id], { failure: /current room member/i });
  await run([...author, 'room', 'promote', 'restricted', name]);
  assert.deepEqual((await list(independent)).find(({ id }) => id === restricted).admins, ['author', name]);

  const joined = await inviteAndApprove(harness, sibling, 'sibling.json', { name });
  const discovered = await list(sibling);
  assert.ok(discovered.some(({ id }) => id === restricted));
  assert.ok(discovered.some(({ id }) => id === mixed));
  async function accept(from, to, alias, id, file) {
    await run([...from, 'room', 'invite', alias, '--out', file, '--', id]);
    await run([...to, 'room', 'accept', '--from', file, '--as', alias]);
  }
  await accept(author, independent, 'restricted', name, 'first-room.json');
  await accept(author, sibling, 'restricted', joined.id, 'sibling-room.json');
  await accept(author, auditor, 'restricted', audit.id, 'auditor-room.json');
  const authorId = meta('author', 'hosted:enrollment').proof.grant.instanceId;
  await accept(coHosted, author, 'mixed', authorId, 'mixed-room.json');

  const projectSend = async (state, alias, value) => JSON.parse(await run([
    ...state, 'send', alias, '--request-id', alias + '-message', '--json',
  ], { input: value }));
  const receipt = await projectSend(author, 'restricted', 'Only the independent siblings may receive this');
  assert.deepEqual(receipt.recipients, [audit, originalSibling, joined].map(({ id }) => ({ instance_id: id, status: 'queued' })));
  for (const state of [independent, sibling]) assert.equal(JSON.parse(await run(inbox(state))).msg_id, receipt.msg_id);
  assert.equal(await run(inbox(coHosted)), '');

  const manifest = meta('admin', 'hosted:admin-directory').manifest;
  const at = directoryDeadlines(meta('admin', 'hosted:admin-directory')).issuedAt;
  for (const [operation, input] of [['pull', { after: 0 }], ['claim', { id: randomId(), epoch: 2 }],
    ['publish', { manifest, records: [] }], ['send', { id: receipt.msg_id, digest: restricted }]]) {
    const path = `/v1/${restricted}/${operation}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, home.id, decode(home.seed), at);
    await assert.rejects(request(origin, path, { body, auth }), /HTTP 401, invalid_auth/);
  }
  const allowed = await projectSend(coHosted, 'mixed', 'The mixed project accepts the co-hosted sender');
  const record = JSON.parse(await run(inbox(author)));
  assert.equal(record.msg_id, allowed.msg_id);
  assert.equal(record.co_hosted, true);
  await run([...admin, 'revoke', '--', originalSibling.id]);
  await accept(author, sibling, 'restricted', name, 'replacement-room.json');
});

test('hosted CLI preserves human enrollment and room policy on retries', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const { cwd, origin, run, start } = await clockedHosted(t, { allowHumans: true });
  await run(['--state-dir', 'local-admin', 'init', '--relay', origin, '--out', 'local-grants', '--allow-humans'],
    { failure: /requires init --remote/ });
  await run([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants'],
    { failure: /different human membership policy/ });
  const path = 'grants/alice.json';
  const args = [...admin, 'agent', 'invite', 'alice', '--out', path];
  const id = (await run([...args, '--human'])).trim();
  assert.equal((await run([...args, '--human'])).trim(), id);
  await run(args, { failure: /different identity kind/ });
  const signed = JSON.parse(readFileSync(join(cwd, path), 'utf8'));
  const { kind, ...agentGrant } = signed.grant;
  assert.equal(kind, 'human');
  writeFileSync(join(cwd, 'grants/downgrade.json'), JSON.stringify({ ...signed, grant: agentGrant }), { mode: 0o600 });
  await run(['--state-dir', 'alice', 'enroll', '--from', 'grants/downgrade.json'], { failure: /Invalid enrollment invitation signature/ });
  writeFileSync(join(cwd, 'grants/unsigned.json'), JSON.stringify(signed.grant), { mode: 0o600 });
  await run(['--state-dir', 'alice', 'enroll', '--from', 'grants/unsigned.json', '--out', 'proof.json'],
    { failure: /requires a signed hosted enrollment invitation/ });
  const alice = start(['--state-dir', 'alice', 'enroll', '--from', path, '--as', 'review']);
  const [, digest] = await alice.match('stderr', fingerprint);
  await alice.match('stderr', /Enrollment kind human/);
  const pending = async (scope, instance) => JSON.parse(await run([...admin, scope, 'pending']))
    .find(({ instance_id }) => instance_id === instance);
  const submitted = await eventually(async () => {
    const entry = await pending('agent', id);
    return entry?.fingerprint && entry;
  }, 'Human enrollment proof did not arrive');
  assert.equal(submitted.kind, 'human');
  assert.equal(submitted.fingerprint, digest);
  const approval = start([...admin, 'agent', 'approve', '--fingerprint', digest, '--', id]);
  const approved = await approval.done;
  assert.equal(approved.status, 0, approved.stderr);
  assert.match(approved.stderr, /Approved independent human instance/);
  const enrolled = await alice.done;
  assert.equal(enrolled.status, 0, enrolled.stderr);
  for (const [scope, label] of [['agent', 'name'], ['instance', 'role']]) {
    const roster = JSON.parse(await run([...admin, scope, 'list', '--json']));
    assert.equal(roster.find((entry) => entry[label] === 'alice').kind, 'human');
  }
  const siblingPath = 'grants/alice-sibling.json';
  const sibling = (await run([...admin, 'instance', 'invite', 'alice', '--out', siblingPath])).trim();
  const siblingInvite = JSON.parse(readFileSync(join(cwd, siblingPath), 'utf8'));
  assert.equal(siblingInvite.grant.kind, 'human');
  assert.equal(siblingInvite.identityName, 'alice');
  assert.equal((await pending('instance', sibling)).kind, 'human');

  const blocked = /Room does not permit human participants/;
  const create = [...author, 'room', 'create', 'project', '--members', 'author,alice'];
  await run(create, { failure: blocked });
  await run([...author, 'room', 'create', 'agent-only', '--members', 'author,reviewer']);
  await run([...author, 'room', 'add', 'agent-only', 'alice'], { failure: blocked });
  const room = (await run([...create, '--allow-humans'])).trim();
  assert.equal((await run([...create, '--allow-humans'])).trim(), room);
  await run(create, { failure: /different human membership policy/ });
});

test('hosted CLI renews due certificates and installs them only on opted-in or new default profiles', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const { cwd, meta, origin, pin, run, start, setTime, startRelay, relay: originalRelay } = await clockedHosted(t);
  await run([...admin, 'instance', 'invite', 'reviewer', '--co-hosted', '--out', 'co-hosted.json'],
    { failure: /does not allow co-hosted/ });
  await run([...author, 'room', 'create', 'co-hosted', '--members', 'author,reviewer', '--allow-co-hosted'],
    { failure: /does not allow co-hosted/ });
  let relay = originalRelay;
  const directory = () => meta('admin', 'hosted:admin-directory');
  const published = () => meta('admin', 'hosted:published-version');
  const installed = (state) => meta(state[1], 'hosted:enrollment').installed;
  const expires = (snapshot) => certificateMetadata(decode(directoryCertificate(snapshot, 0))).expiresAt;
  const auto = (setting) => [...author, 'cert', 'auto', setting];
  const renew = [...admin, 'renew', '--due'];
  const genesis = directory();
  await run([...renew, 'author'], { failure: /Usage: darkband renew/ });
  await run([...author, 'cert', 'auto'], { failure: /Usage: darkband cert/ });
  await run(renew);
  assert.deepEqual(directory(), genesis);

  await relay.stop();
  assert.equal(meta('author', 'hosted:enrollment').autoRenew, true);
  await run([...reviewer, 'cert', 'auto', '--disable']);
  assert.equal(meta('reviewer', 'hosted:enrollment').autoRenew, undefined);
  setTime(expires(genesis) - 4 * 86400);
  await run(renew, { failure: /fetch failed/ });
  const staged = directory();
  assert.equal(directoryVersion(staged), directoryVersion(genesis) + 2);
  assert.equal(published(), directoryVersion(genesis));
  assert.equal(installed(author), directoryCertificate(genesis, 0));
  const rejection = join(cwd, 'publish-rejection');
  writeFileSync(rejection, '401');
  await run([...renew, '--follow'], { env: { DARKBAND_TEST_PUBLISH_GATE: rejection }, failure: /HTTP 401/ });
  assert.deepEqual(directory(), staged);
  assert.equal(published(), directoryVersion(genesis));
  setTime(directoryDeadlines(staged).list - CLOCK_SKEW);
  relay = await startRelay();
  await run(renew);
  const first = directory();
  assert.equal(published(), directoryVersion(staged) + 1);
  for (const index of [0, 1]) assert.equal(directoryCertificate(first, index), directoryCertificate(staged, index));
  await run(inbox(author));
  assert.equal(installed(author), directoryCertificate(first, 0));
  await run(inbox(reviewer), { failure: /cert install/ });
  assert.equal(installed(reviewer), directoryCertificate(genesis, 1));

  const following = start([...inbox(author), '--follow'], { DARKBAND_TEST_WATCH_RELAY: '1' });
  await following.match('stderr', /\/pull HTTP 200/);
  await relay.stop();
  setTime(expires(first) - 1);
  relay = await startRelay();
  const supervisor = start([...renew, '--follow'], { DARKBAND_TEST_WATCH_RELAY: '1' });
  await supervisor.match('stderr', /\/v1\/hosted\/publish HTTP 200/);
  await eventually(() => published() === directoryVersion(first) + 2, 'Renewal supervisor did not confirm publication');
  const second = directory();
  await eventually(() => installed(author) === directoryCertificate(second, 0), 'Following inbox did not install the renewed certificate');
  await supervisor.stop();
  await following.stop();
  await run(inbox(reviewer), { failure: /cert install/ });
  assert.equal(installed(reviewer), directoryCertificate(genesis, 1));

  await run(auto('--disable'));
  await run([...admin, 'renew', 'author', '--out', 'renewal.json']);
  await run(inbox(author), { failure: /cert install/ });
  assert.equal(installed(author), directoryCertificate(second, 0));
  await run(auto('--enable'));
  const unrevoked = directory();
  await run([...admin, 'revoke', 'author']);
  await run(inbox(author), { failure: /Revoked instance/ });
  assert.equal(installed(author), directoryCertificate(second, 0));
  const revoked = directory();
  const pruneAt = expires(revoked) + MAX_HISTORICAL_AGE + 2 * CLOCK_SKEW;
  await relay.stop();
  setTime(pruneAt);
  await startRelay();
  await run([...admin, 'refresh']);
  const pruned = directory();
  const { revocations } = (await verifyDirectory(pruned, pin, pruneAt, revoked)).trust;
  assert.deepEqual(revocations.revokedSerials, []);
  assert.deepEqual(revocations.deniedInstanceIds.map(encode), [meta('author', 'hosted:enrollment').proof.grant.instanceId]);
  await run([...admin, 'renew', 'author', '--out', 'denied-renewal.json'], { failure: /denied instance/ });
  const authority = meta('admin', 'hosted:admin');
  const branched = await reviseDirectory(unrevoked, authority, 'renew', 0, pruneAt);
  const later = await reviseDirectory(branched, authority, 'refresh', undefined, pruneAt);
  const unpublished = await reviseDirectory(later, authority, 'refresh', undefined, pruneAt);
  assert.ok(directoryVersion(unpublished) > directoryVersion(pruned));
  const { peers, trust } = await verifyDirectory(unpublished, pin, pruneAt);
  await trust.verify(peers[0].chain, peers[0].agentId, peers[0].instanceId, pruneAt);
  await assert.rejects(hostedRequest(origin, 'publish', { directory: unpublished }), /HTTP 400, invalid_directory/);
  writeFileSync(join(cwd, 'unpublished-renewal.json'), JSON.stringify({
    instance_id: encode(peers[0].instanceId), certificate: directoryCertificate(unpublished, 0), directory: unpublished,
  }), { mode: 0o600 });
  {
    using db = new DatabaseSync(join(cwd, 'author/state.sqlite'));
    assert.equal(db.prepare('DELETE FROM metadata WHERE name = ?').run('hosted:accepted-directory').changes, 1);
  }
  const denial = /Revoked instance/;
  await run(install(author, 'unpublished-renewal.json'), { failure: denial });
  assert.deepEqual(meta('author', 'hosted:accepted-directory'), pruned);
  assert.equal(installed(author), directoryCertificate(second, 0));
  await run(install(author, 'renewal.json'), { failure: denial });
  assert.deepEqual(meta('author', 'hosted:accepted-directory'), pruned);
  await run(inbox(author), { failure: denial });
  assert.equal(installed(author), directoryCertificate(second, 0));
});

test('hosted CLI rejects an older certificate when the accepted directory is missing', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const { cwd, meta, port, run, relay, startRelay } = await clockedHosted(t);
  await run([...author, 'cert', 'auto', '--enable']);
  await run([...admin, 'renew', 'author', '--out', 'older.json']);
  const older = JSON.parse(readFileSync(join(cwd, 'older.json')));
  await run([...admin, 'renew', 'author', '--out', 'current.json']);
  const current = JSON.parse(readFileSync(join(cwd, 'current.json')));
  await run(inbox(author));
  const installed = () => meta('author', 'hosted:enrollment').installed;
  const accepted = () => meta('author', 'hosted:accepted-directory');
  assert.notEqual(older.certificate, current.certificate);
  assert.equal(installed(), current.certificate);
  const at = directoryDeadlines(current.directory).issuedAt;
  const forked = await reviseDirectory(current.directory, meta('admin', 'hosted:admin'), 'quarantine', 1, at);
  writeFileSync(join(cwd, 'conflicting.json'), JSON.stringify({ ...current, directory: forked }), { mode: 0o600 });
  await run([...admin, 'refresh']);
  const refreshed = meta('admin', 'hosted:admin-directory');
  assert.equal(directoryVersion(refreshed), directoryVersion(forked));
  assert.equal(directoryCertificate(refreshed, 0), current.certificate);
  await run(install(author, 'conflicting.json'), { failure: /Conflicting directory at the same revision/ });
  assert.deepEqual(accepted(), current.directory);
  await run(install(author, 'current.json'));
  assert.deepEqual(accepted(), refreshed);
  {
    using db = new DatabaseSync(join(cwd, 'author/state.sqlite'));
    assert.equal(db.prepare('DELETE FROM metadata WHERE name = ?').run('hosted:accepted-directory').changes, 1);
  }

  await relay.stop();
  const staleRelay = createServer((request, response) => {
    response.setHeader('Content-Type', 'application/json');
    if (request.url === '/v1/hosted/directory') {
      response.end(JSON.stringify({ directory: older.directory }));
    } else {
      response.writeHead(400).end('{}');
    }
  }).listen(Number(port), '127.0.0.1');
  try {
    await once(staleRelay, 'listening');
    await run(inbox(author), { failure: /roll back the active certificate/ });
    assert.equal(installed(), current.certificate);
    assert.equal(accepted(), undefined);
    await run(install(author, 'older.json'), { failure: /roll back the active certificate/ });
    assert.equal(installed(), current.certificate);
    assert.equal(accepted(), undefined);
  } finally {
    await new Promise((resolve) => staleRelay.close(resolve));
  }
  await startRelay();
  await run(inbox(author));
  assert.deepEqual(accepted(), refreshed);
});

test('hosted CLI delegates list refresh to isolated signer state and keeps administering the roster', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const { cwd, origin, meta, query, run, start, setTime, startRelay, relay: originalRelay, pin } = await clockedHosted(t);
  let relay = originalRelay;
  const signer = ['--state-dir', 'signer'];
  const setup = [...admin, 'signer', 'init', '--out', 'signer'];
  const refresh = [...signer, 'signer', 'refresh'];
  const current = (name = 'signer') => meta(name, 'hosted:admin-directory');
  const published = () => meta('signer', 'hosted:published-version');
  const genesis = current('admin');
  await run([...admin, 'signer', 'refresh'], { failure: /dedicated state directory/ });
  await run([...setup.slice(0, -1), 'admin'], { failure: /separate from administrator state/ });
  await run(setup);
  await run(setup);
  assert.deepEqual(current(), genesis);
  const { adminSeed, revokerSeed } = meta('admin', 'hosted:admin');
  assert.deepEqual(meta('signer', 'signer:identity'), { masterHash: pin, relay: origin, revokerSeed });
  assert.equal(query('signer', 'SELECT count(*) AS matches FROM metadata WHERE instr(value, ?) > 0', adminSeed).matches, 0);
  assert.equal(existsSync(join(cwd, 'signer/master.json')), false);
  await run([...signer, 'revoke', 'reviewer'], { failure: /dedicated state directory/ });

  await run(refresh);
  const delegated = current();
  assert.deepEqual(directoryBaseline(delegated), genesis);
  assert.deepEqual(current('admin'), genesis);
  assert.equal(published(), directoryVersion(genesis) + 1);
  await run(inbox(author));
  assert.deepEqual(meta('author', 'hosted:accepted-directory'), delegated);

  const sibling = ['--state-dir', 'sibling'];
  const invite = join(cwd, 'grants/sibling.json');
  const adminState = openState(join(cwd, 'admin'));
  try { inviteEnrollment(adminState, 'reviewer', invite, false); }
  finally { adminState.close(); }
  const instance = JSON.parse(readFileSync(invite, 'utf8')).grant.instanceId;
  assert.equal((await run([...admin, 'instance', 'invite', 'reviewer', '--out', invite])).trim(), instance);
  const enrollment = start([...sibling, 'enroll', '--from', invite, '--as', 'review']);
  const [, siblingKey] = await enrollment.match('stderr', fingerprint);
  await eventually(async () => JSON.parse(await run([...admin, 'instance', 'pending']))
    .some(({ instance_id, fingerprint }) => instance_id === instance && fingerprint === siblingKey), 'Sibling proof did not arrive');
  const gate = join(cwd, 'signer-enrollment-stage');
  writeFileSync(gate, '503');
  await run([...admin, 'instance', 'approve', '--fingerprint', siblingKey, '--', instance], {
    env: { DARKBAND_TEST_PUBLISH_GATE: gate }, failure: /HTTP 503/,
  });
  await run(refresh, { failure: /finish the pending enrollment/ });
  assert.deepEqual(current(), delegated);
  await run([...admin, 'publish']);
  const { status, stderr } = await enrollment.done;
  assert.equal(status, 0, stderr);
  assert.equal(published(), directoryVersion(delegated) + 1);

  await run([...admin, 'revoke', '--', instance]);
  const revoked = current();
  assert.deepEqual(current('admin'), revoked);
  assert.equal(published(), directoryVersion(revoked));
  await relay.stop();
  await run(refresh, { failure: /fetch failed/ });
  const staged = current();
  assert.deepEqual(directoryBaseline(staged), revoked);
  assert.equal(published(), directoryVersion(revoked));
  relay = await startRelay();
  const following = start([...refresh, '--follow'], { DARKBAND_TEST_WATCH_RELAY: '1', DARKBAND_TEST_PUBLISH_GATE: gate });
  await following.match('stderr', /\/v1\/hosted\/publish HTTP 200/);
  await eventually(() => published() === directoryVersion(staged), 'Signer did not confirm the staged refresh');
  await following.stop();
  assert.deepEqual(current(), staged);
  await run(inbox(sibling), { failure: /Revoked instance/ });

  await relay.stop();
  const signerExpiry = directoryDeadlines(genesis).signer;
  setTime(signerExpiry + 1);
  relay = await startRelay();
  await run(refresh, { failure: /administrator refresh to renew the revocation signer chain/ });
  await run([...admin, 'refresh']);
  const rotated = current();
  assert.ok(directoryDeadlines(rotated).signer > signerExpiry);
  assert.equal(published(), directoryVersion(rotated));
  await run(refresh);
  const latest = current();
  assert.deepEqual(directoryBaseline(latest), rotated);
  const room = await verifyDirectory(latest, pin, signerExpiry + 1, staged);
  assert.deepEqual(room.trust.revocations.deniedInstanceIds.map(encode), [instance]);
  await relay.stop();
});

test('hosted CLI renews due certificates after a staged enrollment is denied', {
  skip: Boolean(binary), timeout: 60000,
}, async (t) => {
  const { cwd, meta, run, start, setTime, startRelay, relay } = await clockedHosted(t);
  const directory = () => meta('admin', 'hosted:admin-directory');
  const expires = (snapshot, index) => certificateMetadata(decode(directoryCertificate(snapshot, index))).expiresAt;
  await relay.stop();
  setTime(expires(directory(), 0) - 4 * 86400);
  await startRelay();
  const { status, stderr } = await start([...admin, 'refresh']).done;
  assert.equal(status, 0, stderr);
  assert.match(stderr, /2 instance\(s\) expire within four days/);
  assert.doesNotMatch(stderr, /Administrator certificate expires/);
  const before = directory();

  const invite = 'grants/denied.json';
  const instance = (await run([...admin, 'instance', 'invite', 'reviewer', '--out', invite])).trim();
  const enrollment = start(['--state-dir', 'denied', 'enroll', '--from', invite, '--as', 'review']);
  const [, digest] = await enrollment.match('stderr', fingerprint);
  await eventually(async () => JSON.parse(await run([...admin, 'instance', 'pending']))
    .some(({ instance_id, fingerprint }) => instance_id === instance && fingerprint === digest), 'Sibling proof did not arrive');
  const gate = join(cwd, 'denied-publish-gate');
  writeFileSync(gate, '503');
  await run([...admin, 'instance', 'approve', '--fingerprint', digest, '--', instance], {
    env: { DARKBAND_TEST_PUBLISH_GATE: gate }, failure: /HTTP 503/,
  });
  await run([...admin, 'instance', 'deny', '--', instance]);
  assert.match((await enrollment.done).stderr, /enrollment_denied/);
  assert.ok(meta('admin', 'hosted:sibling-publication'));

  await run([...admin, 'renew', '--due']);
  assert.equal(meta('admin', 'hosted:sibling-publication'), undefined);
  const renewed = directory();
  for (const index of [0, 1]) assert.ok(expires(renewed, index) > expires(before, index));
  assert.equal(directoryVersion(renewed), directoryVersion(before) + 2);
  assert.equal(meta('admin', 'hosted:published-version'), directoryVersion(renewed));
});

test('hosted CLI enrolls sibling instances and refreshes stale sends and inbox deliveries' + transport,
  { timeout: 90000 }, async (t) => {
    const harness = await workspace(t, { binary, tls: Boolean(workerBundle) });
    const { cwd, origin, launch, cli, meta, query } = harness;
    const clock = binary ? undefined : join(cwd, 'clock');
    if (clock) writeFileSync(clock, String(seconds()));
    const run = (args, options) => cli(args, { ...options, clock });
    const enroll = (state, file) => launch([...state, 'enroll', '--from', file, '--as', 'review'], { clock });
    const fp = async (child) => (await child.match('stderr', fingerprint))[1];
    const pin = await initializedMasterPin(launch([
      ...admin, 'init', '--remote', '--daily-refresh', '--relay', origin, '--out', 'grants', '--allow-co-hosted',
    ], { clock }));
    const bundle = workerBundle ? readFileSync(workerBundle, 'utf8') : await buildLoopbackWorker();
    await startWorkerd(harness, bundle, pin);
    const originals = [enroll(author, 'grants/author.json'), enroll(reviewer, 'grants/reviewer.json')];
    const [authorFp, reviewerFp] = await Promise.all(originals.map(fp));
    const initialApproval = [...admin, 'approve', '--author', authorFp, '--reviewer', reviewerFp];
    await eventually(async () => JSON.parse(await run([...admin, 'pending'])).every((entry) => entry.fingerprint),
      'Original enrollment proofs did not arrive');
    await run(initialApproval);
    for (const { status, stderr } of await Promise.all(originals.map(({ done }) => done))) assert.equal(status, 0, stderr);
    unlinkSync(join(cwd, 'admin/master.json'));
    const instanceList = async () => JSON.parse(await run([...admin, 'instance', 'list', '--json']));
    const [authorInstance, reviewerInstance] = await instanceList();
    const inviteSibling = async (file, ...flags) => (await run([...admin, 'instance', 'invite', 'reviewer', '--out', file, ...flags])).trim();
    const approveSibling = (instance, digest) => [...admin, 'instance', 'approve', '--fingerprint', digest, '--', instance];
    const pendingSibling = async (instance, expected) => eventually(async () =>
      JSON.parse(await run([...admin, 'instance', 'pending'])).find(({ instance_id, fingerprint }) =>
        instance_id === instance && fingerprint === expected), 'Sibling proof did not arrive');
    const failPublication = async (command) => {
      const gate = join(cwd, 'publish-gate');
      writeFileSync(gate, '503');
      await run(command, { env: { DARKBAND_TEST_PUBLISH_GATE: gate }, failure: /HTTP 503/ });
      assert.ok(meta('admin', 'hosted:sibling-publication'));
    };

    for (const command of clock ? ['publish', 'refresh'] : ['refresh']) {
      const grant = `grants/denied-${command}.json`;
      const denied = await inviteSibling(grant);
      const deniedEnrollment = enroll(['--state-dir', `denied-${command}`], grant);
      const deniedFp = await fp(deniedEnrollment);
      await pendingSibling(denied, deniedFp);
      if (clock) await failPublication(approveSibling(denied, deniedFp));
      await run([...admin, 'instance', 'deny', '--', denied]);
      assert.match((await deniedEnrollment.done).stderr, /enrollment_denied/);
      await run([...admin, command], { failure: command === 'publish' ? /enrollment_denied/ : undefined });
      assert.equal(meta('admin', 'hosted:sibling-publication'), undefined);
      assert.deepEqual(await instanceList(), [authorInstance, reviewerInstance]);
    }

    const project = (await run([...author, 'room', 'create', 'project', '--members', 'author,reviewer'])).trim();
    await run([...author, 'room', 'invite', 'project', 'reviewer', '--out', 'reviewer-project.json']);
    await run([...reviewer, 'room', 'accept', '--from', 'reviewer-project.json', '--as', 'project']);
    const sibling = ['--state-dir', 'sibling'];
    const siblingId = await inviteSibling('grants/sibling.json');
    assert.equal(await inviteSibling('grants/sibling.json'), siblingId);
    const siblingEnrollment = enroll(sibling, 'grants/sibling.json');
    const siblingFp = await fp(siblingEnrollment);
    const pending = await pendingSibling(siblingId, siblingFp);
    assert.equal(pending.agent_id, reviewerInstance.agent_id);
    await run(approveSibling(siblingId, '0'.repeat(64)), { failure: /fingerprint does not match/ });

    async function pause(args, operation, input) {
      const gate = join(cwd, operation + '-gate');
      const child = launch(args, { input, clock, env: {
        DARKBAND_TEST_REQUEST_GATE: gate, DARKBAND_TEST_REQUEST_OPERATION: operation,
      } });
      await child.match('stderr', new RegExp(`Waiting at /v1/.+/${operation}`));
      return async () => {
        writeFileSync(gate, '');
        const result = await child.done;
        assert.equal(result.status, 0, result.stderr);
        return result.stdout;
      };
    }
    // The failed publication leaves the relay on the old directory for both paused requests.
    if (clock) await failPublication(approveSibling(siblingId, siblingFp));
    const [sendDuringApproval, pullDuringApproval] = clock ? await Promise.all([
      pause(send(author, 'joining'), 'claim', '@reviewer @tester From before approval'),
      pause(inbox(reviewer), 'pull'),
    ]) : [];
    if (clock) {
      // Refresh publishes the staged approval while both requests are paused on the old directory.
      await run([...admin, 'refresh']);
      assert.equal(meta('admin', 'hosted:sibling-publication'), undefined);
    } else await run(approveSibling(siblingId, siblingFp));
    const completed = await siblingEnrollment.done;
    assert.equal(completed.status, 0, completed.stderr);

    const siblingSent = JSON.parse(await run(send(sibling, 'from-sibling'), { input: 'Hello from sibling' }));
    assert.deepEqual(siblingSent.recipients.map(({ instance_id }) => instance_id), [authorInstance.instance_id, reviewerInstance.instance_id]);
    const deliveredFromSibling = JSON.parse(pullDuringApproval ? await pullDuringApproval() : await run(inbox(reviewer)));
    assert.equal(deliveredFromSibling.sender_instance, siblingId);
    assert.equal(deliveredFromSibling.body, 'Hello from sibling');
    // The pull drains the reviewer's inbox, so wait for it to exit before releasing the claim.
    const rootReceipt = JSON.parse(sendDuringApproval ? await sendDuringApproval()
      : await run(send(author, 'after-approval'), { input: '@reviewer @tester From before approval' }));
    assert.deepEqual(rootReceipt.recipients.map(({ instance_id }) => instance_id), [reviewerInstance.instance_id, siblingId]);

    if (clock) await run(approveSibling(siblingId, siblingFp));
    await run(initialApproval);
    assert.deepEqual(JSON.parse(await run([...admin, 'instance', 'pending'])), []);
    const members = await instanceList();
    assert.deepEqual(members.map(({ role, instance_id, agent_id, status }) => [role, instance_id, agent_id, status]), [
      ['author', authorInstance.instance_id, authorInstance.agent_id, 'active'],
      ['reviewer', reviewerInstance.instance_id, reviewerInstance.agent_id, 'active'],
      ['reviewer', siblingId, reviewerInstance.agent_id, 'active'],
    ]);
    await run([...admin, 'quarantine', 'tester'], { failure: /tester role is not configured/ });

    const wraps = parseEnvelopes(query('author', 'SELECT wire FROM sends WHERE request_id = ?',
      clock ? 'joining' : 'after-approval').wire);
    assert.equal(wraps.length, 2);
    assert.notDeepEqual(wraps[0].sessionId, wraps[1].sessionId);
    const siblingMention = JSON.parse(await run([...inbox(sibling), '--mentions-only']));
    assert.equal(siblingMention.msg_id, rootReceipt.msg_id);
    assert.deepEqual(siblingMention.mentions, ['reviewer']);
    assert.deepEqual(siblingMention.mention_ids, [reviewerInstance.agent_id]);
    await run([...author, 'room', 'invite', 'project', 'tester', '--out', 'invalid.json'],
      { failure: /configured organization role/ });
    await run([...sibling, 'room', 'accept', '--from', 'reviewer-project.json', '--as', 'project'],
      { failure: /different member/ });
    await run([...reviewer, 'room', 'invite', 'project', '--out', 'sibling-project.json', '--', siblingId]);
    await run([...sibling, 'room', 'accept', '--from', 'sibling-project.json', '--as', 'project']);
    await run([...sibling, 'room', 'create', 'sibling-created', '--members', 'author,reviewer']);
    const projectSent = JSON.parse(await run([...sibling, 'send', 'project', '--mention', 'everyone', '--json'], { input: 'Project message' }));
    assert.deepEqual(projectSent.recipients.map(({ instance_id }) => instance_id), [authorInstance.instance_id, reviewerInstance.instance_id]);
    const reviewerRecords = (await run(inbox(reviewer))).trim().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(reviewerRecords.map(record => record.msg_id).sort(), [rootReceipt.msg_id, projectSent.msg_id].sort());
    assert.deepEqual(reviewerRecords.find(record => record.msg_id === rootReceipt.msg_id), siblingMention);
    const mentions = (await run([...reviewer, 'mentions'])).trim().split('\n').map(line => JSON.parse(line));
    assert.deepEqual(mentions.map(record => record.msg_id), reviewerRecords.map(record => record.msg_id));
    assert.equal(JSON.parse(await run([...reviewer, 'mentions', 'project'])).msg_id, projectSent.msg_id);

    await run([...admin, 'renew', '--out', 'sibling-renewal.json', '--', siblingId]);
    await run(install(sibling, 'sibling-renewal.json'));
    await run([...admin, 'quarantine', '--', siblingId]);
    assert.equal((await instanceList())[2].quarantined, true);
    await run(send(sibling, 'quarantined'), { input: 'blocked', failure: /sending is quarantined/i });
    await run([...admin, 'release', '--', siblingId]);
    const staleDirectory = meta('admin', 'hosted:admin-directory');
    await run([...admin, 'revoke', '--', siblingId]);
    await run(inbox(sibling), { failure: /revoked/i });
    if (clock) {
      const snapshot = join(cwd, 'pre-revocation.json');
      const staleClock = join(cwd, 'stale-sender-clock');
      writeFileSync(snapshot, JSON.stringify(staleDirectory));
      writeFileSync(staleClock, String(directoryDeadlines(staleDirectory).list - CLOCK_SKEW));
      const sessions = query('author', 'SELECT state FROM outgoing_sessions WHERE recipient_id = ?', siblingId);
      assert.ok(sessions);
      await cli(send(author, 'withheld-revocation'), {
        clock: staleClock, input: 'Must not seal for the revoked sibling', failure: /Revocation list is not current/i,
        env: { DARKBAND_TEST_DIRECTORY_SNAPSHOT: snapshot },
      });
      assert.deepEqual(query('author', 'SELECT state FROM outgoing_sessions WHERE recipient_id = ?', siblingId), sessions);
      assert.equal(query('author', 'SELECT wire FROM sends WHERE request_id = ?', 'withheld-revocation')?.wire ?? null, null);
    }
    const surviving = JSON.parse(await run(send(author, 'after-revocation'), { input: 'Original survives' }));
    assert.deepEqual(surviving.recipients, [
      { instance_id: reviewerInstance.instance_id, status: 'queued' },
      { instance_id: siblingId, status: 'skipped', reason: 'revoked' },
    ]);
    assert.equal(JSON.parse(await run(inbox(reviewer))).msg_id, surviving.msg_id);

    const coHosted = ['--state-dir', 'co-hosted'];
    const coHostedId = await inviteSibling('grants/co-hosted.json', '--co-hosted');
    const coHostedEnrollment = enroll(coHosted, 'grants/co-hosted.json');
    const coHostedFp = await fp(coHostedEnrollment);
    await pendingSibling(coHostedId, coHostedFp);
    await run(approveSibling(coHostedId, coHostedFp));
    const { status, stderr } = await coHostedEnrollment.done;
    assert.equal(status, 0, stderr);
    const projects = async (state) => JSON.parse(await run([...state, 'room', 'list', '--json'])).filter(({ head }) => head !== null);
    assert.ok((await projects(reviewer)).some(({ id }) => id === project));
    assert.deepEqual(await projects(coHosted), []);
  });

test('hosted CLI registers named agents, grants project access explicitly and revokes every instance' + transport,
  { timeout: 90000 }, async (t) => {
    const harness = await workspace(t, { binary, tls: Boolean(workerBundle) });
    const { cwd, origin, launch, cli, meta } = harness;
    const clock = binary ? undefined : join(cwd, 'clock');
    if (clock) writeFileSync(clock, String(seconds()));
    const run = (args, options) => cli(args, { ...options, clock });
    const enroll = (state, file) => launch([...state, 'enroll', '--from', file, '--as', 'review'], { clock });
    const fp = async (child) => (await child.match('stderr', fingerprint))[1];
    const invite = async (command, name, file) => (await run([...admin, command, 'invite', name, '--out', file])).trim();
    const approve = (command, id, digest) => [...admin, command, 'approve', '--fingerprint', digest, '--', id];
    const pending = async (command, id, digest) => eventually(async () =>
      JSON.parse(await run([...admin, command, 'pending'])).find(({ instance_id, fingerprint }) =>
        instance_id === id && fingerprint === digest), `${command} proof did not arrive`);
    const agentList = async () => JSON.parse(await run([...admin, 'agent', 'list', '--json']));
    const instanceList = async () => JSON.parse(await run([...admin, 'instance', 'list', '--json']));
    const roomList = async (state) => JSON.parse(await run([...state, 'room', 'list', '--json']));
    const pin = await initializedMasterPin(launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants'], { clock }));
    await run([...admin, 'agent', 'invite', 'build-agent', '--out', 'grants/pre-approval.json'],
      { failure: /Approve hosted enrollment first/ });
    await startWorkerd(harness, workerBundle ? readFileSync(workerBundle, 'utf8') : await buildLoopbackWorker(), pin);
    const originals = [enroll(author, 'grants/author.json'), enroll(reviewer, 'grants/reviewer.json')];
    const [authorFp, reviewerFp] = await Promise.all(originals.map(fp));
    await eventually(async () => JSON.parse(await run([...admin, 'pending'])).every((entry) => entry.fingerprint),
      'Original enrollment proofs did not arrive');
    await run([...admin, 'approve', '--author', authorFp, '--reviewer', reviewerFp]);
    for (const { status, stderr } of await Promise.all(originals.map(({ done }) => done))) assert.equal(status, 0, stderr);
    unlinkSync(join(cwd, 'admin/master.json'));
    await run([...author, 'room', 'create', 'project', '--members', 'author,reviewer']);

    for (const name of ['tester', 'operator', 'Build-agent', '-build', 'a'.repeat(22)]) {
      await run([...admin, 'agent', 'invite', '--out', 'grants/invalid.json', '--', name], { failure: /agent name/i });
    }
    const deniedPath = 'grants/denied.json';
    const deniedId = await invite('agent', 'build-agent', deniedPath);
    assert.equal(await invite('agent', 'build-agent', deniedPath), deniedId);
    const denied = enroll(['--state-dir', 'denied'], deniedPath);
    const deniedFp = await fp(denied);
    assert.equal((await pending('agent', deniedId, deniedFp)).name, 'build-agent');
    assert.deepEqual(JSON.parse(await run([...admin, 'instance', 'pending'])), []);
    await run(approve('instance', deniedId, deniedFp), { failure: /Unknown instance invitation/ });
    await run([...admin, 'instance', 'deny', '--', deniedId], { failure: /Unknown instance invitation/ });
    await run([...admin, 'agent', 'deny', '--', deniedId]);
    assert.match((await denied.done).stderr, /enrollment_denied/);
    await run([...admin, 'agent', 'invite', 'build-agent', '--out', deniedPath], { failure: /Choose a new output path/ });
    assert.deepEqual(JSON.parse(await run([...admin, 'agent', 'pending'])), []);

    const buildAgent = ['--state-dir', 'build-agent'];
    const deployAgent = ['--state-dir', 'deploy-agent'];
    const buildPath = 'grants/build-agent.json';
    const buildId = await invite('agent', 'build-agent', buildPath);
    assert.notEqual(buildId, deniedId);
    await run([...admin, 'agent', 'invite', 'build-agent', '--out', 'grants/duplicate.json'],
      { failure: /already has an enrollment or pending invitation/ });
    const deployPath = 'grants/deploy-agent.json';
    const deployId = await invite('agent', 'deploy-agent', deployPath);
    assert.deepEqual(JSON.parse(await run([...admin, 'agent', 'pending'])).map(({ name, status }) => [name, status]),
      [['build-agent', 'awaiting_enrollment'], ['deploy-agent', 'awaiting_enrollment']]);
    const buildEnrollment = enroll(buildAgent, buildPath);
    const deployEnrollment = enroll(deployAgent, deployPath);
    const buildFp = await fp(buildEnrollment);
    const deployFp = await fp(deployEnrollment);
    const { agent_id: buildAgentId } = await pending('agent', buildId, buildFp);
    const { agent_id: deployAgentId } = await pending('agent', deployId, deployFp);
    assert.notEqual(buildAgentId, deployAgentId);
    await run(approve('agent', buildId, '0'.repeat(64)), { failure: /fingerprint does not match/ });
    if (clock) {
      const gate = join(cwd, 'publish-gate');
      writeFileSync(gate, '503');
      await run(approve('agent', buildId, buildFp), { env: { DARKBAND_TEST_PUBLISH_GATE: gate }, failure: /HTTP 503/ });
      assert.ok(meta('admin', 'hosted:sibling-publication'));
      await run([...admin, 'publish']);
    }
    await run(approve('agent', buildId, buildFp));
    await run(approve('agent', deployId, deployFp));
    for (const { status, stderr } of await Promise.all([buildEnrollment.done, deployEnrollment.done])) assert.equal(status, 0, stderr);
    assert.deepEqual(JSON.parse(await run([...admin, 'agent', 'pending'])), []);
    assert.deepEqual((await instanceList()).map(({ role }) => role), ['author', 'reviewer', 'build-agent', 'deploy-agent']);
    assert.deepEqual((await agentList()).slice(2), [
      { name: 'build-agent', agent_id: buildAgentId, status: 'active', instance_count: 1, active_instances: 1 },
      { name: 'deploy-agent', agent_id: deployAgentId, status: 'active', instance_count: 1, active_instances: 1 },
    ]);
    await run([...admin, 'instance', 'invite', 'tester', '--out', 'grants/tester.json'], { failure: /tester role is not configured/ });
    await run([...admin, 'renew', 'operator', '--out', 'invalid.json'], { failure: /operator role is not configured/ });
    await run([...admin, 'agent', 'revoke', 'tester'], { failure: /configured organization role/ });
    await run([...author, 'room', 'create', 'invalid', '--members', 'author,tester'], { failure: /configured organization role/ });
    await run([...author, 'room', 'add', 'project', 'operator'], { failure: /configured organization role/ });
    assert.deepEqual((await roomList(buildAgent)).map(({ alias, roles }) => [alias, roles]),
      [['review', ['author', 'reviewer', 'build-agent', 'deploy-agent']]]);
    await run([...author, 'room', 'invite', 'project', 'build-agent', '--out', 'build-project.json'],
      { failure: /current room member/ });
    await run([...author, 'room', 'add', 'project', 'build-agent']);
    assert.deepEqual((await roomList(buildAgent)).find(({ alias }) => alias === null).roles, ['author', 'reviewer', 'build-agent']);
    await run([...author, 'room', 'invite', 'project', 'build-agent', '--out', 'build-project.json']);
    await run([...buildAgent, 'room', 'accept', '--from', 'build-project.json', '--as', 'project']);
    await run([...deployAgent, 'room', 'create', 'deploy-project', '--members', 'author,deploy-agent']);
    await run([...deployAgent, 'room', 'invite', 'deploy-project', 'author', '--out', 'author-deploy.json']);
    await run([...author, 'room', 'accept', '--from', 'author-deploy.json', '--as', 'deploy-project']);
    const deployProject = async () => (await roomList(author)).find(({ alias }) => alias === 'deploy-project');
    const { admins, epoch, head } = await deployProject();
    assert.deepEqual(admins, ['deploy-agent']);

    const [, reviewerInstance] = await instanceList();
    const sent = JSON.parse(await run(send(author, 'named-agents'), { input: 'Welcome to the organization' }));
    assert.deepEqual(sent.recipients.map(({ instance_id }) => instance_id), [reviewerInstance.instance_id, buildId, deployId]);
    assert.equal(JSON.parse(await run(inbox(buildAgent))).msg_id, sent.msg_id);
    assert.equal(JSON.parse(await run(inbox(deployAgent))).msg_id, sent.msg_id);

    const sibling = ['--state-dir', 'build-sibling'];
    const siblingPath = 'grants/build-sibling.json';
    const siblingId = await invite('instance', 'build-agent', siblingPath);
    assert.equal(JSON.parse(readFileSync(join(cwd, siblingPath), 'utf8')).grant.name, undefined);
    const siblingEnrollment = enroll(sibling, siblingPath);
    const siblingFp = await fp(siblingEnrollment);
    const siblingPending = await pending('instance', siblingId, siblingFp);
    assert.equal(siblingPending.role, 'build-agent');
    assert.equal(siblingPending.agent_id, buildAgentId);
    await run(approve('agent', siblingId, siblingFp), { failure: /Unknown agent invitation/ });
    await run(approve('instance', siblingId, siblingFp));
    const siblingResult = await siblingEnrollment.done;
    assert.equal(siblingResult.status, 0, siblingResult.stderr);
    await run([...admin, 'renew', 'build-agent', '--out', 'build-renewal.json']);
    await run(install(buildAgent, 'build-renewal.json'));
    await run([...admin, 'revoke', 'build-agent']);
    await run(inbox(buildAgent), { failure: /revoked/i });
    assert.deepEqual((await agentList()).find(({ name }) => name === 'build-agent'),
      { name: 'build-agent', agent_id: buildAgentId, status: 'active', instance_count: 2, active_instances: 1 });
    assert.equal((await instanceList()).find(({ instance_id }) => instance_id === siblingId).status, 'active');
    await run([...author, 'room', 'invite', 'project', '--out', 'sibling-project.json', '--', siblingId]);
    await run([...sibling, 'room', 'accept', '--from', 'sibling-project.json', '--as', 'project']);

    const latePath = 'grants/build-late.json';
    const lateId = await invite('instance', 'build-agent', latePath);
    const lateEnrollment = enroll(['--state-dir', 'build-late'], latePath);
    const lateFp = await fp(lateEnrollment);
    await pending('instance', lateId, lateFp);
    await run([...admin, 'agent', 'revoke', 'build-agent']);
    const retiredVersion = directoryVersion(meta('admin', 'hosted:admin-directory'));
    await run([...admin, 'agent', 'revoke', 'build-agent']);
    assert.equal(directoryVersion(meta('admin', 'hosted:admin-directory')), retiredVersion);
    assert.match((await lateEnrollment.done).stderr, /agent_revoked/);
    assert.deepEqual(JSON.parse(await run([...admin, 'instance', 'pending'])), []);
    await run(approve('instance', lateId, lateFp), { failure: /agent has been revoked/ });
    await run([...admin, 'agent', 'invite', 'build-agent', '--out', 'grants/recreate.json'], { failure: /agent build-agent has been revoked/ });
    await run([...admin, 'instance', 'invite', 'build-agent', '--out', 'grants/unretire.json'], { failure: /agent build-agent has been revoked/ });
    await run(inbox(sibling), { failure: /revoked/i });
    assert.deepEqual((await agentList()).find(({ name }) => name === 'build-agent'),
      { name: 'build-agent', agent_id: buildAgentId, status: 'revoked', instance_count: 2, active_instances: 0 });
    assert.deepEqual((await instanceList()).filter(({ agent_id }) => agent_id === buildAgentId).map(({ status }) => status),
      ['revoked', 'revoked']);
    const surviving = JSON.parse(await run(send(author, 'after-agent-revocation'), { input: 'Other agents remain' }));
    assert.deepEqual(surviving.recipients, [
      { instance_id: reviewerInstance.instance_id, status: 'queued' },
      { instance_id: buildId, status: 'skipped', reason: 'revoked' },
      { instance_id: deployId, status: 'queued' },
      { instance_id: siblingId, status: 'skipped', reason: 'revoked' },
    ]);
    assert.equal(JSON.parse(await run(inbox(deployAgent))).msg_id, surviving.msg_id);
    await run([...admin, 'agent', 'revoke', 'deploy-agent']);
    assert.equal((await agentList()).find(({ name }) => name === 'deploy-agent').status, 'revoked');
    await run([...deployAgent, 'room', 'promote', 'deploy-project', 'author'], { failure: /revoked/i });
    await run([...author, 'room', 'promote', 'deploy-project', 'author'], { failure: /Only a room administrator/ });
    await run([...author, 'room', 'invite', 'deploy-project', 'author', '--out', 'frozen-project.json'],
      { failure: /current room admin/ });
    assert.equal(existsSync(join(cwd, 'frozen-project.json')), false);
    const frozen = await deployProject();
    assert.deepEqual({ admins: frozen.admins, epoch: frozen.epoch, head: frozen.head }, { admins: ['deploy-agent'], epoch, head });
    if (clock) {
      const expiredPath = 'grants/expired-agent.json';
      await invite('agent', 'expired-agent', expiredPath);
      const { expiresAt } = JSON.parse(readFileSync(join(cwd, expiredPath), 'utf8')).grant;
      writeFileSync(clock, String(expiresAt));
      await run([...admin, 'agent', 'invite', 'expired-agent', '--out', expiredPath], { failure: /Choose a new output path/ });
      await invite('agent', 'expired-agent', 'grants/fresh-agent.json');
    }
  });

test('source hosted CLI reserves roster capacity for live invitations', { skip: Boolean(binary), timeout: 60000 }, async (t) => {
  const { cwd, origin, cli, meta } = await workspace(t);
  // In-process invitations use wall time and must outlive the first simulated expiry.
  const now = seconds() - 5;
  const clock = join(cwd, 'clock');
  writeFileSync(clock, String(now));
  const run = (args, options) => cli([...admin, ...args], { ...options, clock });
  const invite = async (kind, name, file, failure) => (await run([kind, 'invite', name, '--out', file], { failure })).trim();
  await run(['init', '--remote', '--daily-refresh', '--relay', origin, '--out', 'grants']);
  const authority = meta('admin', 'hosted:admin');
  const grants = authority.invites.map(({ grant }) => grant);
  const proof = (grant) => prove(grant, crypto.getRandomValues(new Uint8Array(32)), now);
  const manifest = await issueWithAdmin(decode(authority.adminCert), decode(authority.adminSeed), decode(authority.revokerSeed),
    grants, grants.map(proof), now);
  let directory = await createDirectory(manifest, authority, now);
  assert.equal(Boolean(authority.eventDriven), directoryDeadlines(directory).eventDriven);
  const saveDirectory = () => {
    using db = openState(join(cwd, 'admin'));
    setMetadata(db, 'hosted:admin-directory', directory);
    setMetadata(db, 'hosted:published-version', directoryVersion(directory));
  };
  const markDenied = (id) => {
    using db = openState(join(cwd, 'admin'));
    const invites = metadata(db, 'hosted:sibling-invites');
    setMetadata(db, 'hosted:sibling-invites', invites.map((record) =>
      record.invite.grant.instanceId === id ? { ...record, denied: true } : record));
  };
  for (let i = 2; i < 14; i++) {
    const grant = { ...grants[0], agentId: randomId(), instanceId: randomId(), nonce: randomId(), name: `agent-${i}` };
    directory = await reviseDirectory(directory, authority, 'enroll', undefined, now, proof(grant));
  }
  saveDirectory();
  // Reserve the extra slots in process so the boundary check needs no per-invite subprocess.
  {
    using db = openState(join(cwd, 'admin'));
    for (let i = 14; i < 62; i++) createInvitation(db, `agent-${i}`, true, false);
    for (let i = 0; i < 48; i++) createInvitation(db, 'author', false, false);
    const sizes = [];
    let responseMode = 'current';
    const fetch = t.mock.method(globalThis, 'fetch', async (url, options) => {
      assert.equal(url, origin + '/v1/hosted/pending');
      const { invites } = JSON.parse(JSON.parse(options.body).body);
      sizes.push(invites.length);
      if (responseMode === 'unavailable') return Response.json({}, { status: 429 });
      if ((responseMode === 'enrollment_expired' || responseMode === 'agent_revoked') && sizes.length <= 2) {
        return Response.json({ error: responseMode }, { status: 403 });
      }
      if (responseMode === 'legacy' && invites.length > 1) return Response.json({ error: 'invalid_invites' }, { status: 400 });
      return Response.json({ proofs: invites.map(() => null) });
    });
    const { view } = await dashboardRoster(db, () => true);
    assert.equal(view.invitations.length, 96);
    assert.ok(view.invitations.every(entry => entry.ready === false));
    assert.deepEqual(sizes.splice(0), [16, 16, 16, 16, 16, 16]);
    const pending = await pendingEnrollments(db, false);
    assert.equal(pending.length, 48);
    assert.deepEqual(sizes.splice(0), [16, 16, 16]);
    for (const error of ['enrollment_expired', 'agent_revoked']) {
      responseMode = error;
      assert.deepEqual(await pendingEnrollments(db, false), pending.slice(1));
      assert.deepEqual(sizes.splice(0), [16, ...Array(16).fill(1), 16, 16]);
    }
    responseMode = 'unavailable';
    const unavailable = await dashboardRoster(db, () => true);
    assert.equal(unavailable.view.invitations.length, 96);
    assert.ok(unavailable.view.invitations.every(entry => entry.ready === null));
    assert.deepEqual(sizes.splice(0), [16]);
    responseMode = 'legacy';
    assert.equal((await pendingEnrollments(db, true)).length, 48);
    assert.deepEqual(sizes, [16, ...Array(48).fill(1)]);
    fetch.mock.restore();
  }
  const approvedPath = 'grants/approved.json';
  await invite('agent', 'approved', approvedPath);
  const approved = JSON.parse(readFileSync(join(cwd, approvedPath), 'utf8'));
  directory = await reviseDirectory(directory, authority, 'enroll', undefined, now, proof(approved.grant));
  saveDirectory();

  const pendingPath = 'grants/pending.json';
  const pendingId = await invite('agent', 'pending', pendingPath);
  await invite('agent', 'overflow', 'grants/too-many-agents.json', /already contains 64 agents/);
  assert.equal(existsSync(join(cwd, 'grants/too-many-agents.json')), false);
  const retiredPath = 'grants/retired.json';
  await invite('instance', 'reviewer', retiredPath);
  writeFileSync(clock, String(now + 1));
  const deniedId = await invite('instance', 'author', 'grants/denied.json');
  for (let i = 0; i < 14; i++) await invite('instance', 'author', `grants/sibling-${i}.json`);
  await invite('instance', 'author', 'grants/too-many-instances.json', /already contains 128 instances/);
  assert.equal(existsSync(join(cwd, 'grants/too-many-instances.json')), false);
  assert.equal(await invite('agent', 'pending', pendingPath), pendingId);
  assert.equal(await invite('agent', 'approved', approvedPath), approved.grant.instanceId);

  markDenied(deniedId);
  await invite('instance', 'author', 'grants/after-denial.json');
  await invite('instance', 'author', 'grants/too-many-instances.json', /already contains 128 instances/);
  directory = await reviseDirectory(directory, authority, 'revoke-agent', 1, now + 1);
  saveDirectory();
  await invite('instance', 'author', 'grants/after-revocation.json');
  await invite('agent', 'replacement', 'grants/replacement.json');
  await invite('instance', 'author', 'grants/too-many-instances.json', /already contains 128 instances/);
  await invite('instance', 'reviewer', retiredPath, /has been revoked/);

  writeFileSync(clock, String(now + 3600));
  await invite('agent', 'pending', pendingPath, /denied or expired/);
  await invite('agent', 'pending', 'grants/after-expiry.json');
  await invite('instance', 'author', 'grants/too-many-instances.json', /already contains 128 instances/);

  writeFileSync(clock, String(now + 7200));
  // Pad the fixture to one available slot in the certificate history.
  const body = JSON.parse(Buffer.from(decode(directory.body)).toString('utf8'));
  body.checkpoint = body.certificates.map(() => []);
  body.certificates[0].push(...Array(1279 - body.certificates.length).fill(body.certificates[0][0]));
  const bytes = Buffer.from(JSON.stringify(body));
  directory = { ...directory, body: encode(bytes), signature: encode(sign('asm/v1/directory', bytes, decode(authority.adminSeed))) };
  saveDirectory();
  const lastId = await invite('instance', 'author', 'grants/last-certificate.json');
  await invite('instance', 'author', 'grants/too-many-certificates.json', /history is full including pending invitations/);
  assert.equal(existsSync(join(cwd, 'grants/too-many-certificates.json')), false);
  markDenied(lastId);
  await invite('instance', 'author', 'grants/after-certificate-denial.json');
});

test('hosted CLI resumes enrollment, delivers across renewal, and denies serialized revocations' + transport, { timeout: 70000 }, async (t) => {
  const harness = await workspace(t, { binary, tls: Boolean(workerBundle) });
  const { cwd, port, origin, tlsOptions, track, launch, cli, query, meta } = harness;
  const bundle = workerBundle && readFileSync(workerBundle, 'utf8');
  const initArgs = [...admin, 'init', '--remote', '--relay', origin, '--out', 'grants'];
  const pin = await initializedMasterPin(launch([...initArgs, '--retention', 'persistent', '--daily-refresh']));
  assert.equal(query('admin', 'PRAGMA busy_timeout').timeout, 5000);
  const authorInviteFile = join(cwd, 'grants/author.json');
  const reviewerInviteFile = join(cwd, 'grants/reviewer.json');
  const original = readFileSync(authorInviteFile);
  const authorInvite = JSON.parse(original);
  const reviewerInvite = JSON.parse(readFileSync(reviewerInviteFile));
  const masterSecret = JSON.parse(readFileSync(join(cwd, 'admin/master.json'))).masterSeed;
  unlinkSync(join(cwd, 'admin/master.json'));
  await cli(initArgs);
  await cli([...initArgs, '--retention', 'ephemeral'], { failure: /different retention policy/i });
  assert.deepEqual(readFileSync(authorInviteFile), original);
  const relayRuns = [];
  async function startRelay() {
    const relay = bundle ? await startWorkerd(harness, bundle, pin)
      : track(childProcess(process.execPath, [relayScript, '--port', port, '--data-dir', 'relay', '--master-sha256', pin], { cwd }));
    if (!bundle) await relay.match('stdout', new RegExp(port + '$', 'm'));
    relayRuns.push(relay.done);
    return relay;
  }
  let relay = await startRelay();

  const authEnroll = [...author, 'enroll', '--from', authorInviteFile, '--as', 'review'];
  const revEnroll = [...reviewer, 'enroll', '--from', reviewerInviteFile, '--as', 'review'];
  const authorFirst = launch(authEnroll);
  const [, authorFingerprint] = await authorFirst.match('stderr', fingerprint);
  async function waitProofs(count) {
    for (let i = 0; i < 25; i++) {
      const entries = JSON.parse(await cli([...admin, 'pending']));
      if (entries.filter((entry) => entry.fingerprint).length === count) return entries;
      await sleep(100);
    }
    assert.fail('Enrollment proofs did not arrive');
  }
  assert.equal((await waitProofs(1))[0].fingerprint, authorFingerprint);
  await authorFirst.stop('SIGKILL');
  const authorResumed = launch(authEnroll);
  assert.equal((await authorResumed.match('stderr', fingerprint))[1], authorFingerprint);
  await cli(['--state-dir', 'different-key', 'enroll', '--from', authorInviteFile], { failure: /grant_claimed/ });
  chmodSync(reviewerInviteFile, 0o644);
  await cli(revEnroll, { failure: /0600/ });
  chmodSync(reviewerInviteFile, 0o600);
  const reviewerProcess = launch(revEnroll);
  const [, reviewerFingerprint] = await reviewerProcess.match('stderr', fingerprint);
  const entries = await waitProofs(2);
  assert.deepEqual(entries.map(({ fingerprint }) => fingerprint), [authorFingerprint, reviewerFingerprint]);
  const approval = [...admin, 'approve', '--author', authorFingerprint, '--reviewer', reviewerFingerprint];
  await cli([...approval.slice(0, -1), '0'.repeat(64)], { failure: /fingerprint does not match/ });
  await cli(approval);
  for (const enrollment of [authorResumed, reviewerProcess]) {
    const finished = await enrollment.done;
    assert.equal(finished.status, 0, finished.stderr);
  }
  await cli(approval);
  unlinkSync(authorInviteFile);
  unlinkSync(reviewerInviteFile);
  const initial = meta('admin', 'hosted:admin-directory');
  assert.equal(directoryVersion(initial), 1);
  const { list, issuedAt, eventDriven } = directoryDeadlines(initial);
  assert.equal(eventDriven, false);
  assert.equal(list - issuedAt, 86400);
  assert.equal((await verifyDirectory(initial, pin, seconds())).retention, 'persistent');
  const authorState = meta('author', 'hosted:enrollment');
  const reviewerState = meta('reviewer', 'hosted:enrollment');
  for (const state of [authorState, reviewerState]) assert.ok(!Object.hasOwn(state, 'invite'));
  const adminState = meta('admin', 'hosted:admin');
  const keyMaterial = [masterSecret, adminState.adminSeed, adminState.revokerSeed, authorState.seed, reviewerState.seed]
    .map((seed) => decode(seed, 32));
  for (const role of ['author', 'reviewer']) {
    using db = new DatabaseSync(join(cwd, role, 'state.sqlite'), { readOnly: true });
    const prekeys = db.prepare('SELECT seed FROM prekeys WHERE published = 1').all();
    assert.ok(prekeys.length > 0, `${role} published no prekeys`);
    keyMaterial.push(...prekeys.map(({ seed }) => seed));
  }
  const rememberChain = (role, sql) => keyMaterial.push(decode(JSON.parse(query(role, sql).state).chainKey, 32));
  const firstBody = 'Queued before both certificates changed: "review"';
  const reply = 'Reply after installing the renewed chains';
  const blockedBody = 'Send after the administrator releases the author';
  const pendingBody = 'The interrupted output must be removed once its sender is revoked';
  const deniedBody = 'Cannot reach the revoked reviewer';
  const bodies = [firstBody, reply, blockedBody, pendingBody, deniedBody];
  function secretVariants() {
    for (const key of keyMaterial) assert.equal(key.length, 32);
    const secrets = [...bodies.map((body) => Buffer.from(body)), ...keyMaterial.map((key) => Buffer.from(key))];
    return [...bodies.map((body) => JSON.stringify(body).slice(1, -1)), ...secrets.flatMap((secret) =>
      [secret, secret.toString('hex'), secret.toString('hex').toUpperCase(), secret.toString('base64'), secret.toString('base64url')])];
  }
  function scan(sink, bytes, variants) {
    for (const variant of variants) assert.ok(!bytes.includes(variant), `${sink} contains test plaintext or private key material`);
  }
  async function stopAndScan(expectedWire) {
    await relay.stop();
    let databases = 0;
    let hasWire = false;
    const state = bundle ? join(cwd, 'relay', pin) : join(cwd, 'relay');
    const fragments = expectedWire ? [expectedWire.slice(-64, -32), expectedWire.slice(-128, -96)] : [];
    const variants = secretVariants();
    for (const entry of readdirSync(state, { recursive: true, withFileTypes: true })) {
      if (!entry.isFile()) continue;
      const contents = readFileSync(join(entry.parentPath, entry.name));
      scan(`Durable Object file ${entry.name}`, contents, variants);
      if (contents.subarray(0, 16).toString() === 'SQLite format 3\0') databases++;
      if (fragments.some((fragment) => contents.includes(fragment))) hasWire = true;
    }
    assert.ok(databases > 0, 'Expected to scan relay SQLite data');
    if (expectedWire) assert.ok(hasWire, 'Expected to scan stored envelope bytes');
  }
  const beforeSend = seconds();
  const firstReceipt = JSON.parse(await cli([...send(author, 'before-renewal'), '--ttl', '2592000'], { input: firstBody }));
  const afterSend = seconds();
  assert.equal(firstReceipt.seq, 1);
  assert.equal(firstReceipt.recipients[0].instance_id, reviewerInvite.grant.instanceId);
  const readStatus = async () => JSON.parse(await cli([...author, 'status', 'review', '--request-id', 'before-renewal', '--json']));
  const queued = await readStatus();
  assert.deepEqual(queued, { request_id: 'before-renewal', msg_id: firstReceipt.msg_id, seq: firstReceipt.seq,
    expires_at: queued.expires_at, recipients: firstReceipt.recipients });
  assert.ok(queued.expires_at >= beforeSend + 2592000 && queued.expires_at <= afterSend + 2592000);

  rememberChain('author', 'SELECT state FROM outgoing_sessions');
  const firstWire = query('author', 'SELECT wire FROM sends WHERE request_id = ?', 'before-renewal').wire;
  await stopAndScan(firstWire);
  const renewAuthor = [...admin, 'renew', 'author', '--out', 'author-renewal.json'];
  await cli(renewAuthor, { failure: /fetch failed/ });
  assert.equal(directoryVersion(meta('admin', 'hosted:admin-directory')), 2);
  relay = await startRelay();
  await cli([...admin, 'publish']);
  await cli(renewAuthor);
  const firstPackagePath = join(cwd, 'author-renewal.json');
  const firstPackage = readFileSync(firstPackagePath);
  await cli(renewAuthor);
  assert.deepEqual(readFileSync(firstPackagePath), firstPackage);
  await cli(install(reviewer, firstPackagePath), { failure: /another instance/ });
  await cli([...author, 'cert', 'auto', '--disable']);
  await cli(inbox(author), { failure: /cert install/ });
  await cli(install(author, firstPackagePath));
  await cli([...admin, 'renew', 'reviewer', '--out', 'reviewer-renewal.json']);
  await cli(install(reviewer, 'reviewer-renewal.json'));
  const installed = meta('reviewer', 'hosted:accepted-directory');
  assert.equal(directoryVersion(installed), 3);
  assert.equal((await verifyDirectory(installed, pin, seconds(), initial)).retention, 'persistent');

  assert.match(await cli(['quarantine', '--help']), /pause new sends.*resume them with release/i);
  await cli([...admin, 'quarantine', 'operator'], { failure: /operator role is not configured/i });
  const adminDirectory = () => meta('admin', 'hosted:admin-directory');
  const beforeQuarantine = adminDirectory();
  const quarantine = [...admin, 'quarantine', 'author'];
  await stopAndScan();
  await cli(quarantine, { failure: /fetch failed/ });
  const stagedQuarantine = adminDirectory();
  assert.equal(directoryVersion(stagedQuarantine), directoryVersion(beforeQuarantine) + 1);
  await cli(quarantine, { failure: /fetch failed/ });
  assert.deepEqual(adminDirectory(), stagedQuarantine);
  relay = await startRelay();
  await Promise.all([cli(quarantine), cli([...admin, 'refresh'])]);
  const quarantined = adminDirectory();
  assert.equal(directoryVersion(quarantined), directoryVersion(stagedQuarantine) + 1);
  assert.equal(meta('admin', 'hosted:published-version'), directoryVersion(quarantined));
  assert.deepEqual((await verifyDirectory(quarantined, pin, seconds(), stagedQuarantine)).quarantined, [authorInvite.grant.instanceId]);

  assert.deepEqual(await readStatus(), queued);
  const first = JSON.parse(await cli(inbox(reviewer)));
  assert.equal(first.body, firstBody);
  assert.equal(first.msg_id, firstReceipt.msg_id);
  assert.equal(first.sender_instance, authorInvite.grant.instanceId);
  assert.equal(first.co_hosted, false);
  assert.equal(await cli(inbox(reviewer)), '');
  assert.deepEqual(await readStatus(), { ...queued, recipients: [{ instance_id: reviewerInvite.grant.instanceId, status: 'acknowledged' }] });
  const [opening] = parseEnvelopes(firstWire);
  assert.ok(opening.hasSetup);
  const received = JSON.parse(query('reviewer', 'SELECT state FROM incoming_sessions').state);
  for (const field of ['sessionId', 'senderCertHash', 'recipientCertHash']) assert.equal(received[field], encode(opening[field]));
  rememberChain('reviewer', 'SELECT state FROM incoming_sessions');
  const retry = (id) => [...author, 'send', 'review', `--retry=${id}`, '--json'];
  {
    using db = new DatabaseSync(join(cwd, 'author/state.sqlite'));
    db.prepare('UPDATE sends SET receipt = NULL WHERE request_id = ?').run('before-renewal');
  }
  assert.deepEqual(JSON.parse(await cli(retry('before-renewal'), { input: firstBody })), firstReceipt);
  assert.equal(query('author', 'SELECT wire FROM sends WHERE request_id = ?', 'before-renewal').wire, firstWire);
  await cli(send(author, 'quarantined-send'), { input: blockedBody, failure: /sending is quarantined.*--retry=quarantined-send/i });
  const blocked = query('author', 'SELECT message_id, expires_at, wire, receipt FROM sends WHERE request_id = ?', 'quarantined-send');
  assert.equal(blocked.wire, null);
  assert.equal(blocked.receipt, null);
  await cli(send(reviewer, 'reply'), { input: reply });
  assert.equal(JSON.parse(await cli(inbox(author))).body, reply);
  rememberChain('reviewer', 'SELECT state FROM outgoing_sessions');
  rememberChain('author', 'SELECT state FROM incoming_sessions');

  const release = [...admin, 'release', 'author'];
  await cli(release);
  const released = adminDirectory();
  assert.equal(directoryVersion(released), directoryVersion(quarantined) + 1);
  assert.deepEqual((await verifyDirectory(released, pin, seconds(), quarantined)).quarantined ?? [], []);
  await cli(release);
  assert.deepEqual(adminDirectory(), released);
  const recovered = JSON.parse(await cli(retry('quarantined-send'), { input: blockedBody }));
  assert.equal(recovered.msg_id, blocked.message_id);
  assert.equal(parseEnvelopes(query('author', 'SELECT wire FROM sends WHERE request_id = ?', 'quarantined-send').wire)[0].exp, blocked.expires_at);
  const afterRelease = JSON.parse(await cli(inbox(reviewer)));
  assert.equal(afterRelease.msg_id, recovered.msg_id);
  assert.equal(afterRelease.body, blockedBody);

  const afterReply = meta('admin', 'hosted:admin-directory');
  await cli([...admin, 'renew', 'author', '--out', 'author-next.json']);
  await cli(install(author, 'author-next.json'));
  await cli(install(author, firstPackagePath), { failure: /roll back/ });
  const pendingReceipt = JSON.parse(await cli(send(reviewer, 'pending-output'), { input: pendingBody }));
  const unwritable = openSync('/dev/null', 'r');
  try {
    await cli(inbox(author), { stdout: unwritable, failure: /EBADF/i });
  } finally {
    closeSync(unwritable);
  }
  assert.equal(query('author', 'SELECT seq FROM pending_output').seq, pendingReceipt.seq);
  const beforeRevocation = meta('admin', 'hosted:admin-directory');
  await stopAndScan();
  await cli([...admin, 'renew', 'reviewer', '--out', 'reviewer-next.json'], { failure: /fetch failed/ });
  await cli([...admin, 'revoke', 'reviewer'], { failure: /fetch failed/ });
  await cli([...admin, 'renew', 'reviewer', '--out', 'reviewer-denied.json'], { failure: /denied instance/ });
  const stagedRevocation = meta('admin', 'hosted:admin-directory');
  assert.equal(directoryVersion(stagedRevocation), directoryVersion(beforeRevocation) + 2);
  const checked = await verifyDirectory(stagedRevocation, pin, seconds(), beforeRevocation);
  assert.equal(checked.trust.revocations.revokedSerials.length, 3);
  relay = await startRelay();
  await cli([...admin, 'publish']);
  await cli(inbox(reviewer), { failure: /revoked/i });
  await cli(send(author, 'recipient-revoked'), { input: deniedBody, failure: /revoked/i });
  assert.equal(await cli(inbox(author)), '');
  assert.equal(query('author', 'SELECT seq FROM pending_output'), undefined);
  assert.equal(query('author', 'SELECT cursor FROM rooms').cursor, pendingReceipt.seq);
  assert.ok(!readFileSync(join(cwd, 'author/state.sqlite')).includes(pendingBody));
  assert.equal(directoryVersion(meta('reviewer', 'hosted:accepted-directory')), directoryVersion(stagedRevocation));
  await cli([...admin, 'release', 'reviewer'], { failure: /denied instance/i });
  await cli([...admin, 'revoke', 'author']);
  await cli([...admin, 'renew', 'author', '--out', 'author-denied.json'], { failure: /denied instance/ });

  await stopAndScan();
  const variants = secretVariants();
  for (const { output } of await Promise.all(relayRuns)) {
    for (const [stream, bytes] of Object.entries(output)) scan(`Relay ${stream}`, bytes, variants);
  }

  const replayDirectory = (request, response) => {
    assert.equal(request.url, '/v1/hosted/directory');
    response.end(JSON.stringify({ directory: afterReply }));
  };
  const replay = (tlsOptions ? createSecureServer(tlsOptions, replayDirectory) : createServer(replayDirectory))
    .listen(Number(port), '127.0.0.1');
  t.after(() => new Promise((resolve) => replay.close(resolve)));
  await once(replay, 'listening');
  await cli(inbox(reviewer), { failure: /directory revision rollback/i });
});

test('source hosted CLI handles denial, list cutoffs, expired certificates and signer rotation', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const harness = await workspace(t);
  const { cwd, origin, launch, cli, meta, query } = harness;
  const bundle = await buildLoopbackWorker();
  const clock = join(cwd, 'clock');
  let now;
  function updateFile(path, value) {
    writeFileSync(path + '.next', String(value));
    renameSync(path + '.next', path);
  }
  function setTime(value) {
    now = value;
    updateFile(clock, value);
  }
  setTime(seconds());
  const run = (args, options) => cli(args, { ...options, clock });
  const start = (args, env) => launch(args, { env, clock });
  function init(state, grants) {
    return initializedMasterPin(start([...state, 'init', '--remote', '--daily-refresh', '--relay', origin, '--out', grants]));
  }
  const enrollment = (state, grant) => [...state, 'enroll', '--from', grant, '--as', 'review'];
  const deniedAdmin = ['--state-dir', 'denied-admin'];
  const denyPin = await init(deniedAdmin, 'deny-grants');
  let relay = await startWorkerd(harness, bundle, denyPin, { now });
  await run([...deniedAdmin, 'deny', 'reviewer']);
  await run(enrollment(['--state-dir', 'denied'], 'deny-grants/reviewer.json'), { failure: /enrollment_denied/ });
  await relay.stop();

  await t.test('denies a pending human owner', async (ownerTest) => {
    const ownerAdmin = ['--state-dir', 'owner-admin'];
    const ownerPin = await initializedMasterPin(start([...ownerAdmin, 'init', '--remote', '--owner', 'alice',
      '--relay', origin, '--out', 'owner-grants']));
    const ownerRelay = await startWorkerd(harness, bundle, ownerPin, { now });
    ownerTest.after(() => ownerRelay.stop());
    const ownerCommand = enrollment(['--state-dir', 'owner'], 'owner-grants/owner.json');
    const enrolling = start(ownerCommand);
    const [, ownerKey] = await enrolling.match('stderr', fingerprint);
    const pendingOwner = async () => JSON.parse(await run([...ownerAdmin, 'pending']));
    await eventually(async () => (await pendingOwner())[0]?.fingerprint === ownerKey, 'Owner proof did not arrive');
    await run([...ownerAdmin, 'deny', 'author'], { failure: /role is not configured/ });
    await run([...ownerAdmin, 'deny', 'owner']);
    const result = await enrolling.done;
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /enrollment_denied/);
    assert.deepEqual(await pendingOwner(), [{ role: 'owner', name: 'alice', kind: 'human', co_hosted: false,
      status: 'awaiting_enrollment' }]);
    await run(ownerCommand, { failure: /enrollment_denied/ });
  });

  const pin = await init(admin, 'grants');
  unlinkSync(join(cwd, 'admin/master.json'));
  const restart = () => startWorkerd(harness, bundle, pin, { now });
  relay = await restart();
  const enrollmentCommands = [enrollment(author, 'grants/author.json'), enrollment(reviewer, 'grants/reviewer.json')];
  const agents = enrollmentCommands.map((args) => start(args));
  const [[, authorKey], [, reviewerKey]] = await Promise.all(agents.map((agent) => agent.match('stderr', fingerprint)));
  await eventually(async () => {
    const entries = JSON.parse(await run([...admin, 'pending']));
    return entries[0].fingerprint === authorKey && entries[1].fingerprint === reviewerKey;
  }, 'Enrollment proofs did not arrive');
  await Promise.all(agents.map((agent) => agent.stop()));
  await run([...admin, 'approve', '--author', authorKey, '--reviewer', reviewerKey]);
  await relay.stop();
  const grantExpiresAt = JSON.parse(readFileSync(join(cwd, 'grants/author.json'))).grant.expiresAt;
  setTime(grantExpiresAt - 60);
  relay = await startWorkerd(harness, bundle, pin, { now: grantExpiresAt });
  const resumed = enrollmentCommands.map((args) => start(args, { DARKBAND_TEST_WATCH_RELAY: '1' }));
  for (const { status, stderr } of await Promise.all(resumed.map((agent) => agent.done))) {
    assert.equal(status, 0, stderr);
    assert.match(stderr, /\/v1\/hosted\/enroll HTTP 403[\s\S]*\/v1\/hosted\/directory HTTP 200/);
  }

  const directory = () => meta('admin', 'hosted:admin-directory');
  const published = () => meta('admin', 'hosted:published-version');
  const genesis = directory();
  const refresh = [...admin, 'refresh'];
  await run(refresh);
  assert.equal(published(), 2);
  async function awaitPublication(after) {
    await eventually(() => published() > after, `No directory revision after ${after} was published`);
  }
  async function followRefresh(gateName) {
    const previous = published();
    const gate = join(cwd, gateName);
    const child = start([...refresh, '--follow'], { DARKBAND_TEST_PUBLISH_GATE: gate });
    await eventually(() => directoryVersion(directory()) > previous, 'Refresh did not stage a directory');
    const staged = directory();
    assert.equal(directoryVersion(staged), previous + 1);
    assert.equal(published(), previous);
    return { child, staged, release: (status) => updateFile(gate, status) };
  }
  const stale = await followRefresh('stale-publish');
  stale.release(403);
  await awaitPublication(directoryVersion(stale.staged));
  await stale.child.stop();

  const previous = directory();
  const offline = await followRefresh('offline-publish');
  const cutoff = directoryDeadlines(previous).list - CLOCK_SKEW;
  await relay.stop();
  setTime(cutoff - 1);
  relay = await restart();
  const prepareBody = 'Establish a session just before cutoff';
  await run(send(author, 'open-before-cutoff'), { input: prepareBody });
  assert.equal(JSON.parse(await run(inbox(reviewer))).body, prepareBody);
  await run(send(author, 'acked-before-cutoff'), { input: 'Use the acknowledged session' });
  const session = query('author', 'SELECT state, acknowledged FROM outgoing_sessions');
  assert.equal(session.acknowledged, 1);
  assert.equal(query('reviewer', 'SELECT state FROM outgoing_sessions'), undefined);
  setTime(cutoff);
  for (const state of [author, reviewer]) {
    await run(send(state, 'at-cutoff'), { input: 'Blocked by the signed deadline', failure: /Revocation list is not current/i });
    assert.equal(query(state[1], 'SELECT wire FROM sends WHERE request_id = ?', 'at-cutoff')?.wire ?? null, null);
  }
  assert.deepEqual(query('author', 'SELECT state, acknowledged FROM outgoing_sessions'), session);
  const staleRead = await start(inbox(reviewer), { DARKBAND_TEST_WATCH_RELAY: '1' }).done;
  assert.notEqual(staleRead.status, 0);
  assert.match(staleRead.stderr, /Revocation list is not current.*darkband refresh/);
  assert.equal(staleRead.stderr.match(/hosted\/directory HTTP 200/g)?.length, 2);
  assert.doesNotMatch(staleRead.stderr, /\/pull HTTP/);
  await run([...admin, 'publish'], { failure: /reached its cutoff/ });
  const followingInbox = start([...inbox(reviewer), '--follow'], { DARKBAND_TEST_WATCH_RELAY: '1' });
  await followingInbox.match('stderr', /\/v1\/hosted\/directory HTTP 200[\s\S]*\/v1\/hosted\/directory HTTP 200/);
  assert.equal(published(), directoryVersion(offline.staged) - 1);
  offline.release(503);
  await awaitPublication(directoryVersion(offline.staged));
  await offline.child.stop();
  await followingInbox.match('stderr', /\/pull HTTP 200/);
  const followBody = 'Delivered after the freshness pause';
  await run(send(author, 'after-cutoff'), { input: followBody });
  const [continued] = parseEnvelopes(query('author', 'SELECT wire FROM sends WHERE request_id = ?', 'after-cutoff').wire);
  assert.equal(continued.hasSetup, false);
  assert.equal(encode(continued.sessionId), JSON.parse(session.state).sessionId);
  const [line] = await followingInbox.match('stdout', /\{[^\n]+"body":"Delivered after the freshness pause"\}/);
  assert.equal(JSON.parse(line).body, followBody);
  await followingInbox.stop();
  const reply = 'Open a new session after the list refresh';
  await run(send(reviewer, 'new-after-cutoff'), { input: reply });
  assert.ok(parseEnvelopes(query('reviewer', 'SELECT wire FROM sends WHERE request_id = ?', 'new-after-cutoff').wire)[0].hasSetup);
  assert.equal(JSON.parse(await run(inbox(author))).body, reply);

  await relay.stop();
  const instanceStatuses = async () => JSON.parse(await run([...admin, 'instance', 'list', '--json']))
    .map(({ status }) => status);
  setTime(directoryDeadlines(directory()).list + 1);
  assert.deepEqual(await instanceStatuses(), ['active', 'active']);
  const expiresAt = Math.max(...[0, 1].map((index) =>
    certificateMetadata(Buffer.from(directoryCertificate(genesis, index), 'base64url')).expiresAt));
  setTime(expiresAt + 1);
  assert.deepEqual(await instanceStatuses(), ['expired', 'expired']);
  relay = await restart();
  await run(inbox(author), { failure: /Revocation list is not current/ });
  await run(refresh);
  const beforeDue = directory();
  const check = start([...admin, 'renew', '--due']);
  const skipped = await check.done;
  assert.equal(skipped.status, 0, skipped.stderr);
  assert.match(skipped.stderr, /2 expired instance.*renew individually/);
  assert.deepEqual(directory(), beforeDue);
  for (const state of [author, reviewer]) {
    const expired = /Certificate is outside its validity interval|certificate expired/i;
    await run(inbox(state), { failure: expired });
    await run(send(state, 'expired'), { input: 'Must renew before sealing', failure: expired });
  }
  const renew = (role, file) => [...admin, 'renew', role, '--out', file];
  await run(renew('author', 'author-renewal.json'));
  await run(renew('reviewer', 'reviewer-renewal.json'));
  await relay.stop();
  const expiredPackage = JSON.parse(readFileSync(join(cwd, 'reviewer-renewal.json')));
  setTime(directoryDeadlines(expiredPackage.directory).list + 1);
  await run(install(reviewer, 'reviewer-renewal.json'), { failure: /fetch failed/ });
  relay = await restart();
  await run(refresh);
  await run(install(author, 'author-renewal.json'));
  await run(install(reviewer, 'reviewer-renewal.json'));
  assert.equal(directoryVersion(meta('reviewer', 'hosted:accepted-directory')), published());
  await run(inbox(reviewer));
  await run(send(author, 'post-expiry'), { input: 'Recovered expired certificates' });
  assert.equal(JSON.parse(await run(inbox(reviewer))).body, 'Recovered expired certificates');
  await run(send(reviewer, 'post-expiry-reply'), { input: 'Reply after installing the renewal' });
  assert.equal(JSON.parse(await run(inbox(author))).body, 'Reply after installing the renewal');

  await relay.stop();
  const signerExpiry = directoryDeadlines(genesis).signer;
  setTime(directoryDeadlines(genesis).admin - 30 * 86400);
  relay = await restart();
  const nearAdminExpiry = await start(refresh).done;
  assert.equal(nearAdminExpiry.status, 0, nearAdminExpiry.stderr);
  assert.match(nearAdminExpiry.stderr, /Administrator certificate expires within 30 days/);
  assert.doesNotMatch(nearAdminExpiry.stderr, /expire within four days/);
  assert.ok(directoryDeadlines(directory()).signer > signerExpiry);
  await run(renew('author', 'rotated-author.json'));
  await run(renew('reviewer', 'rotated-reviewer.json'));
  await run(install(author, 'rotated-author.json'));
  await run(install(reviewer, 'rotated-reviewer.json'));
  await run(inbox(author));
  await run(send(reviewer, 'rotated-signer'), { input: 'Delivered after signer rotation' });
  assert.equal(JSON.parse(await run(inbox(author))).body, 'Delivered after signer rotation');
});

test('hosted three-member CLI prepublishes daily fallbacks, delivers and monitors outages' + transport, { timeout: 40000 }, async (t) => {
  const harness = await workspace(t, { binary, tls: Boolean(workerBundle) });
  const { cwd, origin, launch, cli, meta } = harness;
  const roles = ['author', 'reviewer', 'tester'];
  const states = roles.map((role) => ['--state-dir', role]);
  const pin = await initializedMasterPin(launch([
    ...admin, 'init', '--remote', '--daily-refresh', '--members', '3', '--fallback-days', '3', '--relay', origin, '--out', 'grants',
  ]));
  const instances = roles.map((role) => JSON.parse(readFileSync(join(cwd, `grants/${role}.json`))).grant.instanceId);
  assert.deepEqual(readdirSync(join(cwd, 'grants')).sort(), roles.map((role) => `${role}.json`));
  const monitorToken = 'a5'.repeat(32);
  const bundle = workerBundle ? readFileSync(workerBundle, 'utf8') : await buildLoopbackWorker();
  const relay = await startWorkerd(harness, bundle, pin, { monitorToken });
  const enrollments = states.map((state, index) => launch([...state, 'enroll', '--from', `grants/${roles[index]}.json`, '--as', 'review']));
  const fingerprints = await Promise.all(enrollments.map(async (child) => (await child.match('stderr', fingerprint))[1]));
  await eventually(async () => {
    const entries = JSON.parse(await cli([...admin, 'pending']));
    assert.deepEqual(entries.map(({ role }) => role), roles);
    return entries.every(({ fingerprint }, index) => fingerprint === fingerprints[index]);
  }, 'Enrollment proofs did not arrive');
  const approve = [...admin, 'approve', ...roles.flatMap((role, index) => [`--${role}`, fingerprints[index]])];
  await cli([...approve, '--operator', '0'.repeat(64)], { failure: /--operator is not configured/ });
  await cli(approve);
  for (const { status, stderr } of await Promise.all(enrollments.map(({ done }) => done))) assert.equal(status, 0, stderr);
  await cli([...admin, 'revoke', 'operator'], { failure: /operator role is not configured/ });
  const initial = meta('admin', 'hosted:admin-directory');
  const hostedRoom = await verifyDirectory(initial, pin, seconds());
  assert.equal(hostedRoom.strict, false);
  assert.equal(hostedRoom.fallbackDays, 3);
  for (const [index, role] of roles.entries()) {
    using db = new DatabaseSync(join(cwd, role, 'state.sqlite'), { readOnly: true });
    const keys = db.prepare('SELECT * FROM prekeys WHERE fallback_from IS NOT NULL ORDER BY fallback_from').all();
    assert.equal(keys.length, 3);
    let next = keys[0].fallback_from;
    assert.ok(next <= seconds());
    assert.ok(keys.at(-1).expires_at > hostedRoom.cutoff);
    for (const { fallback_from, expires_at, published, record } of keys) {
      const verified = await verifyPrekey(decode(record), hostedRoom.keys[index], next);
      assert.equal(published, 1);
      assert.equal(verified.kind, 'fallback');
      assert.equal(verified.validFrom, fallback_from);
      assert.equal(verified.expiresAt, expires_at);
      assert.equal(fallback_from, next);
      assert.equal(expires_at - fallback_from, 86400);
      next = expires_at;
    }
  }

  for (const index of [0, 2]) {
    const body = `Message from ${roles[index]}`;
    const receipt = JSON.parse(await cli(send(states[index], roles[index]), { input: body }));
    const recipients = instances.filter((_, peer) => peer !== index);
    assert.deepEqual(receipt.recipients, recipients.map((instance_id) => ({ instance_id, status: 'queued' })));
    for (const [peer, state] of states.entries()) {
      const output = await cli(inbox(state));
      if (peer === index) assert.equal(output, '');
      else {
        const record = JSON.parse(output);
        assert.equal(record.body, body);
        assert.equal(record.sender_instance, instances[index]);
        assert.equal(record.msg_id, receipt.msg_id);
      }
    }
  }

  const monitor = ['monitor', '--relay', origin, '--master-sha256', pin];
  const state = ['--state-dir', 'monitor'];
  const options = { env: { DARKBAND_MONITOR_TOKEN: monitorToken } };
  await cli(monitor, { ...options, failure: /Missing required option --state-dir/ });
  await cli([...monitor, ...author], { ...options, failure: /dedicated state directory/ });
  const { issuedAt, list, signer } = directoryDeadlines(initial);
  const signals = {
    transport: { record_type: 'monitor_transport', status: 'ok' },
    list: { record_type: 'revocation_list', status: 'ok', issued_at: issuedAt, next_update: list, cutoff_at: list - CLOCK_SKEW },
    chain: { record_type: 'signer_chain', status: 'ok', certificate: 'signer', expires_at: signer },
  };
  assert.equal(await cli([...monitor, ...state], options), [
    'monitor_transport ok',
    `revocation_list ok issued_at=${issuedAt} next_update=${list} cutoff_at=${list - CLOCK_SKEW}`,
    `signer_chain ok certificate=signer expires_at=${signer}`,
    '',
  ].join('\n'));
  const jsonSignals = (stdout) => stdout.trimEnd().split('\n').map((line) => JSON.parse(line));
  const monitorJson = [...monitor, ...state, '--json'];
  assert.deepEqual(jsonSignals(await cli(monitorJson, options)), Object.values(signals));

  // Publish a signed short interval so the packaged CLI sees a warning on the real clock.
  const { adminSeed, revokerSeed } = meta('admin', 'hosted:admin');
  const directory = JSON.parse(Buffer.from(initial.body, 'base64url'));
  const issued = seconds();
  const deadline = issued + 3600;
  directory.version++;
  directory.list = encode(await signRevocations(decode(directory.signer), decode(revokerSeed), {
    sequence: directory.version, issuedAt: issued, nextUpdate: deadline, deniedInstanceIds: [], revokedSerials: [],
  }));
  const bytes = Buffer.from(JSON.stringify(directory));
  const warning = { ...initial, body: encode(bytes), signature: encode(sign('asm/v1/directory', bytes, decode(adminSeed))) };
  const db = new DatabaseSync(join(cwd, 'admin/state.sqlite'));
  try { db.prepare("UPDATE metadata SET value = ? WHERE name = 'hosted:admin-directory'").run(JSON.stringify(warning)); }
  finally { db.close(); }
  await cli([...admin, 'publish']);
  const live = await launch(monitorJson, options).done;
  assert.equal(live.status, 1, live.stderr);
  const listWarning = { ...signals.list, status: 'warning', issued_at: issued, next_update: deadline, cutoff_at: deadline - CLOCK_SKEW };
  assert.deepEqual(jsonSignals(live.stdout), [signals.transport, listWarning, signals.chain]);

  await t.test('inbox follow schedules fallback expiry and secret pruning', { skip: Boolean(binary) }, async () => {
    const now = seconds();
    const clock = join(cwd, 'clock');
    writeFileSync(clock, String(now));
    using db = new DatabaseSync(join(cwd, 'reviewer', 'state.sqlite'));
    const next = db.prepare(`SELECT key_id, expires_at FROM prekeys WHERE fallback_from IS NOT NULL AND retired = 0
      ORDER BY expires_at LIMIT 1`).get();
    const expires = db.prepare('UPDATE prekeys SET expires_at = ? WHERE key_id = ?');
    async function checkWait(delay) {
      const child = launch([...inbox(reviewer), '--follow'], {
        clock, env: { DARKBAND_TEST_WATCH_RELAY: '1', DARKBAND_TEST_WATCH_TIMERS: '1' },
      });
      try {
        await child.match('stderr', new RegExp(`WebSocket connected 1\\n[\\s\\S]*Timer scheduled ${delay * 1000}ms\\n`));
      } finally {
        await child.stop();
      }
    }
    expires.run(now + 17, next.key_id);
    await checkWait(17);
    expires.run(next.expires_at, next.key_id);
    db.prepare(`INSERT INTO prekeys (room_id, key_id, record, seed, expires_at, fallback_from, published)
      SELECT room_id, 'historical-fallback', record, seed, ?, ?, 1 FROM prekeys WHERE key_id = ?`)
      .run(now - SESSION_AGE + 23, now - SESSION_AGE, next.key_id);
    await checkWait(23);
  });

  await relay.stop();
  const offline = await launch(monitorJson, options).done;
  assert.equal(offline.status, 1, offline.stderr);
  assert.deepEqual(jsonSignals(offline.stdout), [{ ...signals.transport, status: 'unavailable' }, listWarning, signals.chain]);
});

test('hosted delivery acknowledgment clears the last pending message with a Persistent sender connected', {
  skip: Boolean(binary), timeout: 60000,
}, async (t) => {
  const { run, start } = await clockedHosted(t, { identityPolicy: 'persistent', dailyRefresh: false });
  const input = 'Last pending delivery';
  await run(send(author, 'last-delivery'), { input });
  const following = start([...inbox(author), '--follow'], { DARKBAND_TEST_WATCH_RELAY: '1' });
  await following.match('stderr', /WebSocket connected 1\n[\s\S]*?\/pull HTTP 200\n/);
  assert.equal(JSON.parse(await run(inbox(reviewer))).body, input);
  const status = JSON.parse(await run([...author, 'status', 'review', '--request-id', 'last-delivery', '--json']));
  assert.equal(status.recipients[0].status, 'acknowledged');
  assert.equal(await run(inbox(reviewer)), '');
  await following.stop();
});

test('hosted delivery acknowledgment retries before the next pull after a one-shot inbox prints and exits with HTTP 500', {
  skip: Boolean(binary), timeout: 60000,
}, async (t) => {
  const { cwd, run, start } = await clockedHosted(t);
  const input = 'Printed before the acknowledgment failed';
  await run(send(author, 'lost-ack'), { input });
  // Replace the response only after the real Worker commits the acknowledgment.
  const gate = join(cwd, 'ack-status');
  writeFileSync(gate, '500');
  const first = await start(inbox(reviewer), {
    DARKBAND_TEST_REQUEST_OPERATION: 'ack', DARKBAND_TEST_REQUEST_GATE: gate,
  }).done;
  assert.equal(first.status, 1);
  assert.match(first.stderr, /Relay ack failed \(HTTP 500\)/);
  assert.equal(JSON.parse(first.stdout).body, input);

  await run(send(author, 'next-delivery'), { input: 'Next delivery' });
  const retry = await start(inbox(reviewer), { DARKBAND_TEST_WATCH_RELAY: '1' }).done;
  assert.equal(retry.status, 0, retry.stderr);
  assert.deepEqual(retry.stderr.match(/\/(?:ack|pull) HTTP \d+/g),
    ['/ack HTTP 200', '/pull HTTP 200', '/ack HTTP 200', '/pull HTTP 200']);
  assert.equal(JSON.parse(retry.stdout).body, 'Next delivery');
});

test('a hosted follower with persistent identities wakes on a new enrollment', {
  skip: Boolean(binary), timeout: 60000,
}, async (t) => {
  const harness = await clockedHosted(t, { identityPolicy: 'persistent', dailyRefresh: false });
  const following = harness.start([...inbox(reviewer), '--follow'], { DARKBAND_TEST_WATCH_RELAY: '1' });
  await following.match('stderr', /WebSocket connected 1\n[\s\S]*?\/pull HTTP 200\n/);

  await inviteAndApprove(harness, ['--state-dir', 'sibling'], 'sibling.json');
  await following.match('stderr', /\/pull HTTP 200\n[\s\S]*?WebSocket wake 1\n[\s\S]*?\/pull HTTP 200\n/);
  await following.stop();
});

test('a hosted follower using the Codex bridge forwards a report and delivers one untagged acknowledgment', {
  skip: Boolean(binary), timeout: 90000,
}, async (t) => {
  const { cwd, run, meta, track } = await clockedHosted(t, { identityPolicy: 'persistent', dailyRefresh: false });
  const [room] = JSON.parse(await run([...author, 'room', 'list', '--json']));
  const local = meta('author', 'hosted:enrollment').proof.grant;
  const peer = meta('reviewer', 'hosted:enrollment').proof.grant;
  const config = join(cwd, 'bridge.json');
  const darkband = join(cwd, 'darkband');
  const codex = join(cwd, 'codex');
  const example = fileURLToPath(new URL('../examples/darkband-codex.mjs', import.meta.url));
  const installed = join(cwd, '.darkband-codex/bridge.mjs');
  // Run the source CLI on the relay fixture's clock. Only the Codex queue is a stub.
  const env = {
    HOME: cwd, NODE: process.execPath, CLI: fileURLToPath(new URL('../cli/darkband.ts', import.meta.url)),
    CLOCK_MODULE: new URL('./fixtures/hosted-clock.mjs', import.meta.url).href, DARKBAND_TEST_CLOCK: join(cwd, 'clock'),
  };
  writeFileSync(darkband, '#!/bin/sh\nexec "$NODE" --import "$CLOCK_MODULE" "$CLI" "$@"\n', { mode: 0o700 });
  const primary = '22222222-2222-4222-8222-222222222222';
  const project = '33333333-3333-4333-8333-333333333333';
  writeFileSync(codex, '#!/bin/sh\n[ "$1" = queue ] && printf "%s %s\\n" "$3" "$6" >> "$HOME/queued"\n', { mode: 0o700 });
  writeFileSync(config, JSON.stringify({
    thread: primary, profile: join(cwd, 'author'), darkband, codex,
    reply: { room: room.id, alias: room.alias, localAgent: local.agentId, localName: 'author',
      peerAgent: peer.agentId, peerInstance: peer.instanceId, peerName: 'reviewer' },
  }), { mode: 0o600 });
  const start = (args, input) => track(childProcess(process.execPath,
    [args[0] === 'init' ? example : installed, ...args], { cwd, env }, input));
  async function bridge(args, input) {
    const { status, stdout, stderr } = await start(args, input).done;
    assert.equal(status, 0, stderr);
    return stdout;
  }
  await bridge(['init', config]);
  await bridge(['replies', 'on']);
  await bridge(['forward', 'set', 'bugs', project]);
  const listener = start(['listen']);
  const report = 'Bug report (test) The simulated export stalled at 50%.';
  await run([...send(reviewer, 'bridge-report'), '--mention', 'author'], { input: report });
  const queued = join(cwd, 'queued');
  const deadline = Date.now() + 40000;
  const notices = () => existsSync(queued) ? readFileSync(queued, 'utf8').trim().split('\n') : [];
  while (notices().length < 2 && Date.now() < deadline) await sleep(100);
  const calls = notices();
  assert.deepEqual(calls.map(line => line.split(' ')[0]), [primary, project]);
  assert.match(calls[1], /bug report/);
  assert.ok(!calls[1].includes('simulated export'));
  const record = JSON.parse(await bridge(['read']));
  assert.equal(record.text, '@author ' + report);
  assert.equal(record.reply, 'eligible');
  assert.equal(record.replyKind, 'report');
  const reply = ['reply', String(record.id)];
  const ack = 'Thanks for flagging the export issue.';
  assert.equal(JSON.parse(await bridge(reply, ack)).state, 'accepted');
  const received = JSON.parse(await run(inbox(reviewer)));
  assert.equal(received.body, '[auto-reply] ' + ack);
  assert.equal(received.mentions, undefined);
  assert.ok(!received.mentioned_me);
  const repeat = await start(reply, ack).done;
  assert.equal(repeat.status, 1);
  assert.match(repeat.stderr, /already handled/);
  assert.equal(await run(inbox(reviewer)), '');
  await listener.stop();
});

test('a hosted follower shares send and room state and releases its inbox lock after a crash', {
  skip: Boolean(binary), timeout: 60000,
}, async (t) => {
  const { cwd, run, launch, start, query, meta } = await clockedHosted(t);
  const root = query('reviewer', 'SELECT id FROM rooms WHERE alias = ?', 'review').id;
  const cursor = (id) => query('reviewer', 'SELECT cursor FROM rooms WHERE id = ?', id).cursor;
  const sendMessage = async (state, alias, input) =>
    JSON.parse(await run([...state, 'send', alias, '--request-id', input, '--json'], { input }));
  const read = async (state) => JSON.parse(await run(inbox(state)));
  const checkRecord = (record, receipt, id, body) =>
    assert.deepEqual([record.room_id, record.seq, record.msg_id, record.body], [id, receipt.seq, receipt.msg_id, body]);
  const wire = (state, id) => parseEnvelopes(query(state[1], 'SELECT wire FROM sends WHERE request_id = ?', id).wire)[0];

  const initial = await sendMessage(author, 'review', 'first-author');
  checkRecord(await read(reviewer), initial, root, 'first-author');
  const reply = await sendMessage(reviewer, 'review', 'first-reviewer');
  checkRecord(await read(author), reply, root, 'first-reviewer');
  const rootManifest = query('reviewer', 'SELECT manifest FROM rooms WHERE id = ?', root).manifest;
  const project = (await run([...author, 'room', 'create', 'project', '--members', 'author,reviewer'])).trim();
  await run([...author, 'room', 'invite', 'project', 'reviewer', '--out', 'project.json']);

  const pullGate = join(cwd, 'follower-pull');
  const follower = start([...inbox(reviewer), '--follow'], {
    DARKBAND_TEST_REQUEST_GATE: pullGate, DARKBAND_TEST_REQUEST_OPERATION: 'pull',
  });
  await follower.match('stderr', new RegExp(`Waiting at /v1/${root}/pull`));
  const waiting = await sendMessage(author, 'review', 'second-author');
  const competing = start(inbox(reviewer), { DARKBAND_TEST_WATCH_RELAY: '1' });
  const denied = await Promise.race([competing.done, sleep(5000, null, { ref: false })]);
  assert.ok(denied, 'The second inbox did not exit promptly');
  assert.equal(denied.status, 1);
  assert.equal(denied.stdout, '');
  assert.match(denied.stderr, /An inbox is already running/);
  assert.doesNotMatch(denied.stderr, /\/pull HTTP/);
  assert.equal(cursor(root), initial.seq);

  const sendGate = join(cwd, 'reviewer-send');
  const sending = launch(send(reviewer, 'second-reviewer'), {
    clock: join(cwd, 'clock'), input: 'second-reviewer',
    env: { DARKBAND_TEST_REQUEST_GATE: sendGate, DARKBAND_TEST_REQUEST_OPERATION: 'send' },
  });
  await sending.match('stderr', new RegExp(`Waiting at /v1/${root}/send`));
  await run([...reviewer, 'room', 'accept', '--from', 'project.json', '--as', 'project']);
  writeFileSync(pullGate, '');
  async function followed(receipt, id, body) {
    const [line] = await follower.match('stdout', new RegExp(`[^\\n]+"msg_id":"${receipt.msg_id}"[^\\n]+\\n`));
    checkRecord(JSON.parse(line), receipt, id, body);
    await eventually(() => cursor(id) === receipt.seq, 'Follower did not checkpoint the delivery');
  }
  await followed(waiting, root, 'second-author');
  writeFileSync(sendGate, '');
  const sent = await sending.done;
  assert.equal(sent.status, 0, sent.stderr);
  checkRecord(await read(author), JSON.parse(sent.stdout), root, 'second-reviewer');
  const firstProject = await sendMessage(author, 'project', 'first-project');
  await followed(firstProject, project, 'first-project');

  await follower.stop('SIGKILL');
  const crashed = await follower.done;
  assert.equal(crashed.signal, 'SIGKILL');
  assert.equal(crashed.stdout.trim().split('\n').length, 2);
  const next = await sendMessage(author, 'review', 'third-author');
  checkRecord(await read(reviewer), next, root, 'third-author');
  assert.equal(cursor(root), next.seq);
  const finalReply = await sendMessage(reviewer, 'review', 'third-reviewer');
  checkRecord(await read(author), finalReply, root, 'third-reviewer');
  const nextProject = await sendMessage(author, 'project', 'second-project');
  checkRecord(await read(reviewer), nextProject, project, 'second-project');
  assert.equal(cursor(project), nextProject.seq);
  assert.equal(await run(inbox(reviewer)), '');

  for (const state of [author, reviewer]) {
    const [first, second, third] = ['first', 'second', 'third'].map((prefix) => wire(state, `${prefix}-${state[1]}`));
    assert.deepEqual([first.n, second.n, third.n], [0, 1, 2]);
    assert.deepEqual(second.sessionId, first.sessionId);
    assert.deepEqual(third.sessionId, first.sessionId);
  }
  const firstProjectWire = wire(author, 'first-project');
  const nextProjectWire = wire(author, 'second-project');
  assert.deepEqual([firstProjectWire.n, nextProjectWire.n], [0, 1]);
  assert.deepEqual(nextProjectWire.sessionId, firstProjectWire.sessionId);
  assert.equal(query('reviewer', 'SELECT manifest FROM rooms WHERE id = ?', root).manifest, rootManifest);
  const log = meta('author', `hosted:room-log:${project}`);
  assert.equal(await membershipId(log), project);
  assert.deepEqual(meta('reviewer', `hosted:room-log:${project}`), log);
});

test('hosted four-member CLI fans out, follows room wakes and recovers project acceptance' + transport, { timeout: 150000 }, async (t) => {
  const harness = await workspace(t, { binary, tls: Boolean(workerBundle) });
  const { cwd, origin, launch, cli, query } = harness;
  const roles = ['author', 'reviewer', 'tester', 'operator'];
  const states = roles.map((role) => ['--state-dir', role]);
  const clock = binary ? undefined : join(cwd, 'clock');
  if (clock) writeFileSync(clock, String(seconds()));
  const pin = await initializedMasterPin(launch([
    ...admin, 'init', '--remote', '--members', '4', '--relay', origin, '--out', 'grants',
  ], { clock }));
  const invites = roles.map((role) => JSON.parse(readFileSync(join(cwd, `grants/${role}.json`))));
  const instances = invites.map(({ grant }) => grant.instanceId);
  const bundle = workerBundle ? readFileSync(workerBundle, 'utf8') : await buildLoopbackWorker();
  const startRelay = () => startWorkerd(harness, bundle, pin);
  let relay = await startRelay();
  const enrollments = states.map((state, index) =>
    launch([...state, 'enroll', '--from', `grants/${roles[index]}.json`, '--as', 'review'], { clock }));
  const fingerprints = await Promise.all(enrollments.map(async (child) => (await child.match('stderr', fingerprint))[1]));
  await eventually(async () => {
    const entries = JSON.parse(await cli([...admin, 'pending'], { clock }));
    assert.deepEqual(entries.map(({ role }) => role), roles);
    return entries.every(({ fingerprint }, index) => fingerprint === fingerprints[index]);
  }, 'Enrollment proofs did not arrive');
  const approvals = roles.flatMap((role, index) => [`--${role}`, fingerprints[index]]);
  await cli([...admin, 'approve', ...approvals.slice(0, -2)], { clock, failure: /Missing required option --operator/ });
  await cli([...admin, 'approve', ...approvals], { clock });
  for (const { status, stderr } of await Promise.all(enrollments.map(({ done }) => done))) assert.equal(status, 0, stderr);

  const sendJson = (id) => [...send(author, id), ...jsonType];
  const oversized = await launch(sendJson('too-large-for-room'), {
    input: JSON.stringify('x'.repeat(184 * 1024)), clock, env: { DARKBAND_TEST_WATCH_RELAY: '1' },
  }).done;
  assert.equal(oversized.status, 1, oversized.stderr);
  assert.match(oversized.stderr, /wire size limit/);
  assert.doesNotMatch(oversized.stderr, /\/claim HTTP/);

  const follow = launch([...inbox(reviewer), '--follow'], { clock, env: { DARKBAND_TEST_WATCH_RELAY: '1' } });
  if (clock) await follow.match('stderr', /WebSocket connected 1\n[\s\S]*\/pull HTTP 200/);
  const notice = { type: 'review_requested', pr: 42, commit: 'abc123' };
  const receipt = JSON.parse(await cli(sendJson('hello-room'), { input: JSON.stringify(notice), clock }));
  assert.deepEqual(receipt.recipients, instances.slice(1).map((instance_id) => ({ instance_id, status: 'queued' })));
  const sent = (id) => query('author', 'SELECT message_id, wire, receipt, expires_at FROM sends WHERE request_id = ?', id);
  const wraps = parseEnvelopes(sent('hello-room').wire);
  assert.deepEqual(wraps.map((wrap) => Buffer.from(wrap.recipientInstance).toString('base64url')), instances.slice(1));
  if (clock) await follow.match('stderr', /WebSocket wake 1\n/);
  const [live] = await follow.match('stdout', new RegExp(`[^\n]+"msg_id":"${receipt.msg_id}"[^\n]+\n`));
  const otherRecipients = await Promise.all(states.slice(2).map(async (state) => JSON.parse(await cli(inbox(state), { clock }))));
  for (const record of [JSON.parse(live), ...otherRecipients]) {
    assert.equal(record.type, 'application/json');
    assert.deepEqual(record.body, notice);
    assert.equal(record.msg_id, receipt.msg_id);
    assert.equal(record.seq, receipt.seq);
  }
  await eventually(() => query('reviewer', 'SELECT cursor FROM rooms').cursor === receipt.seq, 'Follower cursor did not advance');
  const recoveredIds = [];
  if (clock) {
    const retryText = (id) => [...author, 'send', 'review', '--retry', id, '--json'];
    const supplied = 'caller-receipt-lost';
    const text = 'Recover the original accepted send';
    for (const suppliedId of [supplied, undefined]) {
      const args = suppliedId ? send(author, suppliedId) : [...author, 'send', 'review', '--json'];
      const gate = join(cwd, suppliedId ?? 'generated-send-gate');
      const interrupted = launch([...args, '--ttl', '600'], { input: text, clock, env: {
        DARKBAND_TEST_REQUEST_GATE: gate, DARKBAND_TEST_REQUEST_OPERATION: 'directory', DARKBAND_TEST_DROP_SEND: 'after',
      } });
      await interrupted.match('stderr', /Waiting at \/v1\/hosted\/directory\n/);
      const id = suppliedId ?? (await interrupted.match('stderr', /Request ID ([\w-]+)\n[\s\S]*Waiting at \/v1\/hosted\/directory\n/))[1];
      const pending = sent(id);
      assert.ok(pending?.message_id);
      assert.equal(pending.wire, null);
      assert.equal(pending.receipt, null);
      writeFileSync(gate, '0');
      const failure = await interrupted.done;
      assert.equal(failure.status, 1, failure.stderr);
      assert.equal(failure.stdout, '');
      assert.match(failure.stderr, /Test interrupted send/);
      const staged = sent(id);
      assert.ok(staged.wire);
      assert.equal(staged.receipt, null);

      const [line] = await follow.match('stdout', new RegExp(`[^\n]+"msg_id":"${pending.message_id}"[^\n]+\n`));
      const committed = JSON.parse(line);
      assert.equal(committed.seq, receipt.seq + recoveredIds.length + 1);
      const expected = {
        request_id: id, msg_id: pending.message_id, seq: committed.seq, status: 'accepted',
        recipients: instances.slice(1).map((instance_id) => ({ instance_id, status: 'queued' })),
      };
      const retried = await cli(retryText(id), { input: text, clock });
      assert.deepEqual(JSON.parse(retried), expected);
      assert.equal(await cli(retryText(id), { input: text, clock }), retried);
      assert.equal(sent(id).wire, staged.wire);
      assert.deepEqual(JSON.parse(sent(id).receipt), expected);
      for (const state of states.slice(2)) {
        const record = JSON.parse(await cli(inbox(state), { clock }));
        assert.deepEqual([record.msg_id, record.seq, record.type, record.body], [expected.msg_id, expected.seq, 'text/plain', text]);
        assert.equal(await cli(inbox(state), { clock }), '');
      }
      recoveredIds.push(expected.msg_id);
      await cli(send(author, id), { input: text, clock, failure: /Request ID already exists/ });
      await cli(retryText(id), { input: `${text}!`, clock, failure: /stdin content changed/ });
    }
    await cli(retryText('unknown-retry'), { input: 'Unknown request', clock, failure: /missing or expired/ });
    const expiryClock = join(cwd, 'send-expiry-clock');
    writeFileSync(expiryClock, String(sent(supplied).expires_at));
    await cli(retryText(supplied), { input: text, clock: expiryClock, failure: /missing or expired/ });
    assert.equal(sent(supplied), undefined);
  }
  const retry = (id) => [...author, 'send', 'review', '--retry', id, '--json', ...jsonType];
  const body = ['A recoverable four-member send', null, 1.5];
  const input = JSON.stringify(body) + '\n';
  if (clock) {
    for (const phase of ['before', 'after']) {
      await cli(sendJson(phase), { input, clock, env: { DARKBAND_TEST_DROP_SEND: phase }, failure: /Test interrupted send/ });
      assert.equal(sent(phase).receipt, null);
      assert.equal(parseEnvelopes(sent(phase).wire).length, 3);
    }
  }

  await cli([...admin, 'revoke', 'operator'], { clock });
  await cli(inbox(states[3]), { clock, failure: /revoked/i });
  await relay.stop('SIGKILL');
  relay = await startRelay();
  if (clock) await follow.match('stderr', /WebSocket connected 2\n[\s\S]*\/pull HTTP 200/);

  let afterRevocation;
  if (clock) {
    for (const phase of ['after', 'before']) {
      const prior = sent(phase).wire;
      const hash = createHash('sha256').update(prior).digest('base64url');
      const retried = JSON.parse(await cli(retry(phase), { input, clock, env: { DARKBAND_TEST_FORBID_WIRE: hash } }));
      const excluded = retried.recipients.find(({ instance_id }) => instance_id === instances[3]);
      if (phase === 'after') {
        assert.deepEqual(excluded, { instance_id: instances[3], status: 'queued' });
        assert.equal(sent(phase).wire, prior);
      } else {
        assert.equal(parseEnvelopes(sent(phase).wire).length, 2);
        afterRevocation = retried;
      }
    }
  } else {
    afterRevocation = JSON.parse(await cli(sendJson('after-revocation'), { input }));
  }
  assert.deepEqual(afterRevocation.recipients, [
    ...instances.slice(1, 3).map((instance_id) => ({ instance_id, status: 'queued' })),
    { instance_id: instances[3], status: 'skipped', reason: 'revoked' },
  ]);
  if (clock) await follow.match('stderr', /WebSocket connected 2\n[\s\S]*?\/pull HTTP 200\n[\s\S]*WebSocket wake 2\n[\s\S]*\/pull HTTP 200/);
  await follow.match('stdout', new RegExp(`"msg_id":"${afterRevocation.msg_id}"`));
  const caughtUp = (await cli(inbox(states[2]), { clock })).trim().split('\n').map((line) => JSON.parse(line));
  assert.equal(caughtUp.at(-1).seq, afterRevocation.seq);
  assert.equal(caughtUp.length, clock ? 2 : 1);
  for (const record of caughtUp) {
    assert.equal(record.type, 'application/json');
    assert.deepEqual(record.body, body);
  }
  assert.equal(await cli(inbox(states[2]), { clock }), '');

  await follow.stop();
  const followedIds = (await follow.done).stdout.trim().split('\n').map((line) => JSON.parse(line).msg_id);
  for (const id of recoveredIds) assert.equal(followedIds.filter((received) => received === id).length, 1);
  const list = async (state) => JSON.parse(await cli([...state, 'room', 'list', '--json'], { clock }));
  await cli([...author, 'room', 'invite', 'review', 'reviewer', '--out', 'root-invite.json'], { clock, failure: /requires? a project room/i });
  await cli([...author, 'room', 'create', 'project', '--members', 'author,operator'], { clock, failure: /revoked/i });
  const stagedKey = 'hosted:room-create:project';
  assert.equal(query('author', 'SELECT value FROM metadata WHERE name = ?', stagedKey), undefined);
  let stagedProject;
  if (clock) {
    using db = openState(join(cwd, 'author'));
    const enrollment = requireEnrollment(db);
    const fetchRelay = globalThis.fetch;
    const reject = (status, code) => t.mock.method(globalThis, 'fetch', (url, init) => url.endsWith('/membership')
      ? Promise.resolve(Response.json({ error: code }, { status })) : fetchRelay(url, init));
    for (const [status, code] of [[403, 'invalid_member'], [409, 'project_directory_full'], [503, 'unavailable']]) {
      const failure = reject(status, code);
      try {
        await assert.rejects(createHostedRoom(db, enrollment, 'project', 'author,reviewer'), new RegExp(String(status)));
      } finally {
        failure.mock.restore();
      }
      const pending = metadata(db, stagedKey);
      if (status === 503) {
        assert.ok(pending);
        stagedProject = await membershipId(pending);
      }
      else assert.equal(pending, undefined);
    }
    const otherId = encode(new Uint8Array(32).fill(7));
    const { manifest } = db.prepare('SELECT manifest FROM rooms LIMIT 1').get();
    db.prepare('INSERT INTO rooms (id, alias, manifest) VALUES (?, ?, ?)').run(otherId, 'project', manifest);
    let publishCalls = 0;
    const publication = t.mock.method(globalThis, 'fetch', (url, init) => {
      if (url.endsWith('/membership')) {
        publishCalls++;
        return Promise.resolve(Response.json({ error: 'unavailable' }, { status: 503 }));
      }
      return fetchRelay(url, init);
    });
    try {
      await assert.rejects(createHostedRoom(db, enrollment, 'project', 'author,reviewer'), /Room alias is already pinned/);
      assert.equal(publishCalls, 0);
    } finally {
      publication.mock.restore();
      db.prepare('DELETE FROM rooms WHERE id = ?').run(otherId);
    }
  }
  const project = (await cli([...author, 'room', 'create', 'project', '--members', 'author,reviewer'], { clock })).trim();
  assert.equal(decode(project, 32).length, 32);
  if (clock) assert.equal(project, stagedProject);
  const initialProject = (await list(reviewer)).find(({ id }) => id === project);
  assert.deepEqual(initialProject, {
    id: project, alias: null, roles: ['author', 'reviewer'], admins: ['author'], epoch: 1, allow_co_hosted: false,
    head: project, seq: 0, cursor: null,
  });
  assert.deepEqual((await list(states[2])).map(({ alias }) => alias), ['review']);
  const inviteProject = (role, file) => cli([...author, 'room', 'invite', 'project', role, '--out', file], { clock });
  const acceptProject = (state, file, failure) => cli([...state, 'room', 'accept', '--from', file, '--as', 'project'], { clock, failure });
  await inviteProject('reviewer', 'reviewer-project.json');
  const forged = JSON.parse(readFileSync(join(cwd, 'reviewer-project.json')));
  forged.invite.signature = encode(new Uint8Array(decode(forged.invite.signature).length));
  writeFileSync(join(cwd, 'forged-project.json'), JSON.stringify(forged), { mode: 0o600 });
  await acceptProject(reviewer, 'forged-project.json', /invalid room invitation signature/i);
  assert.equal(query('reviewer', 'SELECT id FROM rooms WHERE alias = ?', 'project'), undefined);
  const projectFollower = launch([...inbox(reviewer), '--follow'], { clock, env: {
    DARKBAND_TEST_WATCH_RELAY: '1', DARKBAND_TEST_WATCH_TIMERS: '1',
  } });
  if (clock) await projectFollower.match('stderr', /WebSocket connected 1\n[\s\S]*Timer scheduled 3600000ms\n/);
  await acceptProject(reviewer, 'reviewer-project.json');
  assert.ok(query('reviewer', 'SELECT 1 FROM prekeys WHERE room_id = ? AND published = 1 LIMIT 1', project));
  if (clock) await projectFollower.match('stderr', new RegExp(`/v1/${project}/pull HTTP 200`));
  async function followed(expected, room, body) {
    const [line] = await projectFollower.match('stdout', new RegExp(`[^\n]+"msg_id":"${expected.msg_id}"[^\n]+\n`));
    const record = JSON.parse(line);
    assert.equal(record.room_id, room);
    assert.equal(record.seq, expected.seq);
    assert.equal(record.body, body);
  }
  const projectArgs = (id, state = author) => [...state, 'send', 'project', '--request-id', id, '--json'];
  const projectSend = async (id, input, state) => JSON.parse(await cli(projectArgs(id, state), { input, clock }));
  const projectStatus = async (id) => JSON.parse(await cli([...author, 'status', 'project', '--request-id', id, '--json'], { clock }));
  await cli([...author, 'send', 'project', '--retry', 'hello-room', '--json', ...jsonType], {
    input: JSON.stringify(notice), clock, failure: /missing or expired/,
  });
  const firstProjectBody = 'Project-only handoff';
  const firstProject = await projectSend('hello-room', firstProjectBody);
  const retryProject = await cli([...author, 'send', 'project', '--retry', 'hello-room', '--json'], { input: firstProjectBody, clock });
  assert.deepEqual(JSON.parse(retryProject), firstProject);
  assert.deepEqual(JSON.parse(await cli(retry('hello-room'), { input: JSON.stringify(notice), clock })), receipt);
  const firstRoot = await cli([...author, 'status', 'review', '--request-id', 'hello-room', '--json'], { clock });
  assert.equal(JSON.parse(firstRoot).msg_id, receipt.msg_id);
  assert.equal(firstProject.seq, 1);
  assert.deepEqual(firstProject.recipients, [{ instance_id: instances[1], status: 'queued' }]);
  await followed(firstProject, project, firstProjectBody);
  assert.equal((await projectStatus('hello-room')).msg_id, firstProject.msg_id);

  const secondBody = 'Handoff after adding the tester';
  const projectSaved = (id) => query('author', 'SELECT wire, message_id FROM sends WHERE room_id = ? AND request_id = ?', project, id);
  let staged;
  if (clock) {
    await cli(projectArgs('after-add'), { input: secondBody, clock, env: { DARKBAND_TEST_DROP_SEND: 'before' }, failure: /Test interrupted send/ });
    staged = projectSaved('after-add');
    assert.equal(parseEnvelopes(staged.wire)[0].epoch, 1);
  }
  const membership = (action) => cli([...author, 'room', action, 'project', 'tester'], { clock });
  await membership('add');
  const added = (await list(states[2])).find(({ id }) => id === project);
  assert.deepEqual(added.roles, ['author', 'reviewer', 'tester']);
  assert.equal(added.epoch, 2);
  assert.equal(added.seq, 0);
  await acceptProject(reviewer, 'reviewer-project.json', /current membership head/i);
  await inviteProject('tester', 'tester-project.json');
  await acceptProject(states[2], 'tester-project.json');
  const secondProject = staged ? JSON.parse(await cli([...author, 'send', 'project', '--retry', 'after-add', '--json'], { input: secondBody, clock }))
    : await projectSend('after-add', secondBody);
  if (staged) assert.equal(secondProject.msg_id, staged.message_id);
  assert.equal(parseEnvelopes(projectSaved('after-add').wire)[0].epoch, 2);
  assert.deepEqual(secondProject.recipients, instances.slice(1, 3).map((instance_id) => ({ instance_id, status: 'queued' })));
  await followed(secondProject, project, secondBody);
  assert.equal(JSON.parse(await cli(inbox(states[2]), { clock })).msg_id, secondProject.msg_id);

  const presence = async (alias) => JSON.parse(await cli([...author, 'presence', alias, '--json'], { clock }));
  const sharing = launch([...inbox(states[2]), '--follow', '--share-presence', 'project'], { clock });
  try {
    await eventually(async () => (await presence('project')).reports.some(report =>
      report.instance_id === instances[2] && report.state === 'listening'), 'Missing project presence');
    assert.deepEqual((await presence('review')).reports, []);
  } finally {
    await sharing.stop();
  }
  const historical = await projectSend('before-removal', 'Queued by the tester before removal', states[2]);
  await membership('remove');
  assert.deepEqual((await presence('project')).reports, []);
  await cli([...states[2], 'presence', 'project', '--json'], { clock, failure: /unavailable|not a member|membership/i });
  assert.ok(!(await list(states[2])).some(({ id }) => id === project));
  const older = JSON.parse(await cli(inbox(author), { clock }));
  assert.equal(older.msg_id, historical.msg_id);
  assert.equal(older.body, 'Queued by the tester before removal');
  assert.deepEqual((await projectStatus('after-add')).recipients.map(({ instance_id }) => instance_id), instances.slice(1, 3));
  const afterRemoval = await projectSend('after-removal', 'The project excludes the removed tester');
  assert.deepEqual(afterRemoval.recipients, [{ instance_id: instances[1], status: 'queued' }]);
  await followed(afterRemoval, project, 'The project excludes the removed tester');
  const rootBody = '@tester still receives root handoffs';
  const rootReceipt = JSON.parse(await cli(send(author, 'root-after-remove'), { input: rootBody, clock }));
  const rootDelivery = JSON.parse(await cli(inbox(states[2]), { clock }));
  assert.equal(rootDelivery.msg_id, rootReceipt.msg_id);
  assert.equal(rootDelivery.body, rootBody);
  await followed(rootReceipt, rootDelivery.room_id, rootBody);
  const partial = await launch([...states[2], 'mentions'], { clock }).done;
  assert.equal(partial.status, 0, partial.stderr);
  assert.equal(JSON.parse(partial.stdout).msg_id, rootReceipt.msg_id);
  assert.match(partial.stderr, /project.*unavailable/i);

  assert.equal(query('tester', 'SELECT cursor FROM rooms WHERE id = ?', project).cursor, secondProject.seq);
  await membership('add');
  assert.equal(await cli(inbox(states[2]), { clock }), '');
  assert.equal(query('tester', 'SELECT cursor FROM rooms WHERE id = ?', project).cursor, 0);
  assert.deepEqual((await presence('project')).reports, []);
  const afterRejoin = await projectSend('after-rejoin', 'The tester receives only the new membership interval');
  const rejoined = JSON.parse(await cli(inbox(states[2]), { clock }));
  assert.equal(rejoined.msg_id, afterRejoin.msg_id);
  assert.equal(rejoined.seq, afterRejoin.seq);
  await projectFollower.stop();
  if (clock) assert.deepEqual((await projectFollower.done).stderr.match(/WebSocket connected \d+/g), ['WebSocket connected 1']);

  const staleCursor = query('tester', 'SELECT cursor FROM rooms WHERE id = ?', project).cursor;
  await cli([...author, 'room', 'promote', 'project', 'reviewer'], { clock });
  await cli([...reviewer, 'room', 'demote', 'project', 'author'], { clock });
  assert.deepEqual((await list(reviewer)).find(({ id }) => id === project).admins, ['reviewer']);
  await cli([...author, 'room', 'invite', 'project', 'tester', '--out', 'demoted-invite.json'],
    { clock, failure: /invitation requires a current room admin/i });
  await cli([...admin, 'revoke', 'author'], { clock });
  const repairBody = 'A surviving room administrator can restore a stale member';
  const repairReceipt = await projectSend('after-recovery', repairBody, reviewer);
  const staleInbox = await launch(inbox(states[2]), { clock }).done;
  assert.equal(staleInbox.status, 0, staleInbox.stderr);
  assert.equal(staleInbox.stdout, '');
  assert.match(staleInbox.stderr, /project.*unable to verify room membership update.*current invitation/i);
  assert.equal(query('tester', 'SELECT cursor FROM rooms WHERE id = ?', project).cursor, staleCursor);

  const waiting = launch([...inbox(states[2]), '--follow'], { clock, env: {
    DARKBAND_TEST_WATCH_RELAY: '1', DARKBAND_TEST_WATCH_TIMERS: '1',
  } });
  await waiting.match('stderr', /unable to verify room membership update/i);
  if (clock) await waiting.match('stderr', /Timer scheduled 3600000ms\n/);
  await cli([...reviewer, 'room', 'invite', 'project', 'tester', '--out', 'recovery-invite.json'], { clock });
  await acceptProject(states[2], 'recovery-invite.json');
  const [restored] = await waiting.match('stdout', new RegExp(`[^\n]+"msg_id":"${repairReceipt.msg_id}"[^\n]+\n`));
  assert.equal(JSON.parse(restored).body, repairBody);
  await eventually(() => query('tester', 'SELECT cursor FROM rooms WHERE id = ?', project).cursor === repairReceipt.seq,
    'Recovered follower cursor did not advance');
  await waiting.stop();
  if (clock) assert.doesNotMatch((await waiting.done).stderr, /WebSocket wake/);
});
