import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { monitor } from '../cli/monitor.ts';
import { openState } from '../cli/state.ts';
import { CLOCK_SKEW, NO_EXPIRY, signAdmin, signRevocations, signRevocationSigner } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, sign } from '../src/crypto/mldsa.ts';
import { utf8 } from '../src/crypto/pairwise-wire.ts';
import { createDirectory, directoryDeadlines, reviseDirectory, verifyDirectory } from '../src/directory.ts';
import { decode, encode, issueWithAdmin, prove, readRoomManifest } from '../src/local.ts';

const now = 1_780_000_000;
const day = 86400;
const origin = 'https://relay.example.com';
const token = 'ab'.repeat(32);
const seed = (byte) => new Uint8Array(32).fill(byte);
const id = (byte) => new Uint8Array(16).fill(byte);

async function setup(t, adminLifetime = 365 * day) {
  const workspace = mkdtempSync(join(tmpdir(), 'darkband-monitor-'));
  let db = openState(workspace, 'monitor');
  t.after(() => {
    db.close();
    rmSync(workspace, { recursive: true, force: true });
  });
  t.mock.method(Date, 'now', () => now * 1000);
  t.mock.method(console, 'log', () => {});
  const before = process.env.DARKBAND_MONITOR_TOKEN;
  process.env.DARKBAND_MONITOR_TOKEN = token;
  t.after(() => {
    if (before === undefined) delete process.env.DARKBAND_MONITOR_TOKEN;
    else process.env.DARKBAND_MONITOR_TOKEN = before;
  });
  const master = generateSigningKeyPair(seed(1));
  const masterHash = createHash('sha256').update(master.publicKey).digest('hex');
  const authority = { adminSeed: encode(seed(2)), revokerSeed: encode(seed(3)) };
  const expiresAt = adminLifetime === 'persistent' ? NO_EXPIRY : now - 300 + adminLifetime;
  const admin = await signAdmin(master.privateSeed, {
    publicKey: generateSigningKeyPair(seed(2)).publicKey, serial: id(40), validFrom: now - 300, expiresAt,
  });
  const grants = [1, 2].map((member) => ({
    master: encode(master.publicKey), relay: origin, agentId: encode(id(member)), instanceId: encode(id(member + 5)),
    nonce: encode(id(member + 10)), expiresAt: now + 3600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, seed(index + 4), now));
  const manifest = await issueWithAdmin(admin, seed(2), seed(3), grants, proofs, now, 0, undefined, false, false, expiresAt === NO_EXPIRY);
  const initial = await createDirectory(manifest, authority, now);
  return {
    initial, masterHash, authority, workspace, db: () => db,
    restart() {
      db.close();
      db = openState(workspace, 'monitor');
    },
    async check(time, publication = initial, status = 200) {
      Date.now.mock.mockImplementation(() => time * 1000);
      const next = t.mock.method(globalThis, 'fetch', async (url, { method, redirect, headers, body }) => {
        assert.equal(url, `${origin}/v1/hosted/monitor`);
        assert.equal(method, 'POST');
        assert.equal(redirect, 'error');
        assert.equal(new Headers(headers).get('authorization'), `Bearer ${token}`);
        assert.equal(body, '{}');
        return Response.json({ directory: publication }, { status, headers: { date: 'Thu, 01 Jan 1970 00:00:00 GMT' } });
      });
      try {
        console.log.mock.resetCalls();
        const healthy = await monitor(db, origin, masterHash, false, true);
        const output = console.log.mock.calls.map(({ arguments: [line] }) => line);
        assert.ok(output.every((line) => !line.includes(token) && !line.includes(initial.body)));
        return { healthy, ...Object.fromEntries(output.map((line) => [JSON.parse(line).record_type, JSON.parse(line)])) };
      } finally {
        next.mock.restore();
      }
    },
  };
}

test('monitor uses signed freshness deadlines and cached warnings across outages and rollback', async (t) => {
  const { initial, authority, check, restart } = await setup(t);
  const future = await reviseDirectory(initial, authority, 'refresh', undefined, now + 300);
  const tooFar = await reviseDirectory(initial, authority, 'revoke', 1, now + 301);
  assert.equal((await check(now, tooFar)).monitor_transport.status, 'invalid');
  assert.equal((await check(now, future)).healthy, true);
  const { list } = directoryDeadlines(future);
  assert.equal((await check(list - 6 * 3600 - 1, future)).revocation_list.status, 'ok');
  const warning = await check(list - 6 * 3600, future);
  assert.equal(warning.healthy, false);
  assert.equal(warning.revocation_list.status, 'warning');
  assert.equal(warning.signer_chain.status, 'ok');
  restart();
  const rolledBack = await check(list - 301, initial);
  assert.equal(rolledBack.monitor_transport.status, 'invalid');
  assert.equal(rolledBack.revocation_list.next_update, list);
  assert.equal(rolledBack.revocation_list.status, 'warning');
  const unavailable = await check(list - 300, { token }, 503);
  assert.equal(unavailable.healthy, false);
  assert.equal(unavailable.monitor_transport.status, 'unavailable');
  assert.equal(unavailable.revocation_list.status, 'critical');
  assert.equal(unavailable.revocation_list.cutoff_at, list - 300);
  const next = await reviseDirectory(future, authority, 'refresh', undefined, list - 299);
  assert.equal((await check(list - 299, next)).healthy, true);
});

test('monitor alerts at admin-limited chain thresholds even when the signed list is fresh', async (t) => {
  const { initial, authority, check } = await setup(t, 31 * day);
  const expiry = directoryDeadlines(initial).admin;
  const warnAt = expiry - 30 * day;
  const criticalAt = expiry - 7 * day;
  const refreshed = await reviseDirectory(initial, authority, 'refresh', undefined, warnAt - 1);
  const fresh = await reviseDirectory(refreshed, authority, 'refresh', undefined, criticalAt - 1);
  assert.equal((await check(warnAt - 1, refreshed)).healthy, true);
  const warning = await check(warnAt, refreshed);
  assert.equal(warning.signer_chain.status, 'warning');
  assert.equal(warning.signer_chain.certificate, 'admin');
  assert.equal(warning.signer_chain.expires_at, expiry);
  assert.equal(warning.revocation_list.status, 'ok');
  assert.equal((await check(criticalAt - 1, fresh)).signer_chain.status, 'warning');
  assert.equal((await check(criticalAt, fresh)).signer_chain.status, 'critical');
});

test('renewing only the signer preserves the warning at the effective administrator deadline', async (t) => {
  const { initial, authority, check, restart } = await setup(t, 95 * day);
  const { admin, signer } = directoryDeadlines(initial);
  assert.equal(admin - signer, 5 * day);
  const warnAt = signer - 30 * day;
  const criticalAt = signer - 7 * day;
  const warning = await reviseDirectory(initial, authority, 'refresh', undefined, warnAt - 1);
  const critical = await reviseDirectory(warning, authority, 'refresh', undefined, criticalAt - 1);
  assert.equal((await check(warnAt - 1, warning)).signer_chain.status, 'ok');
  assert.deepEqual((await check(warnAt, warning)).signer_chain,
    { record_type: 'signer_chain', status: 'warning', certificate: 'signer', expires_at: signer });
  assert.equal((await check(criticalAt - 1, critical)).signer_chain.status, 'warning');
  assert.equal((await check(criticalAt, critical)).signer_chain.status, 'critical');

  const replacementAt = signer - day / 2;
  const body = JSON.parse(Buffer.from(critical.body, 'base64url'));
  const fields = {
    publicKey: generateSigningKeyPair(seed(3)).publicKey, serial: id(255), validFrom: replacementAt - CLOCK_SKEW,
    expiresAt: admin + 1,
  };
  await assert.rejects(signRevocationSigner(decode(readRoomManifest(initial.manifest).data.admin), seed(2), fields), /lifetime/);
  const replacement = await reviseDirectory(critical, authority, 'refresh', undefined, replacementAt);
  assert.equal(directoryDeadlines(replacement).signer, admin);
  assert.notEqual(JSON.parse(Buffer.from(replacement.body, 'base64url')).signer, body.signer);
  restart();
  const checked = await check(replacementAt, replacement);
  assert.equal(checked.monitor_transport.status, 'ok');
  assert.equal(checked.revocation_list.status, 'ok');
  assert.deepEqual(checked.signer_chain,
    { record_type: 'signer_chain', status: 'critical', certificate: 'admin', expires_at: admin });

  const final = await reviseDirectory(replacement, authority, 'refresh', undefined, admin - day / 2);
  assert.equal(directoryDeadlines(final).list, admin);
  assert.equal((await check(admin - CLOCK_SKEW - 1, final)).revocation_list.status, 'warning');
  assert.equal((await check(admin - CLOCK_SKEW, final)).revocation_list.status, 'critical');
});

test('a successor signer that is not yet valid fails verification against the local clock', async (t) => {
  const { initial, check } = await setup(t);
  const { admin } = readRoomManifest(initial.manifest).data;
  const body = JSON.parse(new TextDecoder().decode(decode(initial.body)));
  const signer = await signRevocationSigner(decode(admin), seed(2), {
    publicKey: generateSigningKeyPair(seed(3)).publicKey, serial: id(255), validFrom: now + 1, expiresAt: now + 90 * day,
  });
  const list = await signRevocations(signer, seed(3), {
    sequence: 2, issuedAt: now + 1, nextUpdate: now + day, deniedInstanceIds: [], revokedSerials: [],
  });
  const bytes = utf8.encode(JSON.stringify({ ...body, version: 2, signer: encode(signer), list: encode(list) }));
  const revision = { ...initial, body: encode(bytes), signature: encode(sign('asm/v1/directory', bytes, seed(2))) };
  assert.equal((await check(now)).healthy, true);
  const early = await check(now, revision);
  assert.equal(early.monitor_transport.status, 'invalid');
  assert.equal(early.revocation_list.issued_at, now);
  assert.equal((await check(now + 1, revision)).healthy, true);
});

test('a stale signer rotation cannot clear the previously verified chain alert', async (t) => {
  const { initial, authority, masterHash, check, restart } = await setup(t);
  const expiry = directoryDeadlines(initial).signer;
  const last = await reviseDirectory(initial, authority, 'revoke', 1, expiry - day);
  const rotated = await reviseDirectory(last, authority, 'refresh', undefined, expiry - day / 2);
  const { issuedAt, list } = directoryDeadlines(rotated);
  const cutoff = list - CLOCK_SKEW;
  const recovery = await reviseDirectory(rotated, authority, 'refresh', undefined, cutoff + 1);
  assert.equal((await check(expiry - day, last)).signer_chain.status, 'critical');
  restart();
  const body = JSON.parse(Buffer.from(rotated.body, 'base64url'));
  const { deniedInstanceIds, revokedSerials } = (await verifyDirectory(rotated, masterHash, issuedAt, last)).trust.revocations;
  assert.equal(deniedInstanceIds.length, 1);
  assert.equal(revokedSerials.length, 1);
  for (const fields of [{ deniedInstanceIds: [], revokedSerials }, { deniedInstanceIds, revokedSerials: [] }]) {
    const invalidList = await signRevocations(decode(body.signer), seed(3), {
      sequence: body.version, issuedAt, nextUpdate: list, ...fields,
    });
    const bytes = utf8.encode(JSON.stringify({ ...body, list: encode(invalidList) }));
    const invalid = { ...rotated, body: encode(bytes), signature: encode(sign('asm/v1/directory', bytes, seed(2))) };
    const checked = await check(issuedAt, invalid);
    assert.equal(checked.monitor_transport.status, 'invalid');
    assert.equal(checked.revocation_list.next_update, directoryDeadlines(last).list);
    assert.equal(checked.signer_chain.expires_at, expiry);
  }
  const stale = await check(cutoff, rotated);
  assert.equal(stale.monitor_transport.status, 'ok');
  assert.equal(stale.signer_chain.certificate, 'signer');
  assert.equal(stale.signer_chain.expires_at, expiry);
  assert.equal(stale.signer_chain.status, 'critical');
  restart();
  assert.equal((await check(cutoff, null, 503)).signer_chain.status, 'critical');
  assert.equal((await check(cutoff + 1, recovery)).healthy, true);
});

for (const offline of [false, true]) {
  test(`follow checks for a fresh list before reporting the ${offline ? 'offline cutoff' : 'warning threshold'}`, { timeout: 5000 }, async (t) => {
    const { initial, masterHash, authority, db } = await setup(t);
    const { list } = directoryDeadlines(initial);
    const threshold = list - (offline ? 300 : 6 * 3600);
    const refreshed = await reviseDirectory(initial, authority, 'refresh', undefined, threshold - 1);
    Date.now.mock.mockImplementation(() => (threshold - 1) * 1000);
    let fetches = 0;
    t.mock.method(globalThis, 'fetch', async () => {
      if (++fetches === 1) return Response.json({ directory: initial });
      if (offline) throw new Error('Relay offline');
      return Response.json({ directory: refreshed });
    });
    const finished = new Error('Observed threshold check');
    const outputs = [];
    const signals = [];
    console.log.mock.mockImplementation((line) => {
      const signal = JSON.parse(line);
      outputs.push(signal);
      if (signal.record_type !== 'revocation_list') return;
      signals.push(signal);
      if (signals.length === 2) throw finished;
      Date.now.mock.mockImplementation(() => threshold * 1000);
    });
    await assert.rejects(monitor(db(), origin, masterHash, true, true), (error) => error === finished);
    assert.equal(fetches, 2);
    assert.deepEqual(signals.map(({ status }) => status), offline ? ['warning', 'critical'] : ['ok', 'ok']);
    assert.equal(signals[1].next_update, offline ? list : directoryDeadlines(refreshed).list);
    assert.deepEqual(outputs.filter(({ record_type }) => record_type === 'monitor_transport').map(({ status }) => status),
      offline ? ['ok', 'unavailable'] : ['ok']);
  });
}

test('persistent monitoring checks transport and rollback without expiry deadlines', async (t) => {
  const { initial, authority, check } = await setup(t, 'persistent');
  const later = now + 730 * day;
  const revoked = await reviseDirectory(initial, authority, 'revoke', 1, later);
  const signals = await check(later, revoked);
  assert.equal(signals.healthy, true);
  assert.equal(signals.revocation_list.identity_policy, 'persistent');
  assert.equal(signals.revocation_list.next_update, undefined);
  assert.equal(signals.signer_chain.expires_at, undefined);
  assert.equal((await check(later, initial)).monitor_transport.status, 'invalid');
  assert.equal((await check(later, revoked, 503)).healthy, false);
});
