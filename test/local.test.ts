import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { generateSigningKeyPair, sign } from '../src/crypto/mldsa.ts';
import { Receiver, Sender, type Pair } from '../src/crypto/pairwise.ts';
import { parseEnvelope } from '../src/crypto/pairwise-wire.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import {
  authenticate, decode, encode, issue, issueWithAdmin, prove, readRoomManifest, relayOrigin, verifyRequest, verifyRoom, type Manifest, type Retention,
} from '../src/local.ts';

const now = 1_780_000_000;
const seed = (value: number) => new Uint8Array(32).fill(value);
const id = (value: number) => encode(new Uint8Array(16).fill(value));
const root = generateSigningKeyPair(seed(1));
const relay = 'http://127.0.0.1:4951';
const grants = [1, 2].map((index) => ({
  master: encode(root.publicKey), relay, agentId: id(10 + index), instanceId: id(20 + index),
  nonce: id(30 + index), expiresAt: now + 60,
}));
const proofs = grants.map((grant, index) => prove(grant, seed(index + 4), now));

function provision(grantBatch = grants, proofBatch = proofs, time = now, fallbackDays = 0, retention?: Retention) {
  return issue(root.privateSeed, seed(2), seed(3), grantBatch, proofBatch, time, fallbackDays, retention);
}

const fixture = provision();

function signedManifest(text: string): Manifest {
  const body = new TextEncoder().encode(text);
  return { body: encode(body), signature: encode(sign('asm/v1/membership', body, seed(2))) };
}

test('offline enrollment binds proofs to the issuing grant and the pinned local room', async () => {
  const manifest = await fixture;
  const room = await verifyRoom(manifest, now + 60, proofs[0]);
  assert.equal(room.id, createHash('sha256').update(decode(manifest.body)).digest('base64url'));
  assert.equal(room.strict, true);
  assert.equal(room.fallbackDays, 0);
  assert.equal(room.retention, 'ephemeral');
  assert.equal(room.relay, relay);
  assert.equal(room.cutoff, now + 86400 - 300);
  assert.equal((await verifyRoom(manifest, now + 60, proofs[1])).id, room.id);
  assert.deepEqual(room.keys.map(encode), proofs.map(({ publicKey }) => publicKey));
  assert.deepEqual(room.peers.map(({ instanceId }) => encode(instanceId)), grants.map(({ instanceId }) => instanceId));

  await assert.rejects(provision(grants, proofs.toReversed()), /match its issued grant/);
  await assert.rejects(provision(grants, proofs, grants[0].expiresAt), /expired/);
  assert.throws(() => prove(grants[0], seed(4), grants[0].expiresAt), /expired/);
  assert.throws(() => prove({ ...grants[0], relay: 'http://localhost:4951' }, seed(4), now), /loopback/);
  assert.throws(() => relayOrigin('http://127.0.0.1:80'), /nondefault port/);
  const differentNonce = { ...grants[0], nonce: id(98) };
  await assert.rejects(provision(grants, [prove(differentNonce, seed(4), now), proofs[1]]), /match its issued grant/);
  await assert.rejects(verifyRoom(manifest, now, prove(differentNonce, seed(4), now)), /match this room/);
  await assert.rejects(verifyRoom(manifest, now, prove(grants[0], seed(30), now)), /match this room/);
  await assert.rejects(provision(grants, [{ ...proofs[0], grant: differentNonce }, proofs[1]]), /proof signature/);

  const foreignGrants = grants.map((grant) => ({ ...grant, master: encode(generateSigningKeyPair(seed(30)).publicKey) }));
  const foreignProofs = foreignGrants.map((grant, index) => prove(grant, seed(index + 4), now));
  await assert.rejects(provision(foreignGrants, foreignProofs), /issuing master/);
  await assert.rejects(verifyRoom(manifest, now, foreignProofs[0]), /match this room/);
});

test('room manifest requires the certified admin signature and canonical strict epoch 1 bytes', async () => {
  const manifest = await fixture;
  const bytes = decode(manifest.body);
  const text = new TextDecoder().decode(bytes);
  assert.deepEqual(Object.keys(JSON.parse(text)), ['epoch', 'strict', 'admin', 'signer', 'list', 'members']);
  assert.throws(() => decode('AA=='), /base64url/);
  assert.throws(() => decode('AB'), /base64url/);
  assert.throws(() => decode('AA\n'), /base64url/);
  assert.throws(() => decode('AA', 2), /size/);

  const wrongSigner = encode(sign('asm/v1/membership', bytes, seed(3)));
  await assert.rejects(verifyRoom({ ...manifest, signature: wrongSigner }, now), /manifest signature/);
  await assert.rejects(verifyRoom(signedManifest(text.replace('"epoch":1', '"epoch":2')), now), /epoch 1/);
  await assert.rejects(verifyRoom(signedManifest(text.replace('"strict":true', '"strict":false')), now), /record fields/);
  await assert.rejects(verifyRoom(signedManifest(`{"epoch":1,${text.slice(1)}`), now), /Noncanonical/);
  const altered = JSON.parse(text);
  altered.members[0].publicKey = encode(generateSigningKeyPair(seed(6)).publicKey);
  await assert.rejects(verifyRoom(signedManifest(JSON.stringify(altered)), now), /certified key/);
  await assert.rejects(verifyRoom(manifest, now + 86400 - 300), /not current/);
});

test('hosting policy is a canonical optional opt-in and genesis agents remain independent', async () => {
  const independent = await fixture;
  assert.equal((await verifyRoom(independent, now)).allowCoHosted, undefined);
  const admin = decode(readRoomManifest(independent).data.admin);
  const manifest = await issueWithAdmin(admin, seed(2), seed(3), grants, proofs, now, 0, undefined, true);
  const text = new TextDecoder().decode(decode(manifest.body));
  assert.ok(text.startsWith('{"epoch":1,"strict":true,"allowCoHosted":true,'));
  assert.equal((await verifyRoom(manifest, now)).allowCoHosted, true);
  const changed = encode(Buffer.from(text.replace('"allowCoHosted":true,', '')));
  await assert.rejects(verifyRoom({ ...manifest, body: changed }, now), /manifest signature/);
  await assert.rejects(verifyRoom(signedManifest(text.replace('"allowCoHosted":true', '"allowCoHosted":false')), now),
    /co-hosting policy/);
  const hosted = { ...grants[0], coHosted: true as const };
  await assert.rejects(issueWithAdmin(admin, seed(2), seed(3), [hosted, grants[1]], [prove(hosted, seed(4), now), proofs[1]],
    now, 0, undefined, true), /independently hosted agents/);
});

test('fallback duration is canonical, bounded and signed in the room manifest', async () => {
  for (const days of [1, 30]) {
    const manifest = await provision(grants, proofs, now, days);
    const room = await verifyRoom(manifest, now, proofs[1]);
    assert.equal(room.strict, false);
    assert.equal(room.fallbackDays, days);
    const text = new TextDecoder().decode(decode(manifest.body));
    assert.ok(text.startsWith(`{"epoch":1,"strict":false,"fallbackDays":${days},`));
    const otherDays = days === 1 ? 2 : 29;
    const tampered = encode(new TextEncoder().encode(text.replace(`"fallbackDays":${days}`, `"fallbackDays":${otherDays}`)));
    await assert.rejects(verifyRoom({ ...manifest, body: tampered }, now, proofs[1]), /manifest signature/);
  }
  const strict = JSON.parse(new TextDecoder().decode(decode((await fixture).body)));
  const { epoch, strict: _, ...rest } = strict;
  for (const policy of [
    { strict: true, fallbackDays: 1 }, { strict: false, fallbackDays: 0 }, { strict: false, fallbackDays: -1 },
    { strict: false, fallbackDays: 31 }, { strict: false, fallbackDays: 1.5 }, { strict: false, fallbackDays: '1' },
    { strict: false, fallbackDays: 2, extra: true },
  ]) {
    await assert.rejects(verifyRoom(signedManifest(JSON.stringify({ epoch, ...policy, ...rest })), now, proofs[0]));
  }
  await assert.rejects(provision(grants, proofs, now, 31), /fallback prekey policy/);
});

test('persistent retention requires a canonical signed opt-in for strict and fallback rooms', async () => {
  const decoder = new TextDecoder();
  const explicitDefault = await provision(grants, proofs, now, 2, 'ephemeral');
  assert.deepEqual(Object.keys(JSON.parse(decoder.decode(decode(explicitDefault.body)))),
    ['epoch', 'strict', 'fallbackDays', 'admin', 'signer', 'list', 'members']);
  assert.equal((await verifyRoom(explicitDefault, now, proofs[0])).retention, 'ephemeral');
  for (const days of [0, 2]) {
    const manifest = await provision(grants, proofs, now, days, 'persistent');
    const text = decoder.decode(decode(manifest.body));
    const room = await verifyRoom(manifest, now, proofs[0]);
    assert.equal(room.retention, 'persistent');
    assert.equal(room.fallbackDays, days);
    assert.deepEqual(Object.keys(JSON.parse(text)),
      ['epoch', 'strict', ...(days ? ['fallbackDays'] : []), 'retention', 'admin', 'signer', 'list', 'members']);
    const field = '"retention":"persistent",';
    const stripped = text.replace(field, '');
    await assert.rejects(verifyRoom({ ...manifest, body: encode(new TextEncoder().encode(stripped)) }, now), /manifest signature/);
    for (const policy of ['ephemeral', 'unknown', false, null, { mode: 'persistent' }]) {
      await assert.rejects(verifyRoom(signedManifest(text.replace('"persistent"', JSON.stringify(policy))), now), /retention policy/);
    }
    for (const malformed of [text.replace(field, field.repeat(2)), `{"retention":"persistent",${stripped.slice(1)}`]) {
      await assert.rejects(verifyRoom(signedManifest(malformed), now), /Noncanonical/);
    }
  }
  await assert.rejects(provision(grants, proofs, now, 0, 'unknown' as Retention), /retention policy/);
});

test('signed requests bind the caller, operation, exact body, timestamp and nonce', async () => {
  const room = await verifyRoom(await fixture, now);
  const path = `/v1/${room.id}/claim`;
  const body = '{"claim":1}';
  const ts = now + 600;
  const signingSeed = seed(4);
  const pending = authenticate(path, body, grants[0].instanceId, signingSeed, ts);
  signingSeed.fill(0);
  const auth = await pending;
  assert.equal(await verifyRequest(path, body, auth, room, ts - 300), 0);
  assert.equal(await verifyRequest(path, body, auth, room, ts + 300), 0);
  assert.equal(decode(auth.nonce).length, 16);
  assert.deepEqual(Object.keys(auth), ['instance', 'ts', 'nonce', 'signature']);
  const second = await authenticate(path, body, grants[1].instanceId, seed(5), ts);
  assert.notEqual(second.nonce, auth.nonce);
  assert.equal(await verifyRequest(path, body, second, room, ts), 1);

  await assert.rejects(verifyRequest(path, body, auth, room, ts - 301), /timestamp/);
  await assert.rejects(verifyRequest(path, body, auth, room, ts + 301), /timestamp/);
  await assert.rejects(verifyRequest(path, `${body}\n`, auth, room, ts), /signature/);
  await assert.rejects(verifyRequest(`/v1/${room.id}/send`, body, auth, room, ts), /signature/);
  await assert.rejects(verifyRequest(`/v1/${encode(seed(99))}/claim`, body, auth, room, ts), /this room/);
  await assert.rejects(verifyRequest(`${path}?extra`, body, auth, room, ts), /relay path/);
  await assert.rejects(verifyRequest(path, body, { ...auth, nonce: id(0) }, room, ts), /signature/);
  await assert.rejects(verifyRequest(path, body, { ...auth, ts: ts + 1 }, room, ts), /signature/);
  await assert.rejects(verifyRequest(path, body, { ...auth, instance: grants[1].instanceId }, room, ts), /signature/);
  await assert.rejects(verifyRequest(path, body, { ...auth, instance: id(0) }, room, ts), /outside the room/);
  const ackPath = `/v1/${room.id}/session-ack`;
  const resetPath = `/v1/${room.id}/session-reset`;
  const ack = await authenticate(ackPath, body, grants[1].instanceId, seed(5), ts);
  assert.equal(await verifyRequest(ackPath, body, ack, room, ts), 1);
  await assert.rejects(verifyRequest(resetPath, body, ack, room, ts), /signature/);
  const reset = await authenticate(resetPath, body, grants[1].instanceId, seed(5), ts);
  assert.equal(await verifyRequest(resetPath, body, reset, room, ts), 1);
  const statusPath = `/v1/${room.id}/status`;
  const status = await authenticate(statusPath, body, grants[1].instanceId, seed(5), ts);
  assert.equal(await verifyRequest(statusPath, body, status, room, ts), 1);
  await assert.rejects(verifyRequest(statusPath, body, reset, room, ts), /signature/);
});

test('claimed message ID is copied before queueing and committed once per sender session', async () => {
  const room = await verifyRoom(await fixture, now);
  const prekeySeed = seed(60);
  const { publicKey } = generateKeyPair(XWING_SUITE, prekeySeed);
  const prekey = await signPrekey(publicKey, 'one-time', now, now + 600, seed(5));
  const [sender, recipient] = room.peers;
  const pair: Pair = { room: decode(room.id), epoch: 1, strict: true, sender, recipient, prekey };
  const sending = new Sender(room.trust, pair, seed(4));
  const receiving = new Receiver(room.trust, pair, prekeySeed);
  const originalId = id(80);
  const inputId = decode(originalId);
  const first = sending.seal('first', now, now + 120, inputId);
  const duplicate = sending.seal('different', now, now + 120, inputId);
  const results = Promise.allSettled([first, duplicate]);
  inputId.fill(0);
  const [success, failure] = await results;
  assert.equal(success.status, 'fulfilled');
  assert.equal(failure.status, 'rejected');
  assert.match(String(failure.reason), /already used/);
  assert.equal(encode(parseEnvelope(success.value).msgId), originalId);
  assert.equal(await receiving.open(success.value, now), 'first');

  const retryId = decode(id(81));
  await assert.rejects(sending.seal('too late', now, now, retryId), /validity window/);
  const second = await sending.seal('second', now, now + 120, retryId);
  assert.equal(parseEnvelope(second).n, 1);
  assert.equal(await receiving.open(second, now), 'second');
  await assert.rejects(sending.seal('bad ID shape', now, now + 120, seed(90)), /Message ID/);
});
