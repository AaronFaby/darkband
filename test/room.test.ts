import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { certificateMetadata, CertificateValidityError, RevokedCertificateError } from '../src/crypto/identity.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { encodePlaintext, parseEnvelope, parseEnvelopes, type Payload, utf8 } from '../src/crypto/pairwise-wire.ts';
import { EnvelopeError, Receiver, sealRoom, sealSessions } from '../src/crypto/pairwise.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import {
  createDirectory, deliveryRoom, directoryCertificate, eligibleRecipients, NoEligibleRecipientsError,
  recipientEligibility, reviseDirectory, verifyDirectory,
} from '../src/directory.ts';
import { authenticate, decode, encode, issue, prove, verifyRequest, verifyRoom } from '../src/local.ts';

const now = 1_780_000_000;
const seed = (value: number) => new Uint8Array(32).fill(value);
const id = (value: number) => encode(new Uint8Array(16).fill(value));
const master = generateSigningKeyPair(seed(1));
const pin = createHash('sha256').update(master.publicKey).digest('hex');
const authority = { adminSeed: encode(seed(2)), revokerSeed: encode(seed(3)) };
const grants = Array.from({ length: 4 }, (_, index) => ({
  master: encode(master.publicKey), relay: 'http://127.0.0.1:4951', agentId: id(10 + index),
  instanceId: id(20 + index), nonce: id(30 + index), expiresAt: now + 60,
}));
const proofs = grants.map((grant, index) => prove(grant, seed(index + 4), now));
const issueRoom = (batch = grants, members = proofs) => issue(master.privateSeed, seed(2), seed(3), batch, members, now);
const manifest = issueRoom();
const directory = manifest.then((room) => createDirectory(room, authority, now));

test('strict epoch 1 rooms bind two to four distinct enrolled agents to the signed room', async () => {
  const room = await verifyRoom(await manifest, now, proofs[3]);
  assert.deepEqual(room.peers.map(({ instanceId }) => encode(instanceId)), grants.map(({ instanceId }) => instanceId));
  assert.deepEqual(await eligibleRecipients(room, 2, now), [0, 1, 3]);
  const events = `/v1/${room.id}/events`;
  const auth = await authenticate(events, '', grants[3].instanceId, seed(7), now);
  assert.equal(await verifyRequest(events, '', auth, room, now), 3);
  await assert.rejects(verifyRequest(events, '{}', auth, room, now), /empty request body/);

  await assert.rejects(issueRoom(grants.slice(0, 1), proofs.slice(0, 1)), /two to four/);
  await assert.rejects(issueRoom([...grants, grants[0]], [...proofs, proofs[0]]), /two to four/);
  const duplicate = { ...grants[2], agentId: grants[0].agentId };
  await assert.rejects(issueRoom([grants[0], grants[1], duplicate],
    [proofs[0], proofs[1], prove(duplicate, seed(6), now)]), /distinct agents/);
  await assert.rejects(issueRoom(grants.slice(0, 3), [proofs[0], proofs[1], prove(grants[2], seed(5), now)]), /distinct signing keys/);
});

test('fan-out shares one signed ciphertext, decrypts with each own key, and survives unrelated revocation', async () => {
  const initial = await directory;
  const room = await verifyDirectory(initial, pin, now);
  const pairs = await Promise.all(room.peers.slice(1).map(async (recipient, index) => {
    const key = generateKeyPair(XWING_SUITE, seed(60 + index));
    key.secretKey.fill(0);
    const prekey = await signPrekey(key.publicKey, 'one-time', now, now + 300, seed(5 + index));
    return { room: decode(room.id), epoch: 1, strict: true, sender: room.peers[0], recipient, prekey };
  }));
  const messageId = decode(id(90));
  const handoff = { type: 'application/json' as const, body: { pr: 42, ready: true, notes: null },
    attachments: [{ name: 'résumé.bin', data: encode(Uint8Array.of(0, 1, 0xfb, 0xff)) }] };
  const mutable = structuredClone(handoff);
  const pending = sealRoom(room.trust, pairs, seed(4), mutable, now, now + 120, messageId);
  mutable.body.pr = 99;
  mutable.attachments[0].data = '';
  const wire = await pending;
  const entries = parseEnvelopes(wire);
  assert.equal(entries.length, 3);
  assert.throws(() => parseEnvelope(wire), /one recipient/);
  assert.ok(entries.every(({ headerBytes, ciphertext, signature }) => headerBytes === entries[0].headerBytes
    && ciphertext === entries[0].ciphertext && signature === entries[0].signature));
  assert.equal(new Set(entries.filter((entry) => entry.hasSetup).map(({ kemCiphertext }) => encode(kemCiphertext))).size, 3);
  assert.equal(new Set(entries.map(({ wrappedKey }) => encode(wrappedKey))).size, 3);
  for (const [index, pair] of pairs.entries()) {
    assert.deepEqual(await new Receiver(room.trust, pair, seed(60 + index)).openPayload(wire, now), handoff);
  }
  await assert.rejects(new Receiver(room.trust, pairs[0], seed(61)).open(wire, now), /does not match recipient/);
  await assert.rejects(sealRoom(room.trust, [pairs[0], pairs[0]], seed(4), 'duplicate', now, now + 5, messageId),
    /distinct recipients/);
  await assert.rejects(sealRoom(room.trust, [pairs[0], { ...pairs[1], sender: room.peers[3] }],
    seed(4), 'mixed senders', now, now + 5, messageId), /same sender/);

  const invalidWire = (change: (recipients: Record<string, unknown>[]) => void) => {
    const outer = JSON.parse(wire);
    const header = JSON.parse(new TextDecoder().decode(decode(outer.h)));
    change(header.recipients);
    return JSON.stringify({ ...outer, h: encode(utf8.encode(JSON.stringify(header))) });
  };
  assert.throws(() => parseEnvelopes(invalidWire((recipients) => { recipients[1] = recipients[0]; })), /distinct recipients/);
  assert.throws(() => parseEnvelopes(invalidWire((recipients) => { recipients[1].sender_cert_hash = encode(seed(95)); })),
    /one sender certificate/);
  assert.throws(() => parseEnvelopes(invalidWire((recipients) => { delete recipients[1].prekey_id; })), /Unexpected JSON fields/);
  assert.throws(() => parseEnvelopes(invalidWire((recipients) => { recipients[1].opened_at = now - 1; })), /opening time/);
  const corrupt = invalidWire((recipients) => { recipients[1].wrapped_key = encode(new Uint8Array(60)); });
  await assert.rejects(new Receiver(room.trust, pairs[0], seed(60)).open(corrupt, now), /Invalid envelope signature/);

  const revoked = await reviseDirectory(initial, authority, 'revoke', 2, now + 1);
  const renewed = await reviseDirectory(revoked, authority, 'renew', 3, now + 2);
  const current = await verifyDirectory(renewed, pin, now + 2, initial);
  await assert.rejects(deliveryRoom(renewed, current, wire, now + 2), /revoked/i);
  const history = await deliveryRoom(renewed, current, wire, now + 2, 3);
  assert.equal(history.peers[2].historicalChain, undefined);
  assert.deepEqual(await new Receiver(history.trust, { ...pairs[2], sender: history.peers[0], recipient: history.peers[3] },
    seed(62)).openPayload(wire, now + 2), handoff);
  await assert.rejects(deliveryRoom(renewed, current, wire, now + 2, 0), EnvelopeError);
});

test('fallback rooms can fan out with fallback and one-time prekeys under one policy', async () => {
  const permissive = await issue(master.privateSeed, seed(2), seed(3), grants, proofs, now, 3);
  const hosted = await createDirectory(permissive, authority, now);
  await assert.rejects(verifyDirectory(hosted, pin, now, await directory), /changed the room genesis/);
  const room = await verifyDirectory(hosted, pin, now);
  assert.equal(room.fallbackDays, 3);
  assert.equal(room.strict, false);
  const pairs = await Promise.all(room.peers.slice(1, 3).map(async (recipient, index) => ({
    room: decode(room.id), epoch: 1, strict: room.strict, sender: room.peers[0], recipient,
    prekey: await signPrekey(generateKeyPair(XWING_SUITE, seed(71 + index)).publicKey,
      index === 0 ? 'fallback' : 'one-time', now, now + 300, seed(5 + index)),
  })));
  const [fallback, oneTime] = pairs;
  const strictFallback = { ...fallback, strict: true };
  const messageId = decode(id(91));
  await assert.rejects(sealRoom(room.trust, [strictFallback, oneTime], seed(4), 'mixed', now, now + 120, messageId), /same sender, policy/);
  const wire = await sealRoom(room.trust, pairs, seed(4), 'fallback', now, now + 120, messageId);
  for (const [index, pair] of pairs.entries()) {
    assert.equal(await new Receiver(room.trust, pair, seed(71 + index)).open(wire, now), 'fallback');
  }
  await assert.rejects(new Receiver(room.trust, strictFallback, seed(71)).open(wire, now), /one-time prekey/);
});

test('independent send and receive ratchets resume across sender and recipient renewal', async () => {
  const initial = await directory;
  const { expiresAt } = certificateMetadata(decode(directoryCertificate(initial, 0)));
  const before = expiresAt - 120;
  const renewedList = await reviseDirectory(initial, authority, 'renew', 3, before);
  const old = await verifyDirectory(renewedList, pin, before, initial);
  const renewedSender = await reviseDirectory(renewedList, authority, 'renew', 0, expiresAt - 2);
  const renewed = await reviseDirectory(renewedSender, authority, 'renew', 1, expiresAt - 1);
  const current = await verifyDirectory(renewed, pin, expiresAt, renewedList);
  const pairs = await Promise.all([1, 3].map(async (index) => {
    const key = generateKeyPair(XWING_SUITE, seed(70 + index));
    const prekey = await signPrekey(key.publicKey, 'one-time', before, before + 300, seed(4 + index));
    return { room: decode(old.id), epoch: 1, strict: true, sender: old.peers[0], recipient: old.peers[index], prekey };
  }));
  const expiry = before + 900;
  const seal = (room: typeof current, targets: Parameters<typeof sealSessions>[1], text: string, t: number, idByte: number) =>
    sealSessions(room.trust, targets, seed(4), text, t, expiry, decode(id(idByte)));
  const first = await seal(old, [{ pair: pairs[0], acknowledged: false }], 'skipped', before, 80);
  const [firstState] = JSON.parse(JSON.stringify(first.states));
  const currentPairs = pairs.map((pair, i) => ({ ...pair, sender: current.peers[0], recipient: current.peers[[1, 3][i]] }));
  const second = await seal(current, [
    { pair: currentPairs[0], state: firstState, acknowledged: false }, { pair: currentPairs[1], acknowledged: false },
  ], 'offline start', expiresAt, 81);
  const [repeat, fresh] = parseEnvelopes(second.wire);
  assert.ok(repeat.hasSetup && fresh.hasSetup);
  assert.equal(repeat.n, 1);
  assert.equal(repeat.openedAt, before);
  assert.notDeepEqual(repeat.senderCertHash, fresh.senderCertHash);
  const authenticated = await deliveryRoom(renewed, current, second.wire, expiresAt);
  const receiver = new Receiver(current.trust, { ...currentPairs[0], sender: authenticated.peers[0],
    recipient: authenticated.peers[1] }, seed(71));
  assert.equal(await receiver.open(second.wire, expiresAt), 'offline start');
  const saved = JSON.parse(JSON.stringify(receiver.snapshot()));
  assert.throws(() => new Receiver(current.trust, { ...currentPairs[0], epoch: 2 }, saved), /does not match the pair/);
  const third = await seal(current, [
    { pair: currentPairs[0], state: second.states[0], acknowledged: true },
    { pair: currentPairs[1], state: second.states[1], acknowledged: false },
  ], 'continued', expiresAt, 82);
  assert.deepEqual(parseEnvelopes(third.wire).map(({ n, hasSetup }) => [n, hasSetup]), [[2, false], [1, true]]);
  await assert.rejects(new Receiver(current.trust, currentPairs[0], seed(71)).open(third.wire, expiresAt), /established/);
  const resumed = new Receiver(current.trust, currentPairs[0], saved);
  assert.equal(await resumed.open(third.wire, expiresAt), 'continued');
  await assert.rejects(resumed.open(third.wire, expiresAt), /Replayed/);
  const firstRoom = await deliveryRoom(renewed, current, first.wire, expiresAt, 1);
  const delayed = new Receiver(current.trust, { ...currentPairs[0], sender: firstRoom.peers[0], recipient: firstRoom.peers[1] },
    resumed.snapshot()!);
  assert.equal(await delayed.open(first.wire, expiresAt), 'skipped');
  assert.deepEqual(delayed.snapshot()!.skipped, []);
});

test('recipient eligibility distinguishes expiry and revocation and enforces the number of wraps on payload capacity', async () => {
  const initial = await directory;
  const { expiresAt } = certificateMetadata(decode(directoryCertificate(initial, 0)));
  const revoked = await reviseDirectory(initial, authority, 'revoke', 3, now + 1);
  const sender = await reviseDirectory(revoked, authority, 'renew', 0, expiresAt - 120);
  const renewed = await reviseDirectory(sender, authority, 'renew', 1, expiresAt - 60);
  const room = await verifyDirectory(renewed, pin, expiresAt, initial);
  const { eligible, skipped } = await recipientEligibility(room, 0, expiresAt);
  assert.deepEqual(eligible, [1]);
  assert.deepEqual(skipped.map(({ index, reason }) => ({ index, reason })), [
    { index: 2, reason: 'expired' }, { index: 3, reason: 'revoked' },
  ]);
  const lastRevoked = await reviseDirectory(renewed, authority, 'revoke', 1, expiresAt);
  const none = await verifyDirectory(lastRevoked, pin, expiresAt, renewed);
  assert.deepEqual((await recipientEligibility(none, 0, expiresAt)).skipped.map(({ reason }) => reason),
    ['revoked', 'expired', 'revoked']);
  await assert.rejects(eligibleRecipients(none, 0, expiresAt), NoEligibleRecipientsError);

  for (let count = 1; count <= 3; count++) {
    const capacity = (186 - 2 * (count - 1)) * 1024;
    for (const type of ['text/plain', 'application/json'] as const) {
      for (const attachments of [[], [{ name: 'résumé".bin', data: 'AA'.repeat(64000) }]]) {
        const overhead = 4 + utf8.encode(JSON.stringify({ type, body: '', attachments })).length;
        const bytes = capacity - overhead;
        const body = 'é'.repeat(Math.floor(bytes / 2)) + 'x'.repeat(bytes % 2);
        const payload: Payload = { type, body, ...(attachments.length ? { attachments } : {}) };
        assert.equal(encodePlaintext(payload, count).length, capacity);
        assert.throws(() => encodePlaintext({ ...payload, body: body + 'x' }, count), /wire size limit/);
      }
    }
  }
  const data = 'AA'.repeat(50000);
  assert.throws(() => encodePlaintext({ type: 'text/plain', body: '', attachments: [{ name: 'one', data }, { name: 'two', data }] }),
    { name: 'RangeError', message: 'Payload exceeds the wire size limit' });
});

test('a paired recipient retains the revocation error after its certificate expires', async () => {
  const initial = await createDirectory(await issueRoom(grants.slice(0, 2), proofs.slice(0, 2)), authority, now);
  const { expiresAt } = certificateMetadata(decode(directoryCertificate(initial, 1)));
  const renewed = await reviseDirectory(initial, authority, 'renew', 0, expiresAt - 120);
  const expired = await verifyDirectory(renewed, pin, expiresAt, initial);
  await assert.rejects(eligibleRecipients(expired, 0, expiresAt), CertificateValidityError);

  const revoked = await reviseDirectory(renewed, authority, 'revoke', 1, expiresAt - 60);
  for (const at of [expiresAt - 1, expiresAt]) {
    const room = await verifyDirectory(revoked, pin, at, renewed);
    await assert.rejects(eligibleRecipients(room, 0, at), RevokedCertificateError);
  }
});
