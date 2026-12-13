import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { certificateMetadata, RevokedCertificateError, signInstance, signRevocations } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, sign } from '../src/crypto/mldsa.ts';
import { EnvelopeError, Receiver, Sender } from '../src/crypto/pairwise.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { createDirectory, deliveryRoom, directoryCertificate, directoryDeadlines, directoryVersion, reviseDirectory, verifyDirectory, type Directory } from '../src/directory.ts';
import { decode, encode, issue, prove, readRoomManifest, relayOrigin } from '../src/local.ts';

const day = 86400;
const now = 1_780_000_000;
const relay = 'https://relay.example.com';
const seed = (value: number) => new Uint8Array(32).fill(value);
const id = (value: number) => new Uint8Array(16).fill(value);
const master = generateSigningKeyPair(seed(1));
const authority = { adminSeed: encode(seed(2)), revokerSeed: encode(seed(3)) };
const masterHash = createHash('sha256').update(master.publicKey).digest('hex');
const grants = [0, 1].map((index) => ({
  master: encode(master.publicKey), relay, agentId: encode(id(10 + index)), instanceId: encode(id(20 + index)),
  nonce: encode(id(30 + index)), expiresAt: now + 60,
}));
const proofs = grants.map((grant, index) => prove(grant, seed(4 + index), now));

const fixture = (async () => {
  const manifest = await issue(master.privateSeed, seed(2), seed(3), grants, proofs, now);
  return createDirectory(manifest, authority, now);
})();

function resign(directory: Directory, change: (body: { list: string; certificates: [string[], string[]] }) => void) {
  const data = JSON.parse(new TextDecoder().decode(decode(directory.body)));
  change(data);
  const bytes = new TextEncoder().encode(JSON.stringify(data));
  return { ...directory, body: encode(bytes), signature: encode(sign('asm/v1/directory', bytes, seed(2))) };
}

test('hosted enrollment pins the master, authenticates immutable genesis and accepts only canonical relay origins', async () => {
  assert.equal(relayOrigin(relay), relay);
  for (const origin of [
    `${relay}/`, `${relay}?next=other`, `${relay}#fragment`, `${relay}:443`, 'https://user:password@relay.example.com',
    'http://relay.example.com', 'https://Relay.Example.com', ' https://relay.example.com',
  ]) assert.throws(() => relayOrigin(origin), /relay origin/);

  const initial = await fixture;
  const room = await verifyDirectory(initial, masterHash, now, undefined, proofs[0]);
  assert.equal(room.relay, relay);
  assert.equal(directoryVersion(initial), 1);
  await assert.rejects(verifyDirectory(initial, 'a'.repeat(64), now), /pinned master/);
  await assert.rejects(verifyDirectory(initial, masterHash, now, undefined, prove(grants[0], seed(42), now)), /does not match this room/);
  await assert.rejects(verifyDirectory({ ...initial, signature: initial.manifest.signature }, masterHash, now), /directory signature/);
  const detached = { ...initial, signature: initial.manifest.signature };
  const pending = verifyDirectory(detached, masterHash, now);
  detached.signature = initial.signature;
  await assert.rejects(pending, /directory signature/);

  const manifest = { ...initial.manifest, signature: encode(sign('asm/v1/membership', decode(initial.manifest.body), seed(2))) };
  assert.notEqual(manifest.signature, initial.manifest.signature);
  const resigned = { ...initial, manifest };
  assert.equal((await verifyDirectory(resigned, masterHash, now)).id, room.id);
  await assert.rejects(verifyDirectory(resigned, masterHash, now, initial), /changed the room genesis/);
});

test('an offline peer can adopt both post-expiry renewals and decrypt a queued session using its original certificate hashes', async () => {
  const initial = await fixture;
  const { expiresAt } = certificateMetadata(decode(directoryCertificate(initial, 0)));
  const before = expiresAt - 450;
  const snapshot = await reviseDirectory(initial, authority, 'refresh', undefined, before);
  const original = await verifyDirectory(snapshot, masterHash, before, initial);
  const prekeySeed = seed(50);
  const prekey = await signPrekey(generateKeyPair(XWING_SUITE, prekeySeed).publicKey, 'one-time', before, before + day, seed(5));
  const pair = { room: decode(original.id), epoch: 1, strict: true, sender: original.peers[0], recipient: original.peers[1], prekey };
  const sender = new Sender(original.trust, pair, seed(4));
  const wire = await sender.seal('queued before expiry', before, before + day);
  const continued = await sender.seal('continued during overlap', expiresAt - 120, before + day);
  const after = expiresAt + 1;
  await assert.rejects(verifyDirectory(initial, masterHash, after), /not current/);
  const first = await reviseDirectory(snapshot, authority, 'renew', 1, after);
  const oneRenewed = await verifyDirectory(first, masterHash, after, snapshot, proofs[0]);
  await assert.rejects(oneRenewed.trust.verify(oneRenewed.peers[0].chain, oneRenewed.peers[0].agentId,
    oneRenewed.peers[0].instanceId, after), /validity interval/);
  const second = await reviseDirectory(first, authority, 'renew', 0, after);
  const current = await verifyDirectory(second, masterHash, after, initial);
  assert.equal(current.id, original.id);
  assert.notEqual(directoryCertificate(second, 0), directoryCertificate(snapshot, 0));
  assert.notEqual(directoryCertificate(second, 1), directoryCertificate(snapshot, 1));
  await assert.rejects(verifyDirectory(first, masterHash, after, second), /rollback/);
  await verifyDirectory(second, masterHash, after, second);

  const history = await deliveryRoom(second, current, wire, after);
  const receiver = new Receiver(history.trust, { ...pair, sender: history.peers[0], recipient: history.peers[1] }, prekeySeed);
  assert.equal(await receiver.open(wire, after), 'queued before expiry');
  const newPair = { ...pair, sender: current.peers[0], recipient: current.peers[1] };
  const openingHistory = new Receiver(current.trust, {
    ...newPair,
    sender: { ...newPair.sender, historicalChain: pair.sender.chain },
    recipient: { ...newPair.recipient, historicalChain: pair.recipient.chain },
  }, prekeySeed);
  await assert.rejects(openingHistory.open(wire, after), /validity interval/);
  assert.equal(await openingHistory.open(continued, after), 'continued during overlap');
  const newWire = await new Sender(current.trust, newPair, seed(4)).seal('sent after renewal', after, before + day);
  assert.equal(await new Receiver(current.trust, newPair, prekeySeed).open(newWire, after), 'sent after renewal');

  const revoked = await reviseDirectory(second, authority, 'revoke', 0, after);
  const revokedRoom = await verifyDirectory(revoked, masterHash, after, second);
  await assert.rejects(deliveryRoom(revoked, revokedRoom, wire, after), EnvelopeError);

  const pastLookback = before + 60 * day + 1;
  const renewedSender = await reviseDirectory(second, authority, 'renew', 0, pastLookback);
  const renewedBoth = await reviseDirectory(renewedSender, authority, 'renew', 1, pastLookback);
  const renewedRoom = await verifyDirectory(renewedBoth, masterHash, pastLookback, second);
  await assert.rejects(deliveryRoom(renewedBoth, renewedRoom, wire, pastLookback), {
    constructor: EnvelopeError, message: /historical verification window/,
  });
});

test('initial issuance, renewal and signer rotation work for peers up to 300 seconds behind', async () => {
  const initial = await fixture;
  const renewalTime = now + day;
  const renewed = await reviseDirectory(initial, authority, 'renew', 0, renewalTime);
  const signerExpiry = directoryDeadlines(renewed).signer;
  const rotated = await reviseDirectory(renewed, authority, 'refresh', undefined, signerExpiry);
  assert.ok(directoryDeadlines(rotated).signer > signerExpiry);

  for (const lag of [1, 300]) {
    const original = await verifyDirectory(initial, masterHash, now - lag);
    const peer = original.peers[0];
    await original.trust.verify(peer.chain, peer.agentId, peer.instanceId, now - lag);

    const renewal = await verifyDirectory(renewed, masterHash, renewalTime - lag, initial);
    const next = renewal.peers[0];
    await renewal.trust.verify(next.chain, next.agentId, next.instanceId, renewalTime - lag);

    await verifyDirectory(rotated, masterHash, signerExpiry - lag, renewed);
  }
  await assert.rejects(verifyDirectory(initial, masterHash, now - 301), /not current/);
  const renewal = await verifyDirectory(renewed, masterHash, renewalTime, initial);
  const peer = renewal.peers[0];
  await assert.rejects(renewal.trust.verify(peer.chain, peer.agentId, peer.instanceId, renewalTime - 301), /validity interval/);
});

test('directory refresh restores legacy revocations and retains them until a slow verifier can prune', async () => {
  const initial = await fixture;
  const { expiresAt } = certificateMetadata(decode(directoryCertificate(initial, 0)));
  const revoked = await reviseDirectory(initial, authority, 'revoke', 0, expiresAt + 300);
  const oldPruneTime = expiresAt + 600;
  const refreshed = await reviseDirectory(revoked, authority, 'refresh', undefined, oldPruneTime);
  const { signer } = readRoomManifest(initial.manifest).data;
  const legacyList = await signRevocations(decode(signer), seed(3), {
    sequence: directoryVersion(refreshed), issuedAt: oldPruneTime, nextUpdate: oldPruneTime + day,
    deniedInstanceIds: [id(20)], revokedSerials: [],
  });
  const legacy = resign(refreshed, (body) => { body.list = encode(legacyList); });
  const upgraded = await reviseDirectory(legacy, authority, 'refresh', undefined, oldPruneTime);
  await verifyDirectory(upgraded, masterHash, oldPruneTime, revoked);

  const pruneTime = expiresAt + 60 * day + 600;
  const retained = await reviseDirectory(upgraded, authority, 'refresh', undefined, pruneTime - 1);
  const pruned = await reviseDirectory(retained, authority, 'refresh', undefined, pruneTime);
  for (const lag of [1, 300]) {
    const prior = await verifyDirectory(revoked, masterHash, expiresAt + 300 - lag, initial);
    assert.equal(prior.trust.revocations!.revokedSerials.length, 1);
    const restored = await verifyDirectory(upgraded, masterHash, oldPruneTime - lag, legacy);
    assert.deepEqual(restored.trust.revocations!.revokedSerials, prior.trust.revocations!.revokedSerials);
    const stillRevoked = await verifyDirectory(retained, masterHash, pruneTime - 1 - lag, upgraded);
    assert.equal(stillRevoked.trust.revocations!.revokedSerials.length, 1);
    const afterward = await verifyDirectory(pruned, masterHash, pruneTime - lag, retained);
    assert.equal(afterward.trust.revocations!.revokedSerials.length, 0);
    assert.deepEqual(afterward.trust.revocations!.deniedInstanceIds.map(encode), [grants[0].instanceId]);
    const { chain, agentId, instanceId } = afterward.peers[0];
    await assert.rejects(afterward.trust.verifyHistorical(chain, agentId, instanceId, pruneTime - lag, expiresAt - 1), RevokedCertificateError);
  }
});

test('revocation is cumulative across overlapping renewals, stale lists and signer rotation', async () => {
  const manifest = await issue(master.privateSeed, seed(2), seed(3), grants, proofs, now, 0, 'persistent');
  const initial = await createDirectory(manifest, authority, now);
  const renewal = await reviseDirectory(initial, authority, 'renew', 0, now + 1);
  assert.equal((await verifyDirectory(renewal, masterHash, now + 1, initial)).retention, 'persistent');
  const revocation = await reviseDirectory(renewal, authority, 'revoke', 0, now + 2);
  const room = await verifyDirectory(revocation, masterHash, now + 2, initial);
  assert.equal(room.retention, 'persistent');
  assert.equal(room.trust.revocations!.revokedSerials.length, 2);
  assert.deepEqual(room.trust.revocations!.deniedInstanceIds.map(encode), [grants[0].instanceId]);
  const { chain, agentId, instanceId } = room.peers[0];
  await assert.rejects(room.trust.verify(chain, agentId, instanceId, now + 2), /Revoked/);
  await assert.rejects(reviseDirectory(revocation, authority, 'renew', 0, now + 2), /denied instance/);

  const cutoff = now + 91 * day;
  const rotated = await reviseDirectory(revocation, authority, 'refresh', undefined, cutoff);
  const rotatedRoom = await verifyDirectory(rotated, masterHash, cutoff, revocation);
  assert.equal(rotatedRoom.retention, 'persistent');
  assert.equal(rotatedRoom.trust.revocations!.revokedSerials.length, 0);
  assert.deepEqual(rotatedRoom.trust.revocations!.deniedInstanceIds.map(encode), [grants[0].instanceId]);
  await assert.rejects(reviseDirectory(rotated, authority, 'renew', 0, cutoff), /denied instance/);
  await assert.rejects(verifyDirectory(rotated, masterHash, rotatedRoom.cutoff, revocation), /not current/);

  const { signer } = readRoomManifest(initial.manifest).data;
  const refreshed = await reviseDirectory(revocation, authority, 'refresh', undefined, now + 2 * day);
  const droppedDenial = encode(await signRevocations(decode(signer), seed(3), {
    sequence: directoryVersion(refreshed), issuedAt: now + 2 * day, nextUpdate: now + 3 * day,
    deniedInstanceIds: [], revokedSerials: room.trust.revocations!.revokedSerials,
  }));
  await assert.rejects(verifyDirectory(resign(refreshed, (body) => { body.list = droppedDenial; }),
    masterHash, now + 2 * day, revocation), /dropped a denied instance/);
  const droppedSerial = encode(await signRevocations(decode(signer), seed(3), {
    sequence: directoryVersion(refreshed), issuedAt: now + 2 * day, nextUpdate: now + 3 * day,
    deniedInstanceIds: room.trust.revocations!.deniedInstanceIds, revokedSerials: [],
  }));
  const badList = resign(refreshed, (body) => { body.list = droppedSerial; });
  await assert.rejects(verifyDirectory(badList, masterHash, now + 2 * day, revocation), /dropped or changed a revoked serial/);
  await assert.rejects(verifyDirectory(badList, masterHash, now + 2 * day), /omitted a live serial/);
});

test('signed same-version forks and certificates changing the enrolled identity are rejected', async () => {
  const initial = await fixture;
  const renewal = await reviseDirectory(initial, authority, 'renew', 0, now + 1);
  const fork = await reviseDirectory(initial, authority, 'renew', 1, now + 1);
  const refresh = await reviseDirectory(initial, authority, 'refresh', undefined, now + 1);
  await assert.rejects(verifyDirectory(fork, masterHash, now + 1, renewal), /history rollback or conflict/);
  await assert.rejects(verifyDirectory(refresh, masterHash, now + 1, fork), /history rollback or conflict/);
  const refreshed = await reviseDirectory(initial, authority, 'refresh', undefined, now + 2);
  await assert.rejects(verifyDirectory(refresh, masterHash, now + 2, refreshed), /same revision/);

  const current = await verifyDirectory(renewal, masterHash, now + 1);
  const { agentId, instanceId, chain } = current.peers[0];
  const certificate = await signInstance(chain.admin, seed(2), {
    ...certificateMetadata(chain.instance), publicKey: generateSigningKeyPair(seed(99)).publicKey,
    agentId, instanceId, kind: 'agent', coHosted: false,
  });
  const substitution = resign(renewal, (body) => { body.certificates[0][1] = encode(certificate); });
  await assert.rejects(verifyDirectory(substitution, masterHash, now + 1, initial), /changed the certified instance identity/);
});

test('certificate history has a bound that leaves room for revocation and refresh snapshots', async () => {
  const initial = await fixture;
  const full = resign(initial, (body) => {
    body.certificates[0] = Array(79).fill(body.certificates[0][0]);
  });
  await assert.rejects(reviseDirectory(full, authority, 'renew', 0, now), /history is full/);
  const oversized = resign(initial, (body) => {
    body.certificates[0] = Array(80).fill(body.certificates[0][0]);
  });
  await assert.rejects(verifyDirectory(oversized, masterHash, now), /history exceeds 80 records/);
});
