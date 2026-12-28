import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { isDeepStrictEqual } from 'node:util';
import { certificateMetadata, CLOCK_SKEW, compactInstanceCertificate, MAX_HISTORICAL_AGE, NO_EXPIRY, readInstanceKind, RevokedCertificateError,
  signAdmin, signInstance, signRevocations } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, sign } from '../src/crypto/mldsa.ts';
import { EnvelopeError, Receiver, Sender } from '../src/crypto/pairwise.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { adminRotationSerial, createDirectory, deliveryRoom, directoryAdmin, directoryBaseline, directoryCertificate,
  directoryDeadlines, directoryInstanceCount, directoryMembers, directoryPublicationVersion, directoryRevokedAgents, directoryRoom, directoryVersion,
  eligibleRecipients, MAX_DIRECTORY_AGENTS, MAX_DIRECTORY_INSTANCES, MAX_DIRECTORY_RECORDS, refreshDirectory,
  requireDirectoryCertificateCapacity, reviseDirectory, verifyDirectory,
  type Directory } from '../src/directory.ts';
import { invite, verifyInvite } from '../src/enrollment.ts';
import { decode, encode, issue, issueWithAdmin, verifyRoom, prove, readRoomManifest, relayOrigin, requireAgentName, requireGrant, type Grant, type Proof } from '../src/local.ts';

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

function resign(directory: Directory, change: (body: {
  list: string; certificates: string[][]; quarantined?: unknown; enrollments?: { proof: Proof; enrolledAt: number }[]; revokedAgents?: unknown;
  signer: string; version: number; checkpoint?: [string, string, number, number][][];
  refresh?: { version: number; list: string; signature: string };
  admins?: { certificate: string; version: number; activatedAt: number; issued: number[] }[];
}) => void, adminSeed = seed(2)) {
  const data = JSON.parse(new TextDecoder().decode(decode(directory.body)));
  change(data);
  const bytes = new TextEncoder().encode(JSON.stringify(data));
  return { ...directory, body: encode(bytes), signature: encode(sign('asm/v1/directory', bytes, adminSeed)) };
}

async function replacement(previous: Directory, at: number, adminSeed = seed(71), masterSeed = master.privateSeed,
  room = directoryRoom(previous)) {
  const { publicKey } = generateSigningKeyPair(adminSeed);
  const serial = await adminRotationSerial(room, directoryAdmin(previous), encode(publicKey));
  const adminCert = encode(await signAdmin(masterSeed, { publicKey, serial, validFrom: at - CLOCK_SKEW, expiresAt: at + 365 * day }));
  return { ...authority, adminSeed: encode(adminSeed), adminCert };
}

function sibling(value: number, grant: Grant = grants[0], key = value) {
  return prove({ ...grant, instanceId: encode(id(value)), nonce: encode(id(value)), expiresAt: now + 60 }, seed(key), now);
}

test('only an explicitly invited human can bootstrap a hosted directory alone', async () => {
  const { admin } = readRoomManifest((await fixture).manifest).data;
  const owner = { ...grants[0], name: 'alice', kind: 'human' as const, coHosted: true as const };
  const first = invite(owner, seed(2), admin, true);
  assert.deepEqual(await verifyInvite(first, masterHash, now), owner);
  const { owner: _, ...ordinary } = first;
  await assert.rejects(verifyInvite(ordinary, masterHash, now), /signature/);
  await assert.rejects(verifyInvite({ ...invite(owner, seed(2), admin), owner: true }, masterHash, now), /signature/);
  assert.throws(() => invite(grants[0], seed(2), admin, true), /named human/);
  assert.throws(() => invite(owner, master.privateSeed, undefined, true), /named human/);

  const bootstrap = (grant: Grant, hosting = true, humans = true) => issueWithAdmin(decode(admin), seed(2), seed(3),
    [grant], [prove(grant, seed(4), now)], now, 0, undefined, hosting, humans);
  await assert.rejects(bootstrap(grants[0]), /permitted human owner/);
  await assert.rejects(bootstrap(owner, false), /permitted human owner/);
  await assert.rejects(bootstrap(owner, true, false), /permitted human owner/);
  await assert.rejects(issue(master.privateSeed, seed(2), seed(3), [owner], [prove(owner, seed(4), now)], now), /two to four/);
  const manifest = await bootstrap(owner);
  await assert.rejects(verifyRoom(manifest, now), /hosted directory/);
  const initial = await createDirectory(manifest, authority, now);
  await verifyDirectory(initial, masterHash, now);
  const enroll = async (proof: Proof) => verifyDirectory(
    await reviseDirectory(initial, authority, 'enroll', undefined, now + 1, proof), masterHash, now + 1);
  await enroll(sibling(53, { ...grants[0], kind: 'human' }));
  await assert.rejects(enroll(sibling(54, { ...grants[1], name: 'alice' })), /name/i);
  await assert.rejects(enroll(sibling(55)), /kind|human/i);
});

test('delegated freshness preserves the admin baseline and exact revocation entries', async () => {
  const initial = await fixture;
  const refresh = (directory: Directory, at: number) => refreshDirectory(directory, authority.revokerSeed, masterHash, at);
  const fresh = await refresh(initial, now + day);
  assert.deepEqual(directoryBaseline(fresh), initial);
  for (const version of [directoryVersion(fresh) + 2, Number.MAX_SAFE_INTEGER]) {
    const jumped = JSON.parse(Buffer.from(decode(fresh.body)).toString('utf8'));
    jumped.version = version;
    jumped.list = encode(await signRevocations(decode(jumped.signer), seed(3), {
      sequence: version, issuedAt: now + day, nextUpdate: now + 2 * day, deniedInstanceIds: [], revokedSerials: [],
    }));
    jumped.refresh.signature = encode(sign('asm/v1/directory-refresh',
      Buffer.from(JSON.stringify({ adminSignature: fresh.signature, version, list: jumped.list })), seed(3)));
    const directory = { ...fresh, body: encode(Buffer.from(JSON.stringify(jumped))) };
    assert.throws(() => directoryPublicationVersion(directory, initial), /skipped a directory revision/i);
    assert.throws(() => directoryPublicationVersion(directory), /skipped a directory revision/i);
    if (version === Number.MAX_SAFE_INTEGER) {
      await assert.rejects(verifyDirectory(directory, masterHash, now + day), /refresh revision limit/i);
    }
  }
  const second = await refresh(fresh, now + day + 1);
  const third = await refresh(second, now + day + 2);
  await verifyDirectory(third, masterHash, now + day + 2, initial);
  assert.equal(directoryPublicationVersion(third, second), directoryVersion(third));
  assert.throws(() => directoryPublicationVersion(third, fresh), /skipped a directory revision/i);
  const replacement = await refresh(second, now + 2 * day);
  assert.equal(directoryPublicationVersion(replacement, fresh), directoryVersion(replacement));
  const revoked = await reviseDirectory(fresh, authority, 'revoke', 1, now + day + 1);
  assert.deepEqual(directoryBaseline(revoked), revoked);
  const after = await refresh(revoked, now + day + 2);
  assert.equal(directoryPublicationVersion(after, fresh), directoryVersion(after));
  await verifyDirectory(after, masterHash, now + day + 2, fresh);
  const latest = await refresh(after, now + 2 * day);
  assert.deepEqual(directoryBaseline(latest), revoked);
  assert.equal(directoryVersion(latest), directoryVersion(revoked) + 2);
  const verified = await verifyDirectory(latest, masterHash, now + 2 * day, after);
  assert.deepEqual(verified.trust.revocations!.deniedInstanceIds.map(encode), [grants[1].instanceId]);
  assert.equal(verified.trust.revocations!.revokedSerials.length, 1);
  const alternate = resign(revoked, () => {});
  await verifyDirectory(alternate, masterHash, now + day + 1);
  await assert.rejects(verifyDirectory({ ...latest, signature: alternate.signature }, masterHash, now + 2 * day),
    /directory refresh signature/i);

  const altered = JSON.parse(Buffer.from(decode(latest.body)).toString('utf8'));
  const { version } = altered;
  altered.list = encode(await signRevocations(decode(altered.signer), seed(3), {
    sequence: version, issuedAt: now + 2 * day, nextUpdate: now + 3 * day, deniedInstanceIds: [], revokedSerials: [],
  }));
  const withEditedList = () => ({ ...latest, body: encode(Buffer.from(JSON.stringify(altered))) });
  await assert.rejects(verifyDirectory(withEditedList(), masterHash, now + 2 * day), /directory refresh signature/i);
  altered.refresh.signature = encode(sign('asm/v1/directory-refresh',
    Buffer.from(JSON.stringify({ adminSignature: latest.signature, version, list: altered.list })), seed(3)));
  await assert.rejects(verifyDirectory(withEditedList(), masterHash, now + 2 * day), /changed the admin-approved revocation list/);
  await assert.rejects(refreshDirectory(revoked, authority.adminSeed, masterHash, now + day + 2), /signing seed does not match/i);
});

test('a delegated refresh cannot restore an older quarantine state', async () => {
  const initial = await fixture;
  const quarantine = await reviseDirectory(initial, authority, 'quarantine', 0, now + 1);
  const older = await refreshDirectory(initial, authority.revokerSeed, masterHash, now + 1);
  const higher = await refreshDirectory(older, authority.revokerSeed, masterHash, now + 2);
  assert.ok(directoryVersion(higher) > directoryVersion(quarantine));
  await assert.rejects(verifyDirectory(higher, masterHash, now + 2, quarantine), /directory revision rollback/i);

  const expiry = directoryDeadlines(initial).signer;
  await assert.rejects(refreshDirectory(initial, authority.revokerSeed, masterHash, expiry - CLOCK_SKEW), /administrator refresh/i);
  const rotated = await reviseDirectory(initial, authority, 'refresh', undefined, expiry - CLOCK_SKEW);
  const afterRotation = await refreshDirectory(rotated, authority.revokerSeed, masterHash, expiry);
  assert.ok(directoryDeadlines(afterRotation).signer > expiry);
  await verifyDirectory(afterRotation, masterHash, expiry, rotated);
});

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

test('a signed sibling joins the existing room with independent delivery, renewal and revocation', async () => {
  const initial = await fixture;
  const original = await verifyDirectory(initial, masterHash, now);
  const proof = sibling(50);
  const prekeySeed = seed(55);
  const prekey = await signPrekey(generateKeyPair(XWING_SUITE, prekeySeed).publicKey, 'one-time', now, now + day, seed(5));
  const originalPair = { room: decode(original.id), epoch: 1, strict: true, sender: original.peers[0], recipient: original.peers[1], prekey };
  const originalWire = await new Sender(original.trust, originalPair, seed(4)).seal('before sibling enrollment', now, now + day);

  const next = await reviseDirectory(initial, authority, 'enroll', undefined, now + 1, proof);
  assert.deepEqual(next.manifest, initial.manifest);
  assert.deepEqual(directoryMembers(next), [...directoryMembers(initial), { grant: proof.grant, publicKey: proof.publicKey }]);
  const room = await verifyDirectory(next, masterHash, now + 1, initial, proof);
  assert.equal(room.id, original.id);
  assert.deepEqual(room.peers[2].agentId, room.peers[0].agentId);
  assert.deepEqual(await eligibleRecipients(room, 0, now + 1), [1, 2]);
  assert.deepEqual(await eligibleRecipients(room, 2, now + 1), [0, 1]);
  const historical = await deliveryRoom(next, room, originalWire, now + 1, 1);
  assert.equal(await new Receiver(historical.trust, { ...originalPair, sender: historical.peers[0], recipient: historical.peers[1] },
    prekeySeed).open(originalWire, now + 1), 'before sibling enrollment');
  await assert.rejects(deliveryRoom(next, room, originalWire, now + 1, 2), /does not match the room peers/);

  const siblingPair = { ...originalPair, sender: room.peers[2], recipient: room.peers[1] };
  const siblingWire = await new Sender(room.trust, siblingPair, seed(50)).seal('sent by sibling', now + 2, now + day);
  const renewed = await reviseDirectory(next, authority, 'renew', 2, now + 61);
  const renewedRoom = await verifyDirectory(renewed, masterHash, now + 61, initial, proof);
  const queued = await deliveryRoom(renewed, renewedRoom, siblingWire, now + 61, 1);
  assert.equal(await new Receiver(queued.trust, { ...siblingPair, sender: queued.peers[2], recipient: queued.peers[1] },
    prekeySeed).open(siblingWire, now + 61), 'sent by sibling');
  assert.equal(directoryCertificate(renewed, 0), directoryCertificate(initial, 0));
  assert.notEqual(directoryCertificate(renewed, 2), directoryCertificate(next, 2));

  const quarantined = await reviseDirectory(renewed, authority, 'quarantine', 2, now + 62);
  assert.deepEqual((await verifyDirectory(quarantined, masterHash, now + 62)).quarantined, [proof.grant.instanceId]);
  const revoked = await reviseDirectory(quarantined, authority, 'revoke', 2, now + 63);
  const revokedRoom = await verifyDirectory(revoked, masterHash, now + 63, next);
  assert.deepEqual(await eligibleRecipients(revokedRoom, 0, now + 63), [1]);
  assert.deepEqual(revokedRoom.trust.revocations!.deniedInstanceIds.map(encode), [proof.grant.instanceId]);
  assert.equal(revokedRoom.trust.revocations!.revokedSerials.length, 2);
  await assert.rejects(deliveryRoom(revoked, revokedRoom, siblingWire, now + 63), /Revoked sender instance/);
});

test('sibling roster is append-only and accepts only distinct proofs of an existing agent', async () => {
  const initial = await fixture;
  const proof = sibling(50);
  const enroll = (previous: Directory, proof: Proof, at = now + 1) => reviseDirectory(previous, authority, 'enroll', undefined, at, proof);
  const next = await enroll(initial, proof);
  const other = await enroll(initial, sibling(51));
  await assert.rejects(verifyDirectory(other, masterHash, now + 1, next), /enrollment history rollback or conflict/);
  await assert.rejects(verifyDirectory(resign(next, (body) => {
    body.enrollments![0].enrolledAt++;
  }), masterHash, now + 1, initial), /initial certificate time/);
  await assert.rejects(verifyDirectory(next, masterHash, now + 1, initial, sibling(52)), /does not match this room/);
  await assert.rejects(enroll(next, proof), /distinct instance ID, grant nonce and signing key/);
  await assert.rejects(enroll(next, sibling(53, grants[0], 4)), /distinct instance ID, grant nonce and signing key/);
  await assert.rejects(enroll(next, prove({ ...proof.grant, instanceId: encode(id(54)) }, seed(54), now)), /distinct instance ID, grant nonce and signing key/);
  await assert.rejects(enroll(next, { ...sibling(54), signature: proof.signature }), /Invalid enrollment proof signature/);
  await assert.rejects(enroll(next, sibling(57, { ...grants[0], agentId: encode(id(55)) })), /existing agent/);
  for (const grant of [
    { ...grants[0], relay: 'https://other.example.com' },
    { ...grants[0], master: encode(generateSigningKeyPair(seed(56)).publicKey) },
  ]) {
    await assert.rejects(enroll(next, sibling(57, grant)), /organization and relay/);
  }
  await assert.rejects(enroll(next, sibling(58), now + 60), /grant has expired/);

  const retired = await reviseDirectory(next, authority, 'revoke', 2, now + 2);
  assert.equal(directoryInstanceCount(retired), 2);
  const replaced = await enroll(retired, sibling(60), now + 3);
  assert.equal(directoryMembers(replaced).length, 4);
  assert.equal(directoryInstanceCount(replaced), 3);
  await assert.rejects(enroll(replaced, proof, now + 4), /distinct instance ID/);
  const overflow = resign(initial, body => {
    body.certificates = Array(MAX_DIRECTORY_RECORDS + 1).fill(body.certificates[0]);
  });
  assert.throws(() => directoryMembers(overflow), /membership history/);
});

// Sign one snapshot per boundary instead of re-verifying every intermediate roster.
async function capacityRoster(count: number, retired: number) {
  const initial = await fixture;
  const { admin, signer } = readRoomManifest(initial.manifest).data;
  const enrollments: { proof: Proof; enrolledAt: number }[] = [];
  const certificates: string[][] = [];
  const deniedInstanceIds = [];
  const revokedSerials = [];
  for (let i = grants.length; i < count; i++) {
    const instanceId = crypto.getRandomValues(new Uint8Array(16));
    const grant = { ...grants[0], instanceId: encode(instanceId), nonce: encode(instanceId),
      ...(i < MAX_DIRECTORY_AGENTS ? { agentId: encode(instanceId), name: `agent-${i}` } : {}) };
    const proof = prove(grant, crypto.getRandomValues(new Uint8Array(32)), now);
    const certificate = await signInstance(decode(admin), seed(2), {
      serial: instanceId, validFrom: now - CLOCK_SKEW, expiresAt: now + 29 * day, publicKey: decode(proof.publicKey),
      agentId: decode(grant.agentId), instanceId, kind: 'agent', coHosted: false,
    });
    enrollments.push({ proof, enrolledAt: now });
    certificates.push([encode(certificate)]);
    if (i >= MAX_DIRECTORY_AGENTS && i < MAX_DIRECTORY_AGENTS + retired) {
      deniedInstanceIds.push(instanceId);
      revokedSerials.push(certificateMetadata(certificate));
    }
  }
  const version = 1 + enrollments.length + retired;
  const list = encode(await signRevocations(decode(signer), seed(3), {
    sequence: version, issuedAt: now, nextUpdate: now + day, deniedInstanceIds, revokedSerials,
  }));
  return resign(initial, body => {
    body.version = version;
    body.list = list;
    body.certificates.push(...certificates);
    body.enrollments = enrollments;
    if (retired) body.checkpoint = body.certificates.map(() => []);
  });
}

test('retired instances free active slots but cannot extend full enrollment history', async () => {
  const full = await capacityRoster(MAX_DIRECTORY_RECORDS, MAX_DIRECTORY_RECORDS - MAX_DIRECTORY_INSTANCES + 1);
  await verifyDirectory(full, masterHash, now);
  assert.equal(directoryMembers(full).length, MAX_DIRECTORY_RECORDS);
  assert.equal(directoryInstanceCount(full), MAX_DIRECTORY_INSTANCES - 1);
  await assert.rejects(reviseDirectory(full, authority, 'enroll', undefined, now, sibling(60)), /enrollment history is full/);
});

test('full Strict roster renews after replacing a revoked device', async () => {
  const initial = await capacityRoster(MAX_DIRECTORY_INSTANCES + 1, 1);
  const retired = directoryMembers(initial)[MAX_DIRECTORY_AGENTS].grant.instanceId;
  const retiredCertificate = directoryCertificate(initial, MAX_DIRECTORY_AGENTS);
  let current = initial;
  for (let cycle = 1; cycle <= 5; cycle++) {
    const renewed = await reviseDirectory(current, authority, 'renew-due', undefined, now + cycle * 26 * day);
    assert.equal(directoryVersion(renewed), directoryVersion(current) + MAX_DIRECTORY_INSTANCES);
    current = renewed;
  }
  const at = now + 5 * 26 * day;
  const room = await verifyDirectory(current, masterHash, at, initial);
  assert.deepEqual(room.trust.revocations?.deniedInstanceIds.map(encode), [retired]);
  assert.equal(directoryCertificate(current, MAX_DIRECTORY_AGENTS), retiredCertificate);
  assert.equal(directoryMembers(current).length, MAX_DIRECTORY_INSTANCES + 1);
  assert.equal(directoryInstanceCount(current), MAX_DIRECTORY_INSTANCES);
  assert.ok(room.peers.every(({ chain }, index) => index === MAX_DIRECTORY_AGENTS
    || certificateMetadata(chain.instance).expiresAt > at));
});

test('only revoking an identity frees its slot at the active identity limit', async () => {
  const full = await capacityRoster(MAX_DIRECTORY_AGENTS, 0);
  const proof = sibling(60, { ...grants[0], agentId: encode(id(60)), name: 'replacement' });
  const enroll = (roster: Directory) => reviseDirectory(roster, authority, 'enroll', undefined, now, proof);
  const inactive = await reviseDirectory(full, authority, 'revoke', 2, now);
  await assert.rejects(enroll(inactive), /agent roster is full/);
  const retired = await reviseDirectory(inactive, authority, 'revoke-agent', 2, now);
  const replaced = await enroll(retired);
  assert.equal(directoryMembers(replaced).at(-1)?.grant.agentId, proof.grant.agentId);
});

test('only delegated enrollment can name an agent and the first signed name remains bound to its new ID', async () => {
  for (const name of ['a', 'qa-2', 'a'.repeat(21)]) assert.equal(requireAgentName(name), name);
  for (const name of [null, '', '2qa', 'QA', 'qa-', 'qa--team', 'qa_team', 'qa\n', 'a'.repeat(22),
    'author', 'reviewer', 'tester', 'operator', 'everyone']) assert.throws(() => requireAgentName(name), /Agent name/);

  const initial = await fixture;
  const grant = { ...grants[0], agentId: encode(id(50)), instanceId: encode(id(51)), nonce: encode(id(52)), name: 'qa-2' };
  assert.throws(() => invite(grant, master.privateSeed), /delegated admin/);
  const { admin } = readRoomManifest(initial.manifest).data;
  const reserved = { ...grant, name: 'everyone' };
  assert.throws(() => invite(reserved, seed(2), admin), /Agent name/);
  const delegated = invite(grant, seed(2), admin);
  assert.deepEqual(await verifyInvite(delegated, masterHash, now), grant);
  await assert.rejects(verifyInvite({ ...delegated, grant: { ...grant, name: 'new-name' } }, masterHash, now), /signature/);
  const masterSigned = { grant, signature: encode(sign('asm/v1/enrollment-grant', Buffer.from(JSON.stringify(grant)), master.privateSeed)) };
  await assert.rejects(verifyInvite(masterSigned, masterHash, now), /delegated admin/);
  const proof = prove(grant, seed(53), now);
  await assert.rejects(issue(master.privateSeed, seed(2), seed(3), [grant, grants[1]], [proof, proofs[1]], now), /Genesis/);
  const enroll = (directory: Directory, joined: Proof) => reviseDirectory(directory, authority, 'enroll', undefined, now + 1, joined);
  await assert.rejects(enroll(initial, { ...proof, grant: { ...grant, name: 'substituted' } }), /enrollment proof signature/);
  await assert.rejects(enroll(initial, sibling(54, { ...grants[1], name: grant.name })), /existing agent/);
  const first = await enroll(initial, proof);
  const legacyProof = prove(reserved, seed(53), now);
  await assert.rejects(enroll(initial, legacyProof), /Agent name/);
  const legacy = resign(first, body => { body.enrollments![0].proof = legacyProof; });
  assert.equal((await verifyDirectory(legacy, masterHash, now + 1, undefined, legacyProof)).peers.length, 3);
  await assert.rejects(enroll(first, sibling(54, grant)), /existing agent/);
  await assert.rejects(enroll(first, sibling(55, { ...grant, agentId: encode(id(56)) })), /name is already registered/);
  const second = await enroll(first, sibling(54, { ...grants[0], agentId: grant.agentId }));
  assert.deepEqual(directoryMembers(second).slice(2).map(({ grant }) => grant.name), ['qa-2', undefined]);
  assert.equal((await verifyDirectory(second, masterHash, now + 1, initial, proof)).peers.length, 4);
  const renamed = resign(second, (body) => {
    body.enrollments![0].proof = prove({ ...grant, name: 'later-name' }, seed(53), now);
  });
  await assert.rejects(verifyDirectory(renamed, masterHash, now + 1, first), /enrollment history rollback or conflict/);
});

test('human grants are delegated, policy gated, and retain their signed kind across siblings and renewal', async () => {
  const initial = await fixture;
  const { admin } = readRoomManifest(initial.manifest).data;
  const human = { ...grants[0], agentId: encode(id(89)), kind: 'human' as const };
  const { grant: named } = sibling(53, { ...human, name: 'alice' });
  const newHuman = prove(named, seed(53), now);
  assert.throws(() => requireGrant({ ...named, kind: 'agent' }), /Invalid enrollment kind/);
  const masterSigned = { grant: human, signature: encode(sign('asm/v1/enrollment-grant', Buffer.from(JSON.stringify(human)), master.privateSeed)) };
  assert.throws(() => invite(human, master.privateSeed), /Human grants require a delegated admin/);
  await assert.rejects(verifyInvite(masterSigned, masterHash, now), /Human grants require a delegated admin/);
  const delegated = invite(named, seed(2), admin);
  assert.deepEqual(await verifyInvite(delegated, masterHash, now), named);
  const additional = invite(human, seed(2), admin, false, 'alice');
  assert.deepEqual(await verifyInvite(additional, masterHash, now), human);
  await assert.rejects(verifyInvite({ ...additional, identityName: 'eve' }, masterHash, now), /invitation signature/);
  const { identityName, ...stripped } = additional;
  await assert.rejects(verifyInvite(stripped, masterHash, now), /invitation signature/);
  assert.throws(() => invite(named, seed(2), admin, false, 'eve'), /additional human/);
  assert.throws(() => invite(grants[0], seed(2), admin, false, 'eve'), /additional human/);
  const { kind: ignored, ...agentLabel } = named;
  await assert.rejects(verifyInvite({ ...delegated, grant: agentLabel }, masterHash, now), /invitation signature/);
  const humanGenesis = [human, grants[1]];
  await assert.rejects(issue(master.privateSeed, seed(2), seed(3), humanGenesis, [prove(human, seed(53), now), proofs[1]],
    now, 0, undefined, true), /Genesis enrollment requires agent grants/);

  const enroll = (directory: Directory, proof: Proof) => reviseDirectory(directory, authority, 'enroll', undefined, now + 1, proof);
  await assert.rejects(enroll(initial, newHuman), /does not permit human enrollment/);
  const manifest = await issue(master.privateSeed, seed(2), seed(3), grants, proofs, now, 0, undefined, true);
  const optedIn = await createDirectory(manifest, authority, now);
  await assert.rejects(enroll(optedIn, { ...newHuman, grant: agentLabel }), /enrollment proof signature/);
  await assert.rejects(enroll(optedIn, sibling(54, { ...grants[0], kind: 'human' })), /changed the participant kind/);
  const joined = await enroll(optedIn, newHuman);
  await assert.rejects(enroll(joined, sibling(54, { ...grants[0], agentId: human.agentId })), /changed the participant kind/);
  const expanded = await enroll(joined, sibling(54, human));
  assert.deepEqual(directoryMembers(expanded).map(({ grant }) => grant.kind), [undefined, undefined, 'human', 'human']);

  const nextAuthority = await replacement(expanded, now + 2);
  const rotated = await reviseDirectory(expanded, nextAuthority, 'rotate-admin', undefined, now + 2);
  const renewed = await reviseDirectory(rotated, nextAuthority, 'renew', 2, now + 3);
  const room = await verifyDirectory(renewed, masterHash, now + 3, expanded, newHuman);
  assert.equal(room.allowHumans, true);
  assert.deepEqual(room.peers.map(({ chain }) => readInstanceKind(chain.instance)), ['agent', 'agent', 'human', 'human']);
  assert.equal(encode(room.peers[2].chain.admin), nextAuthority.adminCert);
});

test('agent revocation denies every sibling and serial while preserving permanent roster anchors', async () => {
  const initial = await fixture;
  const agent = { ...grants[0], agentId: encode(id(50)) };
  const first = sibling(51, { ...agent, name: 'qa' });
  const second = sibling(52, agent);
  const pending = sibling(53, agent);
  const revise = (directory: Directory, action: Parameters<typeof reviseDirectory>[2], target: number | undefined, offset: number, proof?: Proof) =>
    reviseDirectory(directory, authority, action, target, now + offset, proof);
  const added = await revise(initial, 'enroll', undefined, 1, first);
  const instanceRevoked = await revise(added, 'revoke', 2, 2);
  assert.deepEqual(directoryRevokedAgents(instanceRevoked), []);
  const recovered = await revise(instanceRevoked, 'enroll', undefined, 3, second);
  assert.deepEqual(await eligibleRecipients(await verifyDirectory(recovered, masterHash, now + 3), 0, now + 3), [1, 3]);
  const renewed = await revise(recovered, 'renew', 3, 4);
  const quarantined = await revise(renewed, 'quarantine', 3, 5);

  const revoked = await revise(quarantined, 'revoke-agent', 3, 6);
  assert.equal(directoryVersion(revoked), directoryVersion(quarantined) + 1);
  assert.deepEqual(await revise(revoked, 'revoke-agent', 2, 7), revoked);
  assert.deepEqual(directoryRevokedAgents(revoked), [agent.agentId]);
  assert.deepEqual(directoryMembers(revoked), directoryMembers(quarantined));
  const room = await verifyDirectory(revoked, masterHash, now + 6, initial);
  const { deniedInstanceIds, revokedSerials } = room.trust.revocations!;
  assert.deepEqual(new Set(deniedInstanceIds.map(encode)), new Set([first.grant.instanceId, second.grant.instanceId]));
  assert.equal(revokedSerials.length, 3);
  assert.equal(room.quarantined, undefined);
  assert.deepEqual(await eligibleRecipients(room, 0, now + 6), [1]);
  await assert.rejects(eligibleRecipients(room, 3, now + 6), /Revoked/);
  await assert.rejects(revise(revoked, 'renew', 3, 7), /denied instance/);
  await assert.rejects(revise(revoked, 'enroll', undefined, 7, pending), /revoked agent/);
  await assert.rejects(revise(revoked, 'enroll', undefined, 7, sibling(54, { ...first.grant, agentId: encode(id(54)) })), /already registered/);

  const refreshed = await revise(revoked, 'refresh', undefined, 7);
  await assert.rejects(verifyDirectory(resign(refreshed, (body) => { delete body.revokedAgents; }),
    masterHash, now + 7, revoked), /dropped a revoked agent/);
  const staged = await revise(quarantined, 'enroll', undefined, 7, pending);
  const stagedBody = JSON.parse(Buffer.from(staged.body, 'base64url').toString('utf8'));
  await assert.rejects(verifyDirectory(resign(refreshed, (body) => {
    body.enrollments!.push(stagedBody.enrollments.at(-1));
    body.certificates.push(stagedBody.certificates.at(-1));
  }), masterHash, now + 7, revoked), /certificate to a revoked agent/);

  const { signer } = readRoomManifest(initial.manifest).data;
  for (const [instances, serials, reason] of [
    [[...deniedInstanceIds, id(255)], revokedSerials, /denied an unknown instance/],
    [deniedInstanceIds.slice(0, 1), revokedSerials, /omitted an instance/],
    [deniedInstanceIds, revokedSerials.slice(0, 2), /omitted a live serial/],
  ] as const) {
    const list = encode(await signRevocations(decode(signer), seed(3), {
      sequence: directoryVersion(refreshed), issuedAt: now + 7, nextUpdate: now + 7 + day,
      deniedInstanceIds: instances, revokedSerials: serials,
    }));
    await assert.rejects(verifyDirectory(resign(refreshed, (body) => { body.list = list; }), masterHash, now + 7), reason);
  }
  const retiredGenesis = await revise(refreshed, 'revoke-agent', 0, 8);
  assert.deepEqual(directoryRevokedAgents(retiredGenesis), [grants[0].agentId, agent.agentId]);
  for (const ids of [[], [agent.agentId, grants[0].agentId], [agent.agentId, agent.agentId], [encode(id(99))]]) {
    await assert.rejects(verifyDirectory(resign(retiredGenesis, (body) => { body.revokedAgents = ids; }),
      masterHash, now + 8), /revoked agent list|membership or order/);
  }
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
  const revocationFirst = await reviseDirectory(initial, authority, 'revoke', 0, now + 1);
  await assert.rejects(reviseDirectory(revocationFirst, authority, 'renew', 0, now + 1), /denied instance/);

  const renewal = await reviseDirectory(initial, authority, 'renew', 0, now + 1);
  assert.equal((await verifyDirectory(renewal, masterHash, now + 1, initial)).retention, 'persistent');
  const revocation = await reviseDirectory(renewal, authority, 'revoke', 0, now + 2);
  const room = await verifyDirectory(revocation, masterHash, now + 2, initial);
  assert.equal(room.retention, 'persistent');
  assert.deepEqual(room.trust.revocations!.deniedInstanceIds.map(encode), [grants[0].instanceId]);
  const original = await verifyDirectory(initial, masterHash, now + 2);
  const overlapping = [original.peers[0], room.peers[0]];
  assert.deepEqual(room.trust.revocations!.revokedSerials.map(({ serial }) => encode(serial)).sort(),
    overlapping.map(({ chain }) => encode(certificateMetadata(chain.instance).serial)).sort());
  for (const { chain, agentId, instanceId } of overlapping) {
    await assert.rejects(room.trust.verify(chain, agentId, instanceId, now + 2), RevokedCertificateError);
  }
  await assert.rejects(reviseDirectory(revocation, authority, 'renew', 0, now + 2), /denied instance/);

  const cutoff = now + 91 * day;
  const rotated = await reviseDirectory(revocation, authority, 'refresh', undefined, cutoff);
  const rotatedRoom = await verifyDirectory(rotated, masterHash, cutoff, revocation);
  assert.equal(rotatedRoom.retention, 'persistent');
  assert.equal(rotatedRoom.trust.revocations!.revokedSerials.length, 0);
  assert.deepEqual(rotatedRoom.trust.revocations!.deniedInstanceIds.map(encode), [grants[0].instanceId]);
  const staleRenewal = await reviseDirectory(initial, authority, 'renew', 0, cutoff);
  const { chain, agentId, instanceId } = (await verifyDirectory(staleRenewal, masterHash, cutoff)).peers[0];
  const freshPeer = await verifyDirectory(rotated, masterHash, cutoff);
  for (const view of [rotatedRoom, freshPeer]) {
    await assert.rejects(view.trust.verify(chain, agentId, instanceId, cutoff), RevokedCertificateError);
  }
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
  const advanced = await reviseDirectory(refreshed, authority, 'renew', 0, now + 3);
  const backdated = resign(advanced, (body) => { body.certificates[0][1] = directoryCertificate(renewal, 0); });
  await verifyDirectory(backdated, masterHash, now + 3);
  await assert.rejects(verifyDirectory(backdated, masterHash, now + 3, refreshed), /certificate time precedes the previous revision/);

  const current = await verifyDirectory(renewal, masterHash, now + 1);
  const { agentId, instanceId, chain } = current.peers[0];
  const fields = {
    ...certificateMetadata(chain.instance), publicKey: current.keys[0],
    agentId, instanceId, kind: 'agent' as const, coHosted: false,
  };
  for (const [changes, expected] of [
    [{ publicKey: generateSigningKeyPair(seed(99)).publicKey }, /changed the certified instance identity/],
    [{ agentId: id(99) }, /expected identity/],
    [{ instanceId: id(99) }, /expected identity/],
    [{ kind: 'human' as const }, /changed the certified instance identity/],
    [{ coHosted: true }, /changed the certified instance identity/],
  ] as const) {
    const certificate = await signInstance(chain.admin, seed(2), { ...fields, ...changes });
    const substitution = resign(renewal, (body) => { body.certificates[0][1] = encode(certificate); });
    await assert.rejects(verifyDirectory(substitution, masterHash, now + 1, initial), expected);
  }
  const badSignature = chain.instance.slice();
  badSignature[badSignature.length - 1] ^= 1;
  const invalid = resign(renewal, (body) => { body.certificates[0][1] = encode(badSignature); });
  await assert.rejects(verifyDirectory(invalid, masterHash, now + 1, initial), /Invalid identity signature/);
});

test('signed quarantine preserves receiving, survives renewal and refresh, and yields to permanent revocation', async () => {
  const initial = await fixture;
  const [author, reviewer] = grants.map(({ instanceId }) => instanceId);
  assert.equal(Object.hasOwn(await verifyDirectory(initial, masterHash, now), 'quarantined'), false);
  assert.deepEqual(await reviseDirectory(initial, authority, 'release', 1, now), initial);
  const first = await reviseDirectory(initial, authority, 'quarantine', 1, now + 1);
  assert.equal(directoryVersion(first), 2);
  assert.deepEqual((await verifyDirectory(first, masterHash, now + 1, initial)).quarantined, [reviewer]);
  assert.deepEqual(await reviseDirectory(first, authority, 'quarantine', 1, now + 1), first);
  await assert.rejects(reviseDirectory(first, { ...authority, adminSeed: encode(seed(99)) }, 'quarantine', 1, now + 1), /Admin seed/);
  await assert.rejects(reviseDirectory(first, { ...authority, revokerSeed: encode(seed(99)) }, 'quarantine', 1, now + 1), /Revocation seed/);

  const both = await reviseDirectory(first, authority, 'quarantine', 0, now + 2);
  const room = await verifyDirectory(both, masterHash, now + 2, first);
  assert.deepEqual(room.quarantined, [author, reviewer]);
  assert.deepEqual(await eligibleRecipients(room, 0, now + 2), [1]);
  assert.deepEqual(room.trust.revocations!.deniedInstanceIds, []);
  const released = await reviseDirectory(first, authority, 'release', 1, now + 2);
  assert.equal(Object.hasOwn(await verifyDirectory(released, masterHash, now + 2, first), 'quarantined'), false);
  assert.equal(Object.hasOwn(JSON.parse(new TextDecoder().decode(decode(released.body))), 'quarantined'), false);
  await assert.rejects(verifyDirectory(released, masterHash, now + 2, both), /same revision/);
  await assert.rejects(verifyDirectory(first, masterHash, now + 2, both), /rollback/);

  const renewed = await reviseDirectory(both, authority, 'renew', 0, now + 3);
  assert.deepEqual((await verifyDirectory(renewed, masterHash, now + 3, both)).quarantined, [author, reviewer]);
  const refreshed = await reviseDirectory(renewed, authority, 'refresh', undefined, now + 4);
  assert.deepEqual((await verifyDirectory(refreshed, masterHash, now + 4, renewed)).quarantined, [author, reviewer]);
  const revoked = await reviseDirectory(refreshed, authority, 'revoke', 0, now + 5);
  const remaining = await verifyDirectory(revoked, masterHash, now + 5, refreshed);
  assert.deepEqual(remaining.quarantined, [reviewer]);
  assert.deepEqual(remaining.trust.revocations!.deniedInstanceIds.map(encode), [author]);
  for (const action of ['quarantine', 'release'] as const) {
    await assert.rejects(reviseDirectory(revoked, authority, action, 0, now + 5), /denied instance/);
    await assert.rejects(reviseDirectory(revoked, authority, action, 2, now + 5), /action or member/);
  }
  const reintroduced = resign(revoked, (body) => { body.quarantined = [author, reviewer]; });
  await assert.rejects(verifyDirectory(reintroduced, masterHash, now + 5, refreshed), /quarantines a denied instance/);
});

test('directory quarantine requires a signed, canonical list of enrolled instance IDs after genesis', async () => {
  const initial = await fixture;
  const [author, reviewer] = grants.map(({ instanceId }) => instanceId);
  const quarantine = (directory: Directory, value: unknown) => resign(directory, (body) => { body.quarantined = value; });
  await assert.rejects(verifyDirectory(quarantine(initial, [reviewer]), masterHash, now), /revision 1 cannot quarantine/);
  const next = await reviseDirectory(initial, authority, 'quarantine', 1, now + 1);
  for (const value of [null, {}, [], [42], ['AA'], [`${reviewer}=`], [encode(id(99))], [reviewer, reviewer], [reviewer, author]]) {
    await assert.rejects(verifyDirectory(quarantine(next, value), masterHash, now + 1, initial), /quarantine|base64url|size/);
  }
  await assert.rejects(verifyDirectory({ ...quarantine(next, [author]), signature: next.signature }, masterHash, now + 1, initial),
    /directory signature/);
});

test('repeating instance revocation preserves the signed directory and requires both authority seeds', async () => {
  const revoked = await reviseDirectory(await fixture, authority, 'revoke', 0, now + 1);
  const repeated = await reviseDirectory(revoked, authority, 'revoke', 0, now + 2);
  assert.ok(isDeepStrictEqual(repeated, revoked), 'Repeated revocation must preserve the signed directory');
  await assert.rejects(reviseDirectory(revoked, { ...authority, adminSeed: encode(seed(99)) }, 'revoke', 0, now + 2), /Admin seed/);
  await assert.rejects(reviseDirectory(revoked, { ...authority, revokerSeed: encode(seed(99)) }, 'revoke', 0, now + 2), /Revocation seed/);
});

test('certificate history has a bound that leaves room for revocation and refresh snapshots', async () => {
  const initial = await fixture;
  const room = await verifyDirectory(initial, masterHash, now);
  const { admin, signer, members } = readRoomManifest(initial.manifest).data;
  const { agentId, instanceId, chain } = room.peers[0];
  const serials = [admin, signer, ...members.map(({ instance }) => instance)]
    .map((certificate) => Buffer.from(certificateMetadata(decode(certificate)).serial).toString('hex')).sort();
  const first = BigInt(`0x${serials.at(-1)}`);
  const history = await Promise.all(Array.from({ length: 78 }, async (_, index) => encode(await signInstance(chain.admin, seed(2), {
    ...certificateMetadata(chain.instance), serial: Buffer.from((first + BigInt(index + 1)).toString(16).padStart(32, '0'), 'hex'),
    publicKey: room.keys[0], agentId, instanceId, kind: 'agent', coHosted: false,
  }))));
  const list = encode(await signRevocations(decode(signer), seed(3), {
    sequence: 79, issuedAt: now, nextUpdate: now + day, deniedInstanceIds: [], revokedSerials: [],
  }));
  const full = resign(initial, (body) => {
    body.version = 79;
    body.list = list;
    body.certificates[0].push(...history);
  });
  assert.doesNotThrow(() => requireDirectoryCertificateCapacity(initial));
  assert.doesNotThrow(() => requireDirectoryCertificateCapacity(initial, 1278));
  assert.throws(() => requireDirectoryCertificateCapacity(initial, 1279), /history is full/);
  assert.doesNotThrow(() => requireDirectoryCertificateCapacity(full));
  assert.equal(directoryMembers(await reviseDirectory(full, authority, 'enroll', undefined, now, sibling(56))).length, 3);
  const upgraded = await reviseDirectory(full, authority, 'renew', 0, now + 1);
  assert.equal(directoryVersion(upgraded), 80);
  assert.doesNotThrow(() => requireDirectoryCertificateCapacity(upgraded, 1199));
  assert.throws(() => requireDirectoryCertificateCapacity(upgraded, 1200), /history is full/);
  const oversized = resign(upgraded, (body) => {
    delete body.checkpoint;
  });
  await assert.rejects(verifyDirectory(oversized, masterHash, now + 1), /history exceeds 80 records/);
});

test('checkpoint compaction retains the verification window and catches up across missed revisions', async () => {
  const initial = await fixture;
  const due = (directory: Directory, elapsed: number) => reviseDirectory(directory, authority, 'renew-due', undefined, now + elapsed * day);
  assert.deepEqual(await due(initial, 25), initial);
  const first = await due(initial, 26);
  assert.equal(directoryVersion(first), 3);
  const second = await due(first, 52);
  const third = await due(second, 78);
  const signerDue = directoryDeadlines(third).signer - 4 * day;
  assert.deepEqual(await reviseDirectory(third, authority, 'renew-due', undefined, signerDue - 1), third);
  const signerOnly = await reviseDirectory(third, authority, 'renew-due', undefined, signerDue);
  assert.equal(directoryVersion(signerOnly), directoryVersion(third) + 1);
  assert.ok(directoryDeadlines(signerOnly).signer > directoryDeadlines(third).signer);
  assert.equal(directoryCertificate(signerOnly, 0), directoryCertificate(third, 0));
  const sentAt = now + 103 * day;
  const senderSnapshot = await reviseDirectory(signerOnly, authority, 'refresh', undefined, sentAt);
  const senderRoom = await verifyDirectory(senderSnapshot, masterHash, sentAt);
  const prekeySeed = seed(50);
  const prekey = await signPrekey(generateKeyPair(XWING_SUITE, prekeySeed).publicKey, 'one-time', sentAt, sentAt + day, seed(5));
  const pair = { room: decode(senderRoom.id), epoch: 1, strict: true, sender: senderRoom.peers[0], recipient: senderRoom.peers[1], prekey };
  const wire = await new Sender(senderRoom.trust, pair, seed(4)).seal('retained across compaction', sentAt, sentAt + 20 * day);
  const fourth = await due(senderSnapshot, 104);
  const expiresAt = certificateMetadata(decode(directoryCertificate(first, 0))).expiresAt;
  const boundary = expiresAt + MAX_HISTORICAL_AGE + 2 * CLOCK_SKEW;
  const refresh = (directory: Directory, at: number) => reviseDirectory(directory, authority, 'refresh', undefined, at);
  const retained = await refresh(fourth, boundary);
  const compacted = await refresh(retained, boundary + 1);
  const checkpoint = JSON.parse(Buffer.from(decode(compacted.body)).toString('utf8')).checkpoint;
  assert.deepEqual(checkpoint.map((entries: unknown[]) => entries.length), [1, 1]);
  const parsed = JSON.parse(Buffer.from(decode(compacted.body)).toString('utf8'));
  assert.equal(parsed.certificates[0][0], directoryCertificate(initial, 0));
  assert.equal(directoryCertificate(compacted, 0), directoryCertificate(fourth, 0));
  assert.ok(!parsed.certificates[0].includes(directoryCertificate(first, 0)));
  const premature = resign(retained, (body) => {
    body.checkpoint = checkpoint;
    for (const history of body.certificates) history.splice(1, 1);
  });
  await assert.rejects(verifyDirectory(premature, masterHash, boundary, fourth), /historical verification window/);
  const version = directoryVersion(premature) + 1;
  const list = encode(await signRevocations(decode(parsed.signer), seed(3), {
    sequence: version, issuedAt: boundary + 1, nextUpdate: boundary + 1 + day, deniedInstanceIds: [], revokedSerials: [],
  }));
  const binding = Buffer.from(JSON.stringify({ adminSignature: premature.signature, version, list }));
  const delegated = { ...resign(premature, (body) => {
    body.refresh = { version: body.version, list: body.list, signature: encode(sign('asm/v1/directory-refresh', binding, seed(3))) };
    body.version = version;
    body.list = list;
  }), signature: premature.signature };
  await assert.rejects(verifyDirectory(delegated, masterHash, boundary + 1, fourth), /historical verification window/);
  const current = await verifyDirectory(compacted, masterHash, boundary + 1 - CLOCK_SKEW, first);
  const historical = await deliveryRoom(compacted, current, wire, boundary + 1 - CLOCK_SKEW);
  assert.equal(await new Receiver(historical.trust, { ...pair, sender: historical.peers[0], recipient: historical.peers[1] },
    prekeySeed).open(wire, boundary + 1 - CLOCK_SKEW), 'retained across compaction');

  const fifth = await due(compacted, 130);
  const sixth = await due(fifth, 156);
  for (const pinned of [initial, first, second, retained, compacted]) await verifyDirectory(sixth, masterHash, now + 156 * day, pinned);
  const changed = resign(sixth, (body) => { body.checkpoint![0][0][0] = encode(new Uint8Array(32)); });
  await assert.rejects(verifyDirectory(changed, masterHash, now + 156 * day, first), /history rollback or conflict/);
  const resurrected = resign(sixth, (body) => {
    body.checkpoint![0].pop();
    body.certificates[0].splice(1, 0, directoryCertificate(second, 0));
  });
  await assert.rejects(verifyDirectory(resurrected, masterHash, now + 156 * day, sixth), /history rollback or conflict/);
  const duplicate = resign(sixth, (body) => {
    body.checkpoint![0][0][1] = encode(certificateMetadata(decode(directoryCertificate(initial, 1))).serial);
  });
  await assert.rejects(verifyDirectory(duplicate, masterHash, now + 156 * day), /serial/);
});

test('automatic renewal stops at expiry while individual administrator recovery remains available', async () => {
  const initial = await fixture;
  const at = certificateMetadata(decode(directoryCertificate(initial, 0))).expiresAt;
  const due = (time: number) => reviseDirectory(initial, authority, 'renew-due', undefined, time);
  assert.notEqual(directoryCertificate(await due(at - 1), 0), directoryCertificate(initial, 0));
  assert.equal(directoryCertificate(await due(at), 0), directoryCertificate(initial, 0));
  assert.notEqual(directoryCertificate(await reviseDirectory(initial, authority, 'renew', 0, at), 0), directoryCertificate(initial, 0));
});

test('automatic renewal reports exhausted admin credentials at the final usable list cutoff', async () => {
  const due = (directory: Directory, at: number) => reviseDirectory(directory, authority, 'renew-due', undefined, at);
  const capped = await due(await fixture, now + 340 * day);
  const cutoff = directoryDeadlines(capped).admin - CLOCK_SKEW;
  assert.deepEqual(await due(capped, cutoff - 1), capped);
  await assert.rejects(due(capped, cutoff), /requires a fresh admin certificate/);
  await assert.rejects(due(capped, cutoff + CLOCK_SKEW), /requires a fresh admin certificate/);
});

test('admin rotation at genesis retains active instances and delayed setup across issuer renewal', async () => {
  const initial = await fixture;
  const original = await verifyDirectory(initial, masterHash, now);
  const prekeySeed = seed(74);
  const prekey = await signPrekey(generateKeyPair(XWING_SUITE, prekeySeed).publicKey, 'one-time', now, now + day, seed(5));
  const pair = { room: decode(original.id), epoch: 1, strict: true, sender: original.peers[0], recipient: original.peers[1], prekey };
  const wire = await new Sender(original.trust, pair, seed(4)).seal('before admin rotation', now, now + day);

  const nextAuthority = await replacement(initial, now);
  const rotated = await reviseDirectory(initial, nextAuthority, 'rotate-admin', undefined, now);
  assert.deepEqual(rotated.manifest, initial.manifest);
  assert.equal(directoryRoom(rotated), original.id);
  assert.equal(directoryAdmin(rotated), nextAuthority.adminCert);
  assert.equal(directoryVersion(rotated), directoryVersion(initial) + 1);
  assert.equal(directoryDeadlines(rotated).signer, directoryDeadlines(initial).signer);
  const sameInstances = await verifyDirectory(rotated, masterHash, now, initial);
  assert.deepEqual(sameInstances.peers.map(({ chain }) => chain), original.peers.map(({ chain }) => chain));
  assert.deepEqual(await eligibleRecipients(sameInstances, 0, now), [1]);
  await assert.rejects(reviseDirectory(rotated, authority, 'renew', 0, now + 1), /Signing seed|Admin seed/);

  const later = now + 27 * day;
  const renewed = await reviseDirectory(rotated, nextAuthority, 'renew-due', undefined, later);
  const current = await verifyDirectory(renewed, masterHash, later, initial);
  for (const { chain } of current.peers) assert.equal(encode(chain.admin), nextAuthority.adminCert);

  const afterClockSkew = now + 2 * CLOCK_SKEW;
  const senderRenewed = await reviseDirectory(rotated, nextAuthority, 'renew', 0, afterClockSkew);
  const bothRenewed = await reviseDirectory(senderRenewed, nextAuthority, 'renew', 1, afterClockSkew);
  const renewedRoom = await verifyDirectory(bothRenewed, masterHash, afterClockSkew);
  const delivered = await deliveryRoom(bothRenewed, renewedRoom, wire, afterClockSkew, 1);
  assert.equal(await new Receiver(delivered.trust, {
    ...pair, sender: delivered.peers[0], recipient: delivered.peers[1],
  }, prekeySeed).open(wire, afterClockSkew), 'before admin rotation');
});

test('expired admin recovery preserves enrollment, quarantine, and every revoked serial', async () => {
  const initial = await fixture;
  const joined = sibling(73);
  const enrolled = await reviseDirectory(initial, authority, 'enroll', undefined, now + 1, joined);
  const denied = await reviseDirectory(enrolled, authority, 'revoke', 1, now + 2);
  const before = await reviseDirectory(denied, authority, 'quarantine', 2, now + 3);
  const old = await verifyDirectory(before, masterHash, now + 3);
  const at = directoryDeadlines(before).admin + 1;
  const nextAuthority = await replacement(before, at);
  const rotated = await reviseDirectory(before, nextAuthority, 'rotate-admin', undefined, at);
  const current = await verifyDirectory(rotated, masterHash, at, before, joined);
  assert.deepEqual(current.trust.revocations!.deniedInstanceIds, old.trust.revocations!.deniedInstanceIds);
  assert.deepEqual(current.trust.revocations!.revokedSerials, old.trust.revocations!.revokedSerials);
  assert.deepEqual(current.quarantined, [joined.grant.instanceId]);
  assert.deepEqual(directoryMembers(rotated), directoryMembers(before));
  assert.ok(directoryDeadlines(rotated).admin > at);
  assert.deepEqual(await reviseDirectory(rotated, nextAuthority, 'renew-due', undefined, at + 1), rotated);
  const original = await reviseDirectory(rotated, nextAuthority, 'renew', 0, at + 1);
  const renewed = await reviseDirectory(original, nextAuthority, 'renew', 2, at + 1);
  const refreshed = await refreshDirectory(renewed, authority.revokerSeed, masterHash, at + 2);
  assert.deepEqual(directoryBaseline(refreshed), renewed);
  assert.ok(directoryDeadlines(refreshed).signer > at);
  const after = await verifyDirectory(refreshed, masterHash, at + 2, before);
  assert.deepEqual(await eligibleRecipients(after, 0, at + 2), [2]);
});

test('rotation rejects foreign, out-of-sequence, reused and retired admin credentials', async () => {
  const initial = await fixture;
  const foreign = await replacement(initial, now + 1, seed(71), seed(8));
  await assert.rejects(reviseDirectory(initial, foreign, 'rotate-admin', undefined, now + 1), /organization/);
  const unrelated = await replacement(initial, now + 1, seed(71), master.privateSeed, encode(new Uint8Array(32)));
  await assert.rejects(reviseDirectory(initial, unrelated, 'rotate-admin', undefined, now + 1), /room or previous admin/);
  const reused = await replacement(initial, now + 1, seed(2));
  await assert.rejects(reviseDirectory(initial, reused, 'rotate-admin', undefined, now + 1), /distinct signing keys/);

  const nextAuthority = await replacement(initial, now + 1);
  const rotated = await reviseDirectory(initial, nextAuthority, 'rotate-admin', undefined, now + 1);
  const wrongPredecessor = await replacement(initial, now + 2, seed(75));
  await assert.rejects(reviseDirectory(rotated, wrongPredecessor, 'rotate-admin', undefined, now + 2), /room or previous admin/);
  const finalAuthority = await replacement(rotated, now + 2, seed(75));
  const final = await reviseDirectory(rotated, finalAuthority, 'rotate-admin', undefined, now + 2);
  await verifyDirectory(final, masterHash, now + 2, initial);
  await assert.rejects(verifyDirectory(rotated, masterHash, now + 2, final), /revision rollback/);
  const altered = resign(final, (body) => { body.admins![0].activatedAt = now; }, seed(75));
  await assert.rejects(verifyDirectory(altered, masterHash, now + 2, rotated), /admin history rollback or conflict/);

  const retired = await reviseDirectory(initial, authority, 'renew', 0, now + 2);
  const current = await reviseDirectory(rotated, nextAuthority, 'renew', 0, now + 2);
  const forged = resign(current, (body) => {
    body.certificates[0][1] = encode(compactInstanceCertificate(decode(directoryCertificate(retired, 0))));
  }, seed(71));
  await assert.rejects(verifyDirectory(forged, masterHash, now + 2, rotated), /issuer/);
});

test('event-driven directories require hosted verification and retain denials across signer rotation', async () => {
  const { data: { admin } } = readRoomManifest((await fixture).manifest);
  const manifest = await issueWithAdmin(decode(admin), seed(2), seed(3), grants, proofs, now, 0, undefined, false, false, true);
  await assert.rejects(verifyRoom(manifest, now), /hosted directory/);
  const initial = await createDirectory(manifest, authority, now);
  await verifyDirectory(initial, masterHash, now + day);
  await assert.rejects(refreshDirectory(initial, authority.revokerSeed, masterHash, now + day), /disabled/);
  const revoked = await reviseDirectory(initial, authority, 'revoke', 1, now + day);
  const renewed = await reviseDirectory(revoked, authority, 'renew', 0, now + 65 * day);
  const deadlines = directoryDeadlines(renewed);
  assert.equal(deadlines.signer, deadlines.list);
  assert.ok(deadlines.signer > directoryDeadlines(initial).signer);
  const room = await verifyDirectory(renewed, masterHash, now + 66 * day, revoked);
  assert.deepEqual(room.trust.revocations!.deniedInstanceIds.map(encode), [grants[1].instanceId]);
  await assert.rejects(verifyDirectory(initial, masterHash, now + day, revoked));
});

test('persistent policy covers new instances, preserves denials and forbids policy changes', async () => {
  const admin = await signAdmin(master.privateSeed, {
    publicKey: generateSigningKeyPair(seed(2)).publicKey, serial: id(76), validFrom: now - CLOCK_SKEW, expiresAt: NO_EXPIRY,
  });
  const manifest = await issueWithAdmin(admin, seed(2), seed(3), grants, proofs, now, 0, undefined, false, false, true);
  const initial = await createDirectory(manifest, authority, now);
  await assert.rejects(verifyRoom(manifest, now), /hosted directory/);
  const extra = await reviseDirectory(initial, authority, 'enroll', undefined, now + 1, sibling(72));
  assert.equal(certificateMetadata(decode(directoryCertificate(extra, 2))).expiresAt, NO_EXPIRY);
  const revoked = await reviseDirectory(extra, authority, 'revoke', 2, now + 2);
  const later = now + 3650 * day;
  const next = await reviseDirectory(revoked, authority, 'quarantine', 1, later);
  const room = await verifyDirectory(next, masterHash, later, revoked);
  assert.deepEqual(await eligibleRecipients(room, 0, later), [1]);
  assert.equal(room.trust.revocations!.revokedSerials[0].expiresAt, NO_EXPIRY);
  await assert.rejects(verifyDirectory(extra, masterHash, later, next), /rollback/);
  await assert.rejects(reviseDirectory(next, await replacement(next, later), 'rotate-admin', undefined, later), /policy|lifetime/);
  const strict = await fixture;
  const key = generateSigningKeyPair(seed(73)).publicKey;
  const serial = await adminRotationSerial(directoryRoom(strict), directoryAdmin(strict), encode(key));
  const badRotation = { ...authority, adminSeed: encode(seed(73)), adminCert: encode(await signAdmin(master.privateSeed,
    { publicKey: key, serial, validFrom: now, expiresAt: NO_EXPIRY })) };
  await assert.rejects(reviseDirectory(strict, badRotation, 'rotate-admin', undefined, now), /policy/);
});
