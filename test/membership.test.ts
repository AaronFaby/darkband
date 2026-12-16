import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { certificateMetadata, CLOCK_SKEW, readInstanceCoHosted, signInstance } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, sign } from '../src/crypto/mldsa.ts';
import { parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { Receiver, sealRoom, type Pair } from '../src/crypto/pairwise.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { createDirectory, deliveryRoom, directoryAdmin, eligibleRecipients, reviseDirectory, verifyDirectory } from '../src/directory.ts';
import { invite, verifyInvite } from '../src/enrollment.ts';
import { authenticate, decode, encode, issue, issueWithAdmin, prove, verifyRequest, type Grant } from '../src/local.ts';
import {
  changeRoom, createRoom, createRoomInvite, MAX_MEMBERSHIP_ENTRIES, memberSince, membershipAt, membershipId, membershipSigner,
  verifyLiveAgents, verifyMembership, verifyNewSigners, verifyRoomInvite, type RoomLog,
} from '../src/membership.ts';

const now = 1_780_000_000;
const seed = (n: number) => new Uint8Array(32).fill(n);
const id = (n: number) => new Uint8Array(16).fill(n);
const master = generateSigningKeyPair(seed(1));
const pin = createHash('sha256').update(master.publicKey).digest('hex');
const authority = { adminSeed: encode(seed(2)), revokerSeed: encode(seed(3)) };
const grants = Array.from({ length: 4 }, (_, i) => ({
  master: encode(master.publicKey), relay: 'https://relay.example.com', agentId: encode(id(10 + i)),
  instanceId: encode(id(20 + i)), nonce: encode(id(30 + i)), expiresAt: now + 60,
}));
const proofs = grants.map((grant, i) => prove(grant, seed(i + 4), now));
const fixture = (async () => {
  const manifest = await issue(master.privateSeed, seed(2), seed(3), grants, proofs, now, 3, 'persistent');
  const directory = await createDirectory(manifest, authority, now);
  return { directory, root: await verifyDirectory(directory, pin, now) };
})();

function resigned(entry: RoomLog[number], patch: object, signer: number, raw?: (text: string) => string): RoomLog[number] {
  const text = JSON.stringify({ ...JSON.parse(Buffer.from(entry.body, 'base64url').toString('utf8')), ...patch });
  const bytes = Buffer.from(raw ? raw(text) : text);
  return { body: encode(bytes), signature: encode(sign('asm/v1/membership', bytes, seed(signer + 4))) };
}

test('project membership authenticates ordered roles, pins history, and survives root certificate renewal or denial', async () => {
  const { root, directory } = await fixture;
  const initial = await createRoom(root, 0, [2, 1, 0], seed(4));
  const view = await verifyMembership(root, initial);
  assert.deepEqual(view.membership, { epoch: 1, root: root.id, head: view.id, members: [0, 1, 2], admins: [0] });
  assert.equal(await membershipId(initial), view.id);
  assert.notEqual(view.id, root.id);
  assert.notEqual(await membershipId(await createRoom(root, 0, [0, 1, 2], seed(4))), view.id);
  assert.equal(view.retention, root.retention);
  assert.equal(view.fallbackDays, root.fallbackDays);
  assert.deepEqual(view.peers.map(({ instanceId }) => encode(instanceId)), grants.map(({ instanceId }) => instanceId));
  assert.deepEqual(await eligibleRecipients(view, 0, now), [1, 2]);
  await assert.rejects(eligibleRecipients(view, 3, now), /Invalid room sender/);

  const promoted = await changeRoom(root, initial, 0, 'promote', 1, seed(4));
  const added = await changeRoom(root, promoted, 1, 'add', 3, seed(5));
  const demoted = await changeRoom(root, added, 1, 'demote', 0, seed(5));
  const removed = await changeRoom(root, demoted, 1, 'remove', 0, seed(5));
  const latest = await verifyMembership(root, removed, initial);
  assert.equal(latest.id, view.id);
  assert.equal(membershipSigner(removed), 1);
  assert.equal(latest.membership!.epoch, 5);
  assert.deepEqual(latest.membership!.members, [1, 2, 3]);
  assert.deepEqual(latest.membership!.admins, [1]);
  assert.deepEqual(membershipAt(latest, 2)!.admins, [0, 1]);
  assert.equal(membershipAt(latest, 6), undefined);
  assert.equal(memberSince(latest, 3), 3);
  assert.equal(memberSince(latest, 0), undefined);
  assert.deepEqual(await eligibleRecipients(latest, 1, now), [2, 3]);
  const path = `/v1/${latest.id}/pull`;
  const former = await authenticate(path, '{}', grants[0].instanceId, seed(4), now);
  await assert.rejects(verifyRequest(path, '{}', former, latest, now), /outside the room/);

  const renewed = await reviseDirectory(directory, authority, 'renew', 1, now + 1);
  const revoked = await reviseDirectory(renewed, authority, 'revoke', 0, now + 2);
  const current = await verifyDirectory(revoked, pin, now + 2, directory);
  assert.deepEqual((await verifyMembership(current, removed, promoted)).membership, latest.membership);
  await verifyNewSigners(root, removed, 0, now);
  await verifyNewSigners(current, removed, promoted.length, now + 2);
  await assert.rejects(verifyNewSigners(current, removed, initial.length, now + 2), /Revoked/);
  await assert.rejects(verifyNewSigners(current, removed, removed.length + 1, now + 2), /Pinned room membership/);
});

test('project membership rejects invalid actors, transitions, canonical encodings and pinned forks', async () => {
  const { root } = await fixture;
  const initial = await createRoom(root, 0, [0, 1, 2], seed(4));
  const updated = await changeRoom(root, initial, 0, 'remove', 2, seed(4));
  const fork = await changeRoom(root, initial, 0, 'add', 3, seed(4));
  await assert.rejects(verifyMembership(root, initial, updated), /rollback/);
  await assert.rejects(verifyMembership(root, fork, updated), /Conflicting/);
  await assert.rejects(verifyMembership(root, Array(MAX_MEMBERSHIP_ENTRIES + 1).fill(initial[0])), /log length/);
  await assert.rejects(verifyMembership(root, [initial[0], resigned(updated[1], { signer: 1 }, 1)]), /current room admin/);
  await assert.rejects(verifyMembership(root, [initial[0], resigned(updated[1], { previous: root.id }, 0)]), /signed predecessor/);
  await assert.rejects(verifyMembership(root, [initial[0], resigned(updated[1], { room: root.id }, 0)]), /signed predecessor/);
  await assert.rejects(verifyMembership(root, [initial[0], resigned(updated[1], { epoch: 3 }, 0)]), /signed predecessor/);
  await assert.rejects(verifyMembership(root, [initial[0], resigned(updated[1], { target: 4 }, 0)]), /member index/);
  await assert.rejects(verifyMembership(root, [initial[0], resigned(updated[1], {}, 1)]), /membership signature/);
  await assert.rejects(verifyMembership(root, [resigned(initial[0], { members: [1, 0, 2] }, 0)]), /Noncanonical/);
  await assert.rejects(verifyMembership(root, [resigned(initial[0], {}, 0, (raw) => `{"epoch":1,${raw.slice(1)}`)]), /Noncanonical/);
  await assert.rejects(verifyMembership(root, [resigned(initial[0], { policy: 'different' }, 0)]), /record fields/);
  await assert.rejects(createRoom(root, 0, [1, 2], seed(4)), /creator/);
  await assert.rejects(createRoom(root, 0, [0, 1, 1], seed(4)), /Duplicate/);
  await assert.rejects(createRoom(root, 0, [0, 1], seed(5)), /Signing seed/);
  await assert.rejects(changeRoom(root, updated, 0, 'remove', 1, seed(4)), /two members/);
  await assert.rejects(changeRoom(root, updated, 0, 'demote', 0, seed(4)), /one admin/);
});

test('room invitations pin the exact project head and require authorized live endpoints', async () => {
  const { root, directory } = await fixture;
  const initial = await createRoom(root, 0, [0, 1, 2], seed(4));
  const room = await verifyMembership(root, initial);
  const invitation = await createRoomInvite(room, 0, 1, now, seed(4));
  const body = JSON.parse(Buffer.from(invitation.body, 'base64url').toString('utf8'));
  assert.deepEqual(body, {
    root: root.id, creator: 0, room: room.id, head: room.id, epoch: 1, inviter: 0, recipient: 1, iat: now, exp: now + 86400,
  });
  await verifyRoomInvite(room, invitation, 1, now);
  await verifyRoomInvite(room, invitation, 1, now - CLOCK_SKEW);
  await assert.rejects(verifyRoomInvite(room, invitation, 1, now - CLOCK_SKEW - 1), /validity interval/);
  const lastSecond = now + 86400 - 1;
  const refreshed = await reviseDirectory(directory, authority, 'refresh', undefined, lastSecond);
  const refreshedRoom = await verifyMembership(await verifyDirectory(refreshed, pin, lastSecond, directory), initial);
  await verifyRoomInvite(refreshedRoom, invitation, 1, lastSecond);
  await assert.rejects(verifyRoomInvite(refreshedRoom, invitation, 1, lastSecond + 1), /validity interval/);
  await assert.rejects(verifyRoomInvite(room, invitation, 2, now), /different member/);
  await assert.rejects(verifyRoomInvite(room, { ...invitation, signature: initial[0].signature }, 1, now), /invitation signature/);
  await assert.rejects(createRoomInvite(room, 1, 2, now, seed(5)), /current room admin/);
  await assert.rejects(createRoomInvite(room, 0, 3, now, seed(4)), /current room member/);
  await assert.rejects(createRoomInvite(room, 0, 1, now, seed(6)), /Signing seed/);
  await assert.rejects(createRoomInvite({ ...room }, 0, 1, now, seed(4)), /verified project room/);
  const other = await verifyMembership(root, await createRoom(root, 0, [0, 1, 2], seed(4)));
  await assert.rejects(verifyRoomInvite(other, invitation, 1, now), /current membership head/);
  for (const patch of [{ root: room.id }, { creator: 1 }, { room: root.id }, { exp: now + 86401 }]) {
    const altered = Buffer.from(JSON.stringify({ ...body, ...patch }));
    const signed = { body: encode(altered), signature: encode(sign('asm/v1/room-invite', altered, seed(4))) };
    await assert.rejects(verifyRoomInvite(room, signed, 1, now), /canonical room invitation/);
  }

  const later = await changeRoom(root, initial, 0, 'promote', 1, seed(4));
  const updated = await verifyMembership(root, later, initial);
  await assert.rejects(verifyRoomInvite(updated, invitation, 1, now), /current membership head/);
  const fresh = await createRoomInvite(updated, 1, 0, now, seed(5));
  await verifyRoomInvite(updated, fresh, 0, now);
  const denied = await reviseDirectory(directory, authority, 'revoke', 0, now + 1);
  const current = await verifyDirectory(denied, pin, now + 1, directory);
  await assert.rejects(verifyRoomInvite(await verifyMembership(current, initial), invitation, 1, now + 1), /Revoked/);
  const revokedRoom = await verifyMembership(current, later);
  await assert.rejects(verifyRoomInvite(revokedRoom, fresh, 0, now + 1), /Revoked/);
  await assert.rejects(createRoomInvite(revokedRoom, 1, 0, now + 1, seed(5)), /Revoked/);
});

test('fan-out authenticates the signed epoch and delivers historical wires only to continuously enrolled recipients', async () => {
  const { root, directory } = await fixture;
  const initial = await createRoom(root, 0, [0, 1, 2], seed(4));
  const genesis = await verifyMembership(root, initial);
  const removedRecipient = await changeRoom(root, initial, 0, 'remove', 2, seed(4));
  const rejoined = await changeRoom(root, removedRecipient, 0, 'add', 2, seed(4));
  const promoted = await changeRoom(root, rejoined, 0, 'promote', 1, seed(4));
  const removedSender = await changeRoom(root, promoted, 1, 'remove', 0, seed(5));
  const latest = await verifyMembership(root, removedSender, initial);
  assert.equal(memberSince(latest, 1), 1);
  assert.equal(memberSince(latest, 2), 3);

  async function targets(epoch: number, keyOffset: number) {
    return Promise.all([1, 2].map(async (recipient) => {
      const { publicKey, secretKey } = generateKeyPair(XWING_SUITE, seed(keyOffset + recipient));
      const prekey = await signPrekey(publicKey, 'one-time', now, now + 300, seed(recipient + 4));
      const pair: Pair = { room: decode(genesis.id), epoch, sender: root.peers[0], recipient: root.peers[recipient], prekey, strict: root.strict };
      return { pair, secretKey };
    }));
  }
  const original = await targets(1, 50);
  const wire = await sealRoom(root.trust, original.map(({ pair }) => pair), seed(4), 'old epoch', now, now + 120, id(80));
  const verified = await deliveryRoom(directory, latest, wire, now, 1);
  const { pair, secretKey } = original[0];
  assert.equal(await new Receiver(verified.trust, { ...pair, sender: verified.peers[0], recipient: verified.peers[1] }, secretKey)
    .open(wire, now), 'old epoch');
  await assert.rejects(deliveryRoom(directory, latest, wire, now, 2), /does not match the room peers/);

  const next = await targets(3, 60);
  const [first, second] = next.map(({ pair }) => pair);
  await assert.rejects(sealRoom(root.trust, [first, { ...second, epoch: 2 }], seed(4), 'mixed', now, now + 120, id(81)), /room epoch/);
  const later = await sealRoom(root.trust, [first, second], seed(4), 'new epoch', now, now + 120, id(82));
  assert.deepEqual(parseEnvelopes(later).map(({ epoch }) => epoch), [3, 3]);
  await assert.rejects(deliveryRoom(directory, genesis, later, now, 2), /does not match the room peers/);
  await assert.rejects(deliveryRoom(directory, { ...latest }, later, now, 2), /verified directory snapshot/);
  assert.equal((await deliveryRoom(directory, latest, later, now, 2)).membership!.epoch, 5);
});

test('siblings inherit the agent roster and roles while signing as their individual instances', async () => {
  const { root, directory } = await fixture;
  const initial = await createRoom(root, 0, [0, 1, 2], seed(4));
  const append = (parent: typeof directory, agent: number, index: number) => reviseDirectory(parent, authority, 'enroll',
    undefined, now + 1, prove({ ...grants[agent], instanceId: encode(id(20 + index)), nonce: encode(id(30 + index)) },
      seed(index + 4), now + 1));
  const appended = await append(await append(directory, 0, 4), 1, 5);
  const expanded = await verifyDirectory(appended, pin, now + 1, directory);
  const room = await verifyMembership(expanded, initial);
  assert.deepEqual(room.membership, { root: root.id, epoch: 1, head: room.id, members: [0, 1, 2, 4, 5], admins: [0, 4] });
  assert.equal(room.id, await membershipId(initial));
  assert.deepEqual(await eligibleRecipients(room, 0, now + 1), [1, 2, 4, 5]);
  await assert.rejects(createRoom(expanded, 0, [0, 4], seed(4)), /Duplicate/);

  const siblingInvite = await createRoomInvite(room, 1, 5, now + 1, seed(5));
  await verifyRoomInvite(room, siblingInvite, 5, now + 1);
  await assert.rejects(verifyRoomInvite(room, siblingInvite, 1, now + 1), /different member/);
  await assert.rejects(createRoomInvite(room, 1, 1, now + 1, seed(5)), /current room admin/);
  await assert.rejects(createRoomInvite(room, 1, 4, now + 1, seed(5)), /current room admin/);
  await verifyRoomInvite(room, await createRoomInvite(room, 0, 0, now + 1, seed(4)), 0, now + 1);

  const bySibling = await verifyMembership(expanded, await createRoom(expanded, 4, [0, 1], seed(8)));
  const bySiblingInvite = await createRoomInvite(bySibling, 4, 5, now + 1, seed(8));
  const { creator } = JSON.parse(Buffer.from(bySiblingInvite.body, 'base64url').toString('utf8'));
  assert.equal(creator, 4);
  await verifyRoomInvite(bySibling, bySiblingInvite, 5, now + 1);

  const revokedOriginal = await reviseDirectory(await reviseDirectory(appended, authority, 'revoke', 0, now + 2),
    authority, 'revoke', 1, now + 2);
  const current = await verifyDirectory(revokedOriginal, pin, now + 2, appended);
  await assert.rejects(verifyRoomInvite(await verifyMembership(current, initial), siblingInvite, 5, now + 2), /Revoked/);
  await verifyLiveAgents(current, [0, 1], now + 2);
  const promoted = await changeRoom(current, initial, 4, 'promote', 5, seed(8));
  assert.equal(membershipSigner(promoted), 4);
  const latest = await verifyMembership(current, promoted, initial);
  assert.deepEqual(latest.membership!.admins, [0, 1, 4, 5]);
  assert.deepEqual(membershipAt(latest, 1)!.admins, [0, 4]);
  await assert.rejects(verifyMembership(current, [initial[0], resigned(promoted[1], { target: 5 }, 4)]), /original agent index/);
  const removed = await changeRoom(current, promoted, 5, 'remove', 4, seed(9));
  const final = await verifyMembership(current, removed, promoted);
  assert.deepEqual(final.membership!.members, [1, 2, 5]);
  assert.deepEqual(final.membership!.admins, [1, 5]);
  assert.equal(memberSince(final, 4), undefined);
});

test('projects record a dynamically registered agent at its original directory index', async () => {
  const { root, directory } = await fixture;
  const initial = await createRoom(root, 0, [0, 1], seed(4));
  const enroll = (parent: typeof directory, index: number, agentId: string, name?: string) => reviseDirectory(parent, authority,
    'enroll', undefined, now + 1, prove({ ...grants[0], agentId, instanceId: encode(id(20 + index)), nonce: encode(id(30 + index)),
      ...(name === undefined ? {} : { name }) }, seed(index + 4), now + 1));
  const legacySibling = await enroll(directory, 4, grants[0].agentId);
  const dynamicId = encode(id(90));
  const registered = await enroll(legacySibling, 5, dynamicId, 'qa');
  const appended = await enroll(registered, 6, dynamicId);
  const expanded = await verifyDirectory(appended, pin, now + 1, directory);
  const joined = await changeRoom(expanded, initial, 0, 'add', 6, seed(4));
  const { target } = JSON.parse(Buffer.from(joined[1].body, 'base64url').toString('utf8'));
  assert.equal(target, 5);
  const room = await verifyMembership(expanded, joined, initial);
  assert.deepEqual(membershipAt(room, 1)!.members, [0, 1, 4]);
  assert.deepEqual(room.membership!.members, [0, 1, 4, 5, 6]);
  assert.equal(memberSince(room, 6), 2);

  const retired = await reviseDirectory(appended, authority, 'revoke-agent', 6, now + 2);
  const current = await verifyDirectory(retired, pin, now + 2, appended);
  const project = await verifyMembership(current, joined);
  assert.deepEqual(project.membership, room.membership);
  assert.deepEqual(await eligibleRecipients(project, 0, now + 2), [1, 4]);
  await assert.rejects(verifyLiveAgents(current, [5], now + 2), /Revoked/);
});

test('human participants and signers require a separately signed project opt-in', async () => {
  const legacy = await fixture;
  await assert.rejects(createRoom(legacy.root, 0, [0, 1], seed(4), false, true), /human participation policy/);
  const adminCert = directoryAdmin(legacy.directory);
  const manifest = await issueWithAdmin(decode(adminCert), seed(2), seed(3), grants, proofs, now, 0, undefined, false, true);
  const genesis = await createDirectory(manifest, authority, now);
  const human = { ...grants[0], agentId: encode(id(70)), instanceId: encode(id(71)), nonce: encode(id(72)), name: 'alice', kind: 'human' } as const;
  const joined = await reviseDirectory(genesis, authority, 'enroll', undefined, now, prove(human, seed(8), now));
  const root = await verifyDirectory(joined, pin, now, genesis);
  const agentLog = await createRoom(root, 0, [0, 1], seed(4));
  const agentOnly = await verifyMembership(root, agentLog);
  await assert.rejects(verifyMembership(root, [resigned(agentLog[0], { allowHumans: false }, 0)]), /human participation policy/);
  const altered = { ...agentLog[0], body: resigned(agentLog[0], { allowHumans: true }, 0).body };
  await assert.rejects(verifyMembership(root, [altered]), /membership signature/);
  await assert.rejects(verifyLiveAgents(agentOnly, [4], now), /does not permit human participants/);
  await assert.rejects(verifyLiveAgents(agentOnly, [4], now, false, true), /does not permit human participants/);
  await assert.rejects(changeRoom(root, agentLog, 0, 'add', 4, seed(4)), /does not permit human participants/);
  await assert.rejects(createRoom(root, 4, [0, 4], seed(8)), /does not permit human participants/);

  const permissive = await createRoom(root, 0, [0, 1], seed(4), false, true);
  const additions = await changeRoom(root, permissive, 0, 'add', 4, seed(4));
  const forbiddenAdd = resigned(additions[1], { room: agentOnly.id, previous: agentOnly.id }, 0);
  await assert.rejects(verifyMembership(root, [...agentLog, forbiddenAdd]), /does not permit human participants/);
  const promoted = await changeRoom(root, additions, 0, 'promote', 4, seed(4));
  const changed = await changeRoom(root, promoted, 4, 'add', 2, seed(8));
  const mixed = await verifyMembership(root, changed, permissive);
  assert.deepEqual(mixed.membership?.admins, [0, 4]);
  assert.deepEqual(await eligibleRecipients(mixed, 4, now), [0, 1, 2]);
  assert.equal((await verifyLiveAgents(mixed, [4], now))[0].kind, 'human');
  const invitation = await createRoomInvite(mixed, 4, 1, now, seed(8));
  await verifyRoomInvite(mixed, invitation, 1, now);
  for (const room of [root, agentOnly, mixed]) {
    const path = `/v1/${room.id}/pull`;
    const auth = await authenticate(path, '{}', human.instanceId, seed(8), now);
    if (room.allowHumans) assert.equal(await verifyRequest(path, '{}', auth, room, now), 4);
    else await assert.rejects(verifyRequest(path, '{}', auth, room, now), /outside the room/);
  }
});

test('co-hosting is an explicit signed policy and independent projects admit only independent siblings', async () => {
  const legacy = await fixture;
  await assert.rejects(createRoom(legacy.root, 0, [0, 1], seed(4), true), /co-hosting policy/);
  const adminCert = directoryAdmin(legacy.directory);
  const manifest = await issueWithAdmin(decode(adminCert), seed(2), seed(3), grants, proofs, now, 0, undefined, true);
  const genesis = await createDirectory(manifest, authority, now);
  const root = await verifyDirectory(genesis, pin, now);
  assert.equal(root.allowCoHosted, true);
  const independent = await createRoom(root, 0, [0, 1], seed(4));
  await assert.rejects(verifyMembership(root, [resigned(independent[0], { allowCoHosted: false }, 0)]), /co-hosting policy/);
  const altered = { ...independent[0], body: resigned(independent[0], { allowCoHosted: true }, 0).body };
  await assert.rejects(verifyMembership(root, [altered]), /membership signature/);

  const at = now + 1;
  const grant = (index: number, fields: Partial<Grant>): Grant => ({
    ...grants[0], instanceId: encode(id(20 + index)), nonce: encode(id(30 + index)), ...fields,
  });
  const sibling = grant(4, { coHosted: true });
  assert.throws(() => invite(sibling, master.privateSeed), /delegated admin/);
  assert.deepEqual(await verifyInvite(invite(sibling, seed(2), adminCert), pin, at), sibling);
  await assert.rejects(reviseDirectory(legacy.directory, authority, 'enroll', undefined, at, prove(sibling, seed(8), at)),
    /does not permit co-hosted/);
  const first = await reviseDirectory(genesis, authority, 'enroll', undefined, at, prove(sibling, seed(8), at));
  const runner = grant(5, { agentId: encode(id(90)), name: 'runner', coHosted: true });
  const registered = await reviseDirectory(first, authority, 'enroll', undefined, at, prove(runner, seed(9), at));
  const enrolled = await verifyDirectory(registered, pin, at, genesis);
  await assert.rejects(verifyLiveAgents(enrolled, [5], at, false), /independently hosted instance/);
  await assert.rejects(changeRoom(enrolled, independent, 0, 'add', 5, seed(4)), /independently hosted instance/);
  await assert.rejects(createRoom(enrolled, 4, [0, 1], seed(8)), /signer must be independently hosted/);

  const permissive = await createRoom(enrolled, 4, [0, 5], seed(8), true);
  const shared = await verifyMembership(enrolled, permissive);
  assert.equal(shared.allowCoHosted, true);
  assert.deepEqual(await eligibleRecipients(shared, 4, at), [0, 5]);
  const invitation = await createRoomInvite(shared, 4, 5, at, seed(8));
  await verifyRoomInvite(shared, invitation, 5, at);
  const independentView = await verifyMembership(enrolled, independent);
  assert.equal(independentView.allowCoHosted, false);
  assert.equal(memberSince(independentView, 4), undefined);
  await assert.rejects(createRoomInvite(independentView, 0, 4, at, seed(4)), /current room member/);
  for (const view of [enrolled, shared, independentView]) {
    const path = `/v1/${view.id}/pull`;
    const auth = await authenticate(path, '{}', sibling.instanceId, seed(8), at);
    if (view.allowCoHosted) assert.equal(await verifyRequest(path, '{}', auth, view, at), 4);
    else await assert.rejects(verifyRequest(path, '{}', auth, view, at), /outside the room/);
  }

  const siblingProof = prove(grant(6, { agentId: runner.agentId }), seed(10), at);
  const mixed = await reviseDirectory(registered, authority, 'enroll', undefined, at, siblingProof);
  const renewed = await reviseDirectory(mixed, authority, 'renew', 5, at + 1);
  const current = await verifyDirectory(renewed, pin, at + 1, registered);
  assert.equal(readInstanceCoHosted(current.peers[5].chain.instance), true);
  assert.equal(readInstanceCoHosted(current.peers[6].chain.instance), false);
  const { chain, agentId, instanceId } = current.peers[5];
  const relabeled = await signInstance(chain.admin, seed(2), {
    ...certificateMetadata(chain.instance), publicKey: current.keys[5], agentId, instanceId, kind: 'agent', coHosted: false,
  });
  const alteredDirectory = JSON.parse(Buffer.from(renewed.body, 'base64url').toString('utf8'));
  alteredDirectory.certificates[5][1] = encode(relabeled);
  const alteredBytes = Buffer.from(JSON.stringify(alteredDirectory));
  await assert.rejects(verifyDirectory({
    ...renewed, body: encode(alteredBytes), signature: encode(sign('asm/v1/directory', alteredBytes, seed(2))),
  }, pin, at + 1, mixed), /renewal changed the certified instance identity/);
  await verifyLiveAgents(current, [5], at + 1, false);
  const added = await changeRoom(current, independent, 0, 'add', 5, seed(4));
  const promoted = await changeRoom(current, added, 0, 'promote', 5, seed(4));
  const view = await verifyMembership(current, promoted, independent);
  assert.deepEqual(view.membership?.members, [0, 1, 6]);
  assert.deepEqual(view.membership?.admins, [0, 6]);
  const removed = await changeRoom(current, promoted, 6, 'remove', 1, seed(10));
  await assert.rejects(verifyMembership(current, [...promoted, resigned(removed[3], { signer: 5 }, 5)], promoted),
    /signer must be independently hosted/);
});
