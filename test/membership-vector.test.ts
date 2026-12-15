import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import vector from '../test-vectors/membership-v1.json' with { type: 'json' };
import { verifyInvite } from '../src/enrollment.ts';
import { requireProof, verifyRoom, type Manifest, type Proof } from '../src/local.ts';
import { membershipId, verifyMembership, verifyRoomInvite } from '../src/membership.ts';

const { now, masterFingerprint, enrollment, originalRoom, project } = vector;
const { id: rootId, ...manifest } = originalRoom;
const { id: projectId, genesis, alternateGenesisSignature, head, change } = project;
const { bodySha256: invitationBodySha256, ...invitation } = project.invitation;
const bodyBytes = ({ body }: Manifest) => Buffer.from(body, 'base64url');
const bodySha256 = (body: string | Buffer) => createHash('sha256').update(body).digest('base64url');
const { members: [{ grant, publicKey }] }: { members: Pick<Proof, 'grant' | 'publicKey'>[] } =
  JSON.parse(bodyBytes(manifest).toString('utf8'));
const invite = { grant, signature: enrollment.grantSignature };
const proof = { grant, publicKey, signature: enrollment.proofSignature };

function alterBody(record: Manifest, patch: object): Manifest {
  const data = JSON.parse(bodyBytes(record).toString('utf8'));
  return { ...record, body: Buffer.from(JSON.stringify({ ...data, ...patch })).toString('base64url') };
}

test('fixed enrollment grant and proof authenticate the original room manifest', async () => {
  assert.equal(createHash('sha256').update(Buffer.from(grant.master, 'base64url')).digest('hex'), masterFingerprint);
  assert.equal(bodySha256(JSON.stringify(grant)), enrollment.grantBodySha256);
  assert.equal(bodySha256(JSON.stringify({ grant, publicKey, kind: 'agent', coHosted: false })), enrollment.proofBodySha256);
  assert.deepEqual(await verifyInvite(invite, masterFingerprint, now), grant);
  assert.deepEqual(requireProof(proof), proof);

  const changedGrant = { ...grant, expiresAt: grant.expiresAt + 1 };
  await assert.rejects(verifyInvite({ ...invite, grant: changedGrant }, masterFingerprint, now), /invitation signature/);
  await assert.rejects(verifyInvite(invite, masterFingerprint, grant.expiresAt), /grant has expired/);
  assert.throws(() => requireProof({ ...proof, grant: changedGrant }), /proof signature/);
  assert.throws(() => requireProof({ ...proof, publicKey: grant.master }), /proof signature/);

  assert.equal(bodySha256(bodyBytes(manifest)), rootId);
  const root = await verifyRoom(manifest, now, proof);
  assert.equal(root.id, rootId);
  await assert.rejects(verifyRoom({ ...manifest, signature: genesis.signature }, now, proof), /manifest signature/);
});

test('fixed project records bind the body-derived ID, membership head, and recipient', async () => {
  const root = await verifyRoom(manifest, now, proof);
  const alternate = { ...genesis, signature: alternateGenesisSignature };
  assert.notEqual(genesis.signature, alternate.signature);
  assert.equal(bodySha256(bodyBytes(genesis)), projectId);
  assert.equal(bodySha256(bodyBytes(change)), head);
  assert.equal(bodySha256(bodyBytes(invitation)), invitationBodySha256);
  for (const first of [genesis, alternate]) {
    assert.equal(await membershipId([first]), projectId);
    const initial = await verifyMembership(root, [first]);
    assert.equal(initial.id, projectId);
    assert.deepEqual(initial.membership, { root: rootId, head: projectId, epoch: 1, members: [0, 1], admins: [0] });
  }
  const room = await verifyMembership(root, [alternate, change], [alternate]);
  assert.equal(room.id, projectId);
  assert.deepEqual(room.membership, { root: rootId, head, epoch: 2, members: [0, 1], admins: [0, 1] });
  await verifyRoomInvite(room, invitation, 1, now);

  const nonce = Buffer.alloc(16, 7).toString('base64url');
  await assert.rejects(verifyMembership(root, [alterBody(genesis, { nonce })]), /membership signature/);
  await assert.rejects(verifyMembership(root, [{ ...genesis, signature: change.signature }]), /membership signature/);
  for (const patch of [{ room: rootId }, { previous: rootId }]) {
    await assert.rejects(verifyMembership(root, [genesis, alterBody(change, patch)]), /signed predecessor/);
  }
  await assert.rejects(verifyRoomInvite(room, alterBody(invitation, { room: rootId }), 1, now), /canonical room invitation/);
  await assert.rejects(verifyRoomInvite(await verifyMembership(root, [genesis]), invitation, 1, now), /membership head/);
  await assert.rejects(verifyRoomInvite(room, invitation, 0, now), /different member/);
  await assert.rejects(verifyRoomInvite(room, invitation, 1, now + 86_400), /validity interval/);
  await assert.rejects(verifyRoomInvite(room, { ...invitation, signature: change.signature }, 1, now), /invitation signature/);
});
