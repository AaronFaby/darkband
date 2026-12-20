import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { CertificateValidityError, NO_EXPIRY, RevokedCertificateError, signAdmin, signInstance, signRevocations, signRevocationSigner, Trust } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_SIGNATURE_BYTES, sign } from '../src/crypto/mldsa.ts';

const start = 1_700_000_000;
const now = start + 1000;
const day = 86400;
const id = (number: number) => new Uint8Array(16).fill(number);
const seed = (number: number) => new Uint8Array(32).fill(number);
const [master, admin, instance, signer] = [1, 2, 3, 4].map(number => generateSigningKeyPair(seed(number)));
const agentId = id(24);
const instanceId = id(25);
const adminFields = { publicKey: admin.publicKey, serial: id(17), validFrom: start, expiresAt: start + 100 * day };
const instanceFields = {
  publicKey: instance.publicKey, serial: id(18), validFrom: start, expiresAt: start + 30 * day,
  agentId, instanceId, kind: 'agent', coHosted: true,
} as const;
const signerFields = { publicKey: signer.publicKey, serial: id(19), validFrom: start, expiresAt: start + 90 * day };
const snapshotFields = {
  sequence: 42, issuedAt: now, nextUpdate: now + 3600,
  deniedInstanceIds: [id(45), id(43)], revokedSerials: [{ serial: id(99), expiresAt: now + 10 }],
};

const fixture = (async () => {
  const adminCert = await signAdmin(master.privateSeed, adminFields);
  const instanceCert = await signInstance(adminCert, admin.privateSeed, instanceFields);
  const signerCert = await signRevocationSigner(adminCert, admin.privateSeed, signerFields);
  const list = await signRevocations(signerCert, signer.privateSeed, snapshotFields);
  return { chain: { admin: adminCert, instance: instanceCert }, signerCert, list };
})();

test('identity records have canonical signing bytes and bind the certified principal', async () => {
  const { chain, signerCert, list } = await fixture;
  const records = [
    [chain.admin, 2068, 'c2e5f7bd0abc979f727818fe3c0d0e3ccc1d090b576b60412c555e0e9c9855d9'],
    [chain.instance, 2068, 'df827dc39e1ddbe02559e4958121e37b00b7ebf1ee93b65014bc186f4c6a4434'],
    [signerCert, 2068, 'b63f0e97b46b73b46d32e85eb2ca47f1dcd508e944ad62392774e4d34743a2c8'],
    [list, 137, '4f6a88ee624373c2c376ba455c1b5aa91b5736883fd1e0082f49fdeb637c9d70'],
  ] as const;
  for (const [record, length, hash] of records) {
    assert.equal(record.length, length + ML_DSA_SIGNATURE_BYTES);
    assert.equal(createHash('sha256').update(record.subarray(0, length)).digest('hex'), hash);
  }
  const trust = new Trust(master.publicKey);
  await assert.rejects(trust.verify(chain, agentId, instanceId, now), /No current revocation list/);
  await trust.update(chain.admin, signerCert, list, now);
  const verified = await trust.verify(chain, agentId, instanceId, now);
  assert.deepEqual(verified, {
    publicKey: instance.publicKey, certHash: new Uint8Array(createHash('sha256').update(chain.instance).digest()),
    kind: 'agent', coHosted: true, validFrom: start, expiresAt: instanceFields.expiresAt,
  });
  await assert.rejects(trust.verify(chain, id(0), instanceId, now), /expected identity/);
  await assert.rejects(trust.verify(chain, agentId, id(0), now), /expected identity/);
  const human = await signInstance(chain.admin, admin.privateSeed, { ...instanceFields, kind: 'human', coHosted: false });
  assert.equal((await trust.verify({ ...chain, instance: human }, agentId, instanceId, now)).kind, 'human');
  verified.publicKey.fill(0);
  assert.deepEqual((await trust.verify(chain, agentId, instanceId, now)).publicKey, instance.publicKey);
});

test('chain verification rejects role, issuer, organization, lifetime and signature substitutions', async () => {
  const { chain, signerCert, list } = await fixture;
  const trust = new Trust(master.publicKey);
  await trust.update(chain.admin, signerCert, list, now);
  const otherOrg = new Trust(generateSigningKeyPair(seed(10)).publicKey);
  await assert.rejects(otherOrg.update(chain.admin, signerCert, list, now), /organization/);
  await assert.rejects(trust.update(chain.admin, chain.instance, list, now), /role/);
  await assert.rejects(trust.verify({ ...chain, instance: signerCert }, agentId, instanceId, now), /role/);
  const sameKeyDifferentIssuer = await signAdmin(master.privateSeed, { ...adminFields, serial: id(33) });
  await assert.rejects(trust.verify({ ...chain, admin: sameKeyDifferentIssuer }, agentId, instanceId, now), /issuer/);
  await assert.rejects(signInstance(chain.admin, signer.privateSeed, instanceFields), /does not match issuer/);
  await assert.rejects(signAdmin(undefined as unknown as Uint8Array, adminFields), /Master seed/);
  await assert.rejects(signInstance(chain.admin, admin.privateSeed, { ...instanceFields, expiresAt: start + 30 * day + 1 }), /interval/);
  await assert.rejects(signRevocationSigner(chain.admin, admin.privateSeed, { ...signerFields, expiresAt: start + 90 * day + 1 }), /interval/);

  const shortAdmin = await signAdmin(master.privateSeed, { ...adminFields, expiresAt: now + day });
  await assert.rejects(signInstance(shortAdmin, admin.privateSeed, instanceFields), /lifetime/);
  await assert.rejects(signRevocationSigner(shortAdmin, admin.privateSeed, signerFields), /lifetime/);
  await assert.rejects(trust.verify(chain, agentId, instanceId, start + 30 * day), /validity interval/);
  const altered = chain.instance.slice();
  altered[115] ^= 1;
  await assert.rejects(trust.verify({ ...chain, instance: altered }, agentId, instanceId, now), /Invalid identity signature/);
  await assert.rejects(trust.verify({ ...chain, instance: altered.subarray(1) }, agentId, instanceId, now), /Instance certificate/);
});

test('revocation freshness and canonical encoding are checked before installation', async () => {
  const { chain, signerCert, list } = await fixture;
  const trust = new Trust(master.publicKey);
  await assert.rejects(trust.update(chain.admin, signerCert, list, now - 301), /not current/);
  await trust.update(chain.admin, signerCert, list, now - 300);
  await trust.verify(chain, agentId, instanceId, now + 3299);
  await assert.rejects(trust.verify(chain, agentId, instanceId, now + 3300), /not current/);
  await assert.rejects(signRevocations(signerCert, signer.privateSeed, { ...snapshotFields, nextUpdate: now + day + 1 }), /interval/);
  await assert.rejects(signRevocations(signerCert, signer.privateSeed, { ...snapshotFields, sequence: 2 ** 53 }), /safe integer/);
  await assert.rejects(signRevocations(signerCert, signer.privateSeed, {
    ...snapshotFields, issuedAt: signerFields.expiresAt - 100, nextUpdate: signerFields.expiresAt + 1,
  }), /signer interval/);

  const wrongContext = list.slice();
  wrongContext.set(sign('asm/v1/cert', wrongContext.subarray(0, 137), signer.privateSeed), 137);
  await assert.rejects(trust.update(chain.admin, signerCert, wrongContext, now), /signature/);
  const repeated = list.slice();
  repeated.copyWithin(97, 81, 97);
  repeated.set(sign('asm/v1/revocation', repeated.subarray(0, 137), signer.privateSeed), 137);
  await assert.rejects(trust.update(chain.admin, signerCert, repeated, now), /repeated/);
  await assert.rejects(trust.update(chain.admin, signerCert, list.subarray(0, -1), now), /length/);
  await trust.verify(chain, agentId, instanceId, now);
});

test('revision changes preserve permanent denials and recent serials across signer rotation', async () => {
  const { chain, signerCert, list } = await fixture;
  const trust = new Trust(master.publicKey);
  await trust.update(chain.admin, signerCert, list, now);
  await trust.update(chain.admin, signerCert, list, now);
  const makeList = (overrides: Partial<typeof snapshotFields>) => signRevocations(signerCert, signer.privateSeed, {
    ...snapshotFields, ...overrides,
  });
  await assert.rejects(trust.update(chain.admin, signerCert, await makeList({ sequence: 41 }), now), /rollback/);
  await assert.rejects(trust.update(chain.admin, signerCert, await makeList({ nextUpdate: now + 3500 }), now), /conflict/);
  await assert.rejects(trust.update(chain.admin, signerCert, await makeList({ sequence: 43, deniedInstanceIds: [] }), now), /denied instance/);
  const dropSerial = await makeList({ sequence: 43, revokedSerials: [] });
  await assert.rejects(trust.update(chain.admin, signerCert, dropSerial, now + 309), /revoked serial/);
  const changeExpiry = await makeList({ sequence: 43, revokedSerials: [{ serial: id(99), expiresAt: now + 11 }] });
  await assert.rejects(trust.update(chain.admin, signerCert, changeExpiry, now), /revoked serial/);
  await trust.update(chain.admin, signerCert, await makeList({ sequence: 43 }), now + 310);

  const newAdmin = await signAdmin(master.privateSeed, { ...adminFields, serial: id(20) });
  const newSigner = generateSigningKeyPair(seed(9));
  const newSignerCert = await signRevocationSigner(newAdmin, admin.privateSeed, {
    ...signerFields, serial: id(21), publicKey: newSigner.publicKey,
  });
  const rotated = await signRevocations(newSignerCert, newSigner.privateSeed, {
    ...snapshotFields, sequence: 44, revokedSerials: [...snapshotFields.revokedSerials, adminFields, signerFields],
  });
  await trust.update(newAdmin, newSignerCert, rotated, now + 310);
  await assert.rejects(trust.verify(chain, agentId, instanceId, now + 310), /Revoked/);
  const retiredIssuerRenewal = await signInstance(chain.admin, admin.privateSeed, {
    ...instanceFields, serial: id(22), validFrom: now + 310,
  });
  await assert.rejects(trust.verify({ ...chain, instance: retiredIssuerRenewal }, agentId, instanceId, now + 310), /Revoked/);
  const revokedPublisher = await makeList({ sequence: 45, revokedSerials: [adminFields, signerFields] });
  await assert.rejects(trust.update(chain.admin, signerCert, revokedPublisher, now + 310), /Revoked list signer chain/);
  await assert.rejects(trust.update(chain.admin, signerCert, dropSerial, now + 310), /rollback/);
});

test('historical verification retains serial denials through the lookback window and clock skew', async () => {
  const { chain, signerCert } = await fixture;
  const trust = new Trust(master.publicKey);
  const expiresAt = start + day;
  const signedAt = expiresAt - 1;
  const fields = { ...instanceFields, serial: id(56), expiresAt };
  const revoked = { ...chain, instance: await signInstance(chain.admin, admin.privateSeed, fields) };
  const makeList = (sequence: number, issuedAt: number, revokedSerials: { serial: Uint8Array; expiresAt: number }[]) =>
    signRevocations(signerCert, signer.privateSeed, {
      sequence, issuedAt, nextUpdate: issuedAt + 3600, deniedInstanceIds: [], revokedSerials,
    });

  await trust.update(chain.admin, signerCert, await makeList(42, now, [fields]), now);
  const oldPruneTime = expiresAt + 600;
  await assert.rejects(trust.update(chain.admin, signerCert, await makeList(43, oldPruneTime, []), oldPruneTime), /revoked serial/);

  const lastSupportedTime = signedAt + 60 * day;
  const retained = await makeList(43, lastSupportedTime, [fields]);
  const restarted = new Trust(master.publicKey);
  for (const verifier of [trust, restarted]) {
    await verifier.update(chain.admin, signerCert, retained, lastSupportedTime);
    await assert.rejects(verifier.verifyHistorical(revoked, agentId, instanceId, lastSupportedTime, signedAt), RevokedCertificateError);
    await verifier.verifyHistorical(chain, agentId, instanceId, lastSupportedTime, signedAt);
    await assert.rejects(verifier.verifyHistorical(chain, agentId, instanceId, lastSupportedTime + 1, signedAt), CertificateValidityError);
  }

  const pruneTime = expiresAt + 60 * day + 300;
  const pruned = await makeList(44, pruneTime, []);
  await assert.rejects(trust.update(chain.admin, signerCert, pruned, pruneTime - 1), /revoked serial/);
  for (const verifier of [trust, new Trust(master.publicKey)]) {
    await verifier.update(chain.admin, signerCert, pruned, pruneTime);
    await assert.rejects(verifier.verifyHistorical(revoked, agentId, instanceId, pruneTime, signedAt), CertificateValidityError);
  }
});

test('verification denies listed serials and keeps the instance ID denied on renewal', async () => {
  const { chain, signerCert } = await fixture;
  const trust = new Trust(master.publicKey);
  const fields = { ...snapshotFields, deniedInstanceIds: [], revokedSerials: [instanceFields] };
  await trust.update(chain.admin, signerCert, await signRevocations(signerCert, signer.privateSeed, fields), now);
  await assert.rejects(trust.verify(chain, agentId, instanceId, now), /Revoked/);
  const renewal = await signInstance(chain.admin, admin.privateSeed, { ...instanceFields, serial: id(56) });
  const renewed = { ...chain, instance: renewal };
  await trust.verify(renewed, agentId, instanceId, now);
  await trust.update(chain.admin, signerCert, await signRevocations(signerCert, signer.privateSeed, {
    ...fields, sequence: fields.sequence + 1, deniedInstanceIds: [instanceId],
  }), now);
  await assert.rejects(trust.verify(renewed, agentId, instanceId, now), /Revoked/);
});

test('concurrent work uses detached bytes and cannot roll back committed revocations', async () => {
  const { chain, signerCert, list } = await fixture;
  const pinned = Buffer.from(master.publicKey);
  const trust = new Trust(pinned);
  pinned.fill(0);
  const detachedAdmin = Buffer.from(chain.admin);
  const detachedSigner = Buffer.from(signerCert);
  const detachedList = Buffer.from(list);
  const updating = trust.update(detachedAdmin, detachedSigner, detachedList, now);
  detachedAdmin.fill(0);
  detachedSigner.fill(0);
  detachedList.fill(0);
  await updating;

  const detachedInstance = Buffer.from(chain.instance);
  const expectedId = Buffer.from(instanceId);
  const verifying = trust.verify({ ...chain, instance: detachedInstance }, agentId, expectedId, now);
  detachedInstance.fill(0);
  expectedId.fill(0);
  assert.deepEqual((await verifying).publicKey, instance.publicKey);

  const earlier = await signRevocations(signerCert, signer.privateSeed, { ...snapshotFields, sequence: 43 });
  const later = await signRevocations(signerCert, signer.privateSeed, { ...snapshotFields, sequence: 44 });
  const [latest] = await Promise.allSettled([
    trust.update(chain.admin, signerCert, later, now),
    trust.update(chain.admin, signerCert, earlier, now),
  ]);
  assert.equal(latest.status, 'fulfilled');
  await assert.rejects(trust.update(chain.admin, signerCert, earlier, now), /rollback/);
});

test('event-driven lists require a pinned policy and expire with the signer', async () => {
  const { chain, signerCert, list } = await fixture;
  const nextUpdate = signerFields.expiresAt;
  const record = await signRevocations(signerCert, signer.privateSeed, { ...snapshotFields, nextUpdate }, true);
  const trust = new Trust(master.publicKey, true);
  await trust.update(chain.admin, signerCert, record, now + day);
  await trust.verify(chain, agentId, instanceId, now + day);
  await assert.rejects(new Trust(master.publicKey).update(chain.admin, signerCert, record, now), /policy/);
  await assert.rejects(trust.update(chain.admin, signerCert, list, now), /policy/);
  await assert.rejects(signRevocations(signerCert, signer.privateSeed, snapshotFields, true), /signer expiry/);
  await assert.rejects(trust.update(chain.admin, signerCert, record, nextUpdate - 300), /not current/);
});

test('persistent chains require an explicit trust policy and cannot mix timed certificates', async () => {
  const { chain, signerCert, list } = await fixture;
  const issuer = await signAdmin(master.privateSeed, { ...adminFields, expiresAt: NO_EXPIRY });
  const child = await signInstance(issuer, admin.privateSeed, { ...instanceFields, expiresAt: NO_EXPIRY });
  const revoker = await signRevocationSigner(issuer, admin.privateSeed, { ...signerFields, expiresAt: NO_EXPIRY });
  const fields = { ...snapshotFields, nextUpdate: NO_EXPIRY };
  const snapshot = await signRevocations(revoker, signer.privateSeed, fields, true);
  assert.deepEqual([issuer[0], child[0], revoker[0], snapshot[0]], [2, 2, 2, 3]);
  await assert.rejects(signInstance(issuer, admin.privateSeed, instanceFields), /policy/);
  await assert.rejects(signInstance(chain.admin, admin.privateSeed, { ...instanceFields, expiresAt: NO_EXPIRY }), /policy/);
  await assert.rejects(signRevocations(revoker, signer.privateSeed, fields), /event-driven/);
  await assert.rejects(new Trust(master.publicKey, true).update(issuer, revoker, snapshot, now), /policy/);
  const trust = new Trust(master.publicKey, 'persistent');
  await assert.rejects(trust.update(chain.admin, signerCert, list, now), /policy/);
  const malformed = child.slice();
  malformed[0] = 1;
  await assert.rejects(trust.verifyInstanceCertificate({ admin: issuer, instance: malformed }, agentId, instanceId, now), /version/);
  const later = now + 10 * 365 * day;
  await trust.update(issuer, revoker, snapshot, later);
  const identity = { admin: issuer, instance: child };
  await trust.verify(identity, agentId, instanceId, later);
  const revoked = await signRevocations(revoker, signer.privateSeed, {
    ...fields, issuedAt: later, sequence: 43, deniedInstanceIds: [...fields.deniedInstanceIds, instanceId],
  }, true);
  await trust.update(issuer, revoker, revoked, later);
  await assert.rejects(trust.verify(identity, agentId, instanceId, later), RevokedCertificateError);
  await assert.rejects(trust.update(issuer, revoker, snapshot, later), /rollback/);
});
