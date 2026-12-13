import assert from 'node:assert/strict';
import test from 'node:test';
import { generateSigningKeyPair, sign, verify } from '../src/crypto/mldsa.ts';
import { encapsulatePrekey, signPrekey, verifyPrekey } from '../src/crypto/prekey.ts';
import { decapsulate, XWING_SUITE } from '../src/crypto/xwing.ts';
import fixture from '../test-vectors/signed-prekey-v1.json' with { type: 'json' };
import kemFixture from '../test-vectors/xwing-kem-11.json' with { type: 'json' };

const context = 'asm/v1/prekey';
const fromHex = (hex: string) => new Uint8Array(Buffer.from(hex, 'hex'));
const frozenRecord = () => fromHex(fixture.body + fixture.signature);
const bodyLength = 1266;

test('ML-DSA-65 derives a portable identity from a detached seed', () => {
  const storage = Buffer.alloc(34, 0xff);
  const suppliedSeed = storage.subarray(1, 33);
  suppliedSeed.set(fromHex(fixture.signerSeed));
  const derived = generateSigningKeyPair(suppliedSeed);
  assert.deepEqual(new Uint8Array(suppliedSeed), fromHex(fixture.signerSeed));
  suppliedSeed.fill(0);
  assert.deepEqual(derived.privateSeed, fromHex(fixture.signerSeed));
  assert.deepEqual(derived.publicKey, fromHex(fixture.signerPublicKey));
  assert.equal(storage[0], 0xff);
  assert.equal(storage[33], 0xff);

  const fresh = generateSigningKeyPair();
  assert.equal(fresh.privateSeed.length, 32);
  assert.equal(fresh.publicKey.length, 1952);
  assert.notDeepEqual(generateSigningKeyPair().privateSeed, fresh.privateSeed);
  assert.throws(() => generateSigningKeyPair(new Uint8Array(31)), /private seed/);
});

test('ML-DSA-65 uses a real context and randomized signatures', () => {
  const message = fromHex(fixture.body);
  const { privateSeed, publicKey } = generateSigningKeyPair(fromHex(fixture.signerSeed));
  const frozen = fromHex(fixture.signature);
  assert.equal(verify(context, message, frozen, publicKey), true);
  assert.equal(verify('asm/v1/cert', message, frozen, publicKey), false);
  assert.equal(verify(context, message, frozen, generateSigningKeyPair().publicKey), false);
  assert.equal(verify(context, message, frozen.subarray(1), publicKey), false);
  assert.equal(verify(context, message, frozen, publicKey.subarray(1)), false);
  assert.equal(verify(context, message, new Uint8Array(3309), publicKey), false);

  const first = sign(context, message, privateSeed);
  const second = sign(context, message, privateSeed);
  assert.equal(first.length, 3309);
  assert.equal(second.length, 3309);
  assert.notDeepEqual(first, second);
  assert.equal(verify(context, message, first, publicKey), true);
  assert.equal(verify(context, message, second, publicKey), true);
  message[0] ^= 1;
  assert.equal(verify(context, message, first, publicKey), false);

  for (const unknown of ['', 'asm/v1/prekey ', 'asm/v2/prekey', new String(context) as unknown as string]) {
    assert.throws(() => sign(unknown, message, privateSeed), /Unsupported ML-DSA context/);
    assert.throws(() => verify(unknown, message, first, publicKey), /Unsupported ML-DSA context/);
  }
});

test('signed prekey records match the independent vector and establish X-Wing secrets', async () => {
  const { validFrom, expiresAt } = fixture;
  const signer = fromHex(fixture.signerPublicKey);
  const record = frozenRecord();
  assert.equal(record.length, 4575);
  const verified = await verifyPrekey(record, signer, validFrom);
  assert.deepEqual(verified, {
    publicKey: fromHex(fixture.publicKey),
    keyId: fromHex(fixture.keyId),
    kind: fixture.kind,
    validFrom,
    expiresAt,
  });

  const signed = await signPrekey(verified.publicKey, verified.kind, validFrom, expiresAt, fromHex(fixture.signerSeed));
  assert.deepEqual(signed.subarray(0, bodyLength), fromHex(fixture.body));
  assert.deepEqual(await verifyPrekey(signed, signer, expiresAt - 1), verified);

  const { ciphertext, sharedSecret } = await encapsulatePrekey(record, signer, validFrom);
  assert.deepEqual(decapsulate(XWING_SUITE, ciphertext, fromHex(kemFixture.vectors[0].sk)), sharedSecret);
});

test('signed prekeys enforce suite, kind, identity, lengths, and coverage of every field', async () => {
  const signer = fromHex(fixture.signerPublicKey);
  const now = fixture.validFrom + 10;
  const record = frozenRecord();
  const invalidSuite = record.slice();
  invalidSuite[0] = 1;
  await assert.rejects(encapsulatePrekey(invalidSuite, signer, now), /Unsupported prekey suite/);

  const invalidKind = record.slice();
  invalidKind[1] = 3;
  await assert.rejects(verifyPrekey(invalidKind, signer, now), /Invalid prekey kind/);
  await assert.rejects(verifyPrekey(record.subarray(1), signer, now), /Signed prekey/);
  await assert.rejects(verifyPrekey(record, signer.subarray(1), now), /Invalid prekey signature/);
  await assert.rejects(verifyPrekey(record, generateSigningKeyPair().publicKey, now), /Invalid prekey signature/);

  for (const offset of [1, 9, 18, 50, 1234, bodyLength]) {
    const altered = record.slice();
    altered[offset] ^= offset === 1 ? 3 : 1;
    await assert.rejects(encapsulatePrekey(altered, signer, now), /Invalid prekey signature/, String(offset));
  }
  const alteredExpiry = record.slice();
  new DataView(alteredExpiry.buffer).setBigUint64(10, BigInt(fixture.expiresAt - 1));
  await assert.rejects(verifyPrekey(alteredExpiry, signer, now), /Invalid prekey signature/);

  const incorrectId = record.slice();
  incorrectId[18] ^= 1;
  incorrectId.set(sign(context, incorrectId.subarray(0, bodyLength), fromHex(fixture.signerSeed)), bodyLength);
  await assert.rejects(verifyPrekey(incorrectId, signer, now), /Invalid prekey ID/);
});

test('signed prekeys enforce safe UNIX seconds and the half-open validity interval', async () => {
  const { validFrom, expiresAt } = fixture;
  const signer = fromHex(fixture.signerPublicKey);
  const seed = fromHex(fixture.signerSeed);
  const publicKey = fromHex(fixture.publicKey);
  const record = frozenRecord();
  await assert.rejects(verifyPrekey(record, signer, validFrom - 1), /outside its validity interval/);
  await assert.rejects(verifyPrekey(record, signer, expiresAt), /outside its validity interval/);
  await assert.rejects(signPrekey(publicKey, 'fallback', validFrom, expiresAt + 1, seed), /Invalid prekey validity/);
  await assert.rejects(signPrekey(publicKey, 'one-time', validFrom, validFrom, seed), /Invalid prekey validity/);
  await assert.rejects(signPrekey(publicKey, 'one-time', validFrom, validFrom - 1, seed), /Invalid prekey validity/);
  await assert.rejects(signPrekey(publicKey, 'other' as 'fallback', validFrom, expiresAt, seed), /Invalid prekey kind/);
  await assert.rejects(signPrekey(publicKey.subarray(32), 'one-time', validFrom, expiresAt, seed), /X-Wing public key/);
  for (const invalid of [-1, 0.1, NaN, Number.MAX_SAFE_INTEGER + 1]) {
    await assert.rejects(verifyPrekey(record, signer, invalid), /timestamps/);
    await assert.rejects(signPrekey(publicKey, 'one-time', invalid, expiresAt, seed), /timestamps/);
    await assert.rejects(signPrekey(publicKey, 'one-time', validFrom, invalid, seed), /timestamps/);
  }
  const badTime = record.slice();
  new DataView(badTime.buffer).setBigUint64(10, BigInt(Number.MAX_SAFE_INTEGER) + 1n);
  await assert.rejects(verifyPrekey(badTime, signer, validFrom), /timestamps/);

  const lastSecond = Number.MAX_SAFE_INTEGER - 1;
  const future = await signPrekey(publicKey, 'one-time', lastSecond, Number.MAX_SAFE_INTEGER, seed);
  const verified = await verifyPrekey(future, signer, lastSecond);
  assert.equal(verified.kind, 'one-time');
  assert.equal(verified.expiresAt, Number.MAX_SAFE_INTEGER);
});

test('signed prekeys use copies across the asynchronous digest', async () => {
  const { validFrom, expiresAt } = fixture;
  const seed = Buffer.from(fixture.signerSeed, 'hex');
  const publicKey = Buffer.from(fixture.publicKey, 'hex');
  const signed = signPrekey(publicKey, 'fallback', validFrom, expiresAt, seed);
  publicKey.fill(0);
  seed.fill(0);
  const record = Buffer.from(await signed);
  assert.deepEqual(new Uint8Array(record.subarray(0, bodyLength)), fromHex(fixture.body));

  const signer = Buffer.from(fixture.signerPublicKey, 'hex');
  const pending = verifyPrekey(record, signer, validFrom);
  signer.fill(0);
  record.fill(0);
  const verified = await pending;
  assert.deepEqual(verified.publicKey, fromHex(fixture.publicKey));
  assert.deepEqual(verified.keyId, fromHex(fixture.keyId));
});
