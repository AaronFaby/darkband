import assert from 'node:assert/strict';
import test from 'node:test';
import { decapsulate, encapsulate, generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import fixture from '../test-vectors/xwing-kem-11.json' with { type: 'json' };

assert.equal(XWING_SUITE, 2);

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

for (const [index, { seed, sk, pk, ct, ss }] of fixture.vectors.entries()) {
  test(`X-Wing draft-11 vector ${index + 1}`, () => {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE, fromHex(seed));
    assert.deepEqual(secretKey, fromHex(sk));
    assert.deepEqual(publicKey, fromHex(pk));
    assert.deepEqual(decapsulate(XWING_SUITE, fromHex(ct), fromHex(sk)), fromHex(ss));
  });
}

test('X-Wing generates fresh keys and encapsulations', () => {
  const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
  assert.equal(publicKey.length, 1216);
  assert.equal(secretKey.length, 32);
  assert.notDeepEqual(generateKeyPair(XWING_SUITE).secretKey, secretKey);

  const first = encapsulate(XWING_SUITE, publicKey);
  const second = encapsulate(XWING_SUITE, publicKey);
  assert.notDeepEqual(first.ciphertext, second.ciphertext);
  for (const { ciphertext, sharedSecret } of [first, second]) {
    assert.equal(ciphertext.length, 1120);
    assert.equal(sharedSecret.length, 32);
    assert.deepEqual(decapsulate(XWING_SUITE, ciphertext, secretKey), sharedSecret);
  }
});

test('X-Wing rejects suite downgrades and unknown suite IDs', () => {
  const { pk, sk, seed, ct } = fixture.vectors[0];
  for (const suite of [1, 3, Number.NaN, '2' as unknown as number]) {
    assert.throws(() => generateKeyPair(suite, fromHex(seed)), /Unsupported KEM suite/);
    assert.throws(() => encapsulate(suite, fromHex(pk)), /Unsupported KEM suite/);
    assert.throws(() => decapsulate(suite, fromHex(ct), fromHex(sk)), /Unsupported KEM suite/);
  }
});

test('X-Wing rejects individual components, wrong sizes and non-byte inputs', () => {
  const { pk, sk, ct } = fixture.vectors[0];
  const publicKey = fromHex(pk);
  const secretKey = fromHex(sk);
  const ciphertext = fromHex(ct);
  for (const key of [publicKey.subarray(0, 1184), publicKey.subarray(1184), new Uint8Array(1217)]) {
    assert.throws(() => encapsulate(XWING_SUITE, key), /X-Wing public key/);
  }
  for (const input of [ciphertext.subarray(0, 1088), ciphertext.subarray(1088), new Uint8Array(1121)]) {
    assert.throws(() => decapsulate(XWING_SUITE, input, secretKey), /X-Wing ciphertext/);
  }
  const wrongByteType = new Uint16Array(16) as unknown as Uint8Array;
  for (const key of [new Uint8Array(31), new Uint8Array(33), wrongByteType]) {
    assert.throws(() => generateKeyPair(XWING_SUITE, key), /X-Wing seed/);
    assert.throws(() => decapsulate(XWING_SUITE, ciphertext, key), /X-Wing secret key/);
  }
});

test('X-Wing rejects invalid ML-KEM coefficients and low-order X25519 points', () => {
  const { pk, sk, ct } = fixture.vectors[0];
  const noncanonical = fromHex(pk);
  noncanonical[0] = 0xff;
  noncanonical[1] |= 0x0f; // The first 12-bit ML-KEM coefficient is 4095.
  assert.throws(() => encapsulate(XWING_SUITE, noncanonical), /publicKey modulus/);

  const publicKey = fromHex(pk);
  const ciphertext = fromHex(ct);
  publicKey.fill(0, 1184);
  ciphertext.fill(0, 1088);
  assert.throws(() => encapsulate(XWING_SUITE, publicKey));
  assert.throws(() => decapsulate(XWING_SUITE, ciphertext, fromHex(sk)));
});

test('X-Wing retains ML-KEM implicit rejection for altered ciphertext', () => {
  const { ct, sk, ss } = fixture.vectors[0];
  const altered = fromHex(ct);
  altered[0] ^= 1;
  const rejectedSecret = decapsulate(XWING_SUITE, altered, fromHex(sk));
  assert.equal(rejectedSecret.length, 32);
  assert.notDeepEqual(rejectedSecret, fromHex(ss));
});

test('X-Wing detaches seeded keys from a caller-owned Buffer view', () => {
  const { seed, sk, pk } = fixture.vectors[0];
  const storage = Buffer.alloc(34, 0xff);
  const view = storage.subarray(1, 33);
  view.set(fromHex(seed));
  const { publicKey, secretKey } = generateKeyPair(XWING_SUITE, view);
  assert.deepEqual(new Uint8Array(view), fromHex(seed));
  view.fill(0);
  assert.deepEqual(secretKey, fromHex(sk));
  assert.deepEqual(publicKey, fromHex(pk));
  assert.equal(storage[0], 0xff);
  assert.equal(storage[33], 0xff);
});
