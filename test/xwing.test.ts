import assert from 'node:assert/strict';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import { decapsulate, encapsulate, generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import fixture from '../test-vectors/xwing-kem-11.json' with { type: 'json' };

assert.equal(XWING_SUITE, 2);
assert.equal(fixture.vectors.length, 3);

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

test('X-Wing rejects ML-KEM coefficients at and above the modulus', () => {
  for (const coefficient of [3329, 4095]) {
    const publicKey = fromHex(fixture.vectors[0].pk);
    publicKey[0] = coefficient & 0xff;
    publicKey[1] = (publicKey[1] & 0xf0) | (coefficient >> 8);
    assert.throws(() => encapsulate(XWING_SUITE, publicKey), /publicKey modulus/, String(coefficient));
  }
});

test('X-Wing rejects low-order X25519 points in both directions', () => {
  const { pk, sk, ct } = fixture.vectors[0];
  const points = {
    zero: '00'.repeat(32),
    one: '01' + '00'.repeat(31),
    'p - 1': 'ec' + 'ff'.repeat(30) + '7f',
    'order eight': 'e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800',
    'noncanonical p': 'ed' + 'ff'.repeat(30) + '7f',
    'zero with high bit set': '00'.repeat(31) + '80',
  };
  for (const [name, hex] of Object.entries(points)) {
    const point = fromHex(hex);
    const publicKey = fromHex(pk);
    const ciphertext = fromHex(ct);
    publicKey.set(point, 1184);
    ciphertext.set(point, 1088);
    assert.throws(() => encapsulate(XWING_SUITE, publicKey), /invalid private or public key/, name);
    assert.throws(() => decapsulate(XWING_SUITE, ciphertext, fromHex(sk)), /invalid private or public key/, name);
  }
});

test('X-Wing deterministically applies ML-KEM implicit rejection to altered ciphertext', () => {
  const { ct, sk, ss } = fixture.vectors[0];
  const altered = fromHex(ct);
  altered[0] ^= 1;
  const secretKey = fromHex(sk);
  const rejectedSecret = decapsulate(XWING_SUITE, altered, secretKey);
  const repeatedSecret = decapsulate(XWING_SUITE, altered, secretKey);
  assert.equal(rejectedSecret.length, 32);
  assert.equal(repeatedSecret.length, 32);
  assert.deepEqual(rejectedSecret, repeatedSecret);
  assert.notDeepEqual(rejectedSecret, fromHex(ss));
});

test('X-Wing binds the X25519 ciphertext component to the shared secret', () => {
  const { ct, sk, ss } = fixture.vectors[0];
  // X25519 masks the high bit, while the combiner binds the original bytes.
  for (const [index, mask] of [[1088, 1], [1119, 0x80]]) {
    const altered = fromHex(ct);
    altered[index] ^= mask;
    const sharedSecret = decapsulate(XWING_SUITE, altered, fromHex(sk));
    assert.equal(sharedSecret.length, 32);
    assert.notDeepEqual(sharedSecret, fromHex(ss));
  }
});

test('X-Wing accepts Uint8Array inputs from another realm', () => {
  const { seed, pk, ct, ss } = fixture.vectors[0];
  const foreignBytes = (hex: string): Uint8Array => runInNewContext('Uint8Array.from(bytes)', { bytes: fromHex(hex) });
  const secretKey = foreignBytes(seed);
  const { publicKey } = generateKeyPair(XWING_SUITE, secretKey);
  assert.deepEqual(publicKey, fromHex(pk));
  assert.deepEqual(decapsulate(XWING_SUITE, foreignBytes(ct), secretKey), fromHex(ss));
  const fresh = encapsulate(XWING_SUITE, foreignBytes(pk));
  assert.deepEqual(decapsulate(XWING_SUITE, fresh.ciphertext, secretKey), fresh.sharedSecret);
});

test('X-Wing rejects a view with a spoofed Uint8Array prototype', () => {
  const spoofed = Object.setPrototypeOf(new Uint8ClampedArray(32), Uint8Array.prototype);
  assert.throws(() => generateKeyPair(XWING_SUITE, spoofed), /X-Wing seed/);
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
