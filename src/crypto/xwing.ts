import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';

// Suite 2 pins the encodings and combiner of draft-connolly-cfrg-xwing-kem-11.
export const XWING_SUITE = 2;

const typedArrayPrototype: object = Object.getPrototypeOf(Uint8Array.prototype);

function requireSuite(suite: number): void {
  if (suite !== XWING_SUITE) throw new RangeError('Unsupported KEM suite');
}

function requireBytes(value: Uint8Array, length: number, name: string): void {
  // The intrinsic checks the actual typed-array brand across realms.
  const tag = Reflect.get(typedArrayPrototype, Symbol.toStringTag, value);
  if (tag !== 'Uint8Array' || Reflect.get(typedArrayPrototype, 'byteLength', value) !== length) {
    throw new TypeError(`${name} must be a ${length}-byte Uint8Array`);
  }
}

export function generateKeyPair(suite: number, seed?: Uint8Array) {
  requireSuite(suite);
  if (seed !== undefined) requireBytes(seed, 32, 'X-Wing seed');
  return xwing.keygen(seed);
}

// The provider rejects low-order X25519 inputs during encapsulation and decapsulation.
export function encapsulate(suite: number, publicKey: Uint8Array) {
  requireSuite(suite);
  requireBytes(publicKey, 1216, 'X-Wing public key');
  const { cipherText, sharedSecret } = xwing.encapsulate(publicKey);
  return { ciphertext: cipherText, sharedSecret };
}

export function decapsulate(suite: number, ciphertext: Uint8Array, secretKey: Uint8Array) {
  requireSuite(suite);
  requireBytes(ciphertext, 1120, 'X-Wing ciphertext');
  requireBytes(secretKey, 32, 'X-Wing secret key');
  return xwing.decapsulate(ciphertext, secretKey);
}
