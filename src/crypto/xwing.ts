import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { requireBytes } from './bytes.ts';

// Suite 2 pins the encodings and combiner of draft-connolly-cfrg-xwing-kem-11.
export const XWING_SUITE = 2;
export const XWING_PUBLIC_KEY_BYTES = 1216;

function requireSuite(suite: number): void {
  if (suite !== XWING_SUITE) throw new RangeError('Unsupported KEM suite');
}

export function generateKeyPair(suite: number, seed?: Uint8Array) {
  requireSuite(suite);
  if (seed !== undefined) requireBytes(seed, 32, 'X-Wing seed');
  return xwing.keygen(seed);
}

// The provider rejects low-order X25519 inputs during encapsulation and decapsulation.
export function encapsulate(suite: number, publicKey: Uint8Array) {
  requireSuite(suite);
  requireBytes(publicKey, XWING_PUBLIC_KEY_BYTES, 'X-Wing public key');
  const { cipherText, sharedSecret } = xwing.encapsulate(publicKey);
  return { ciphertext: cipherText, sharedSecret };
}

export function decapsulate(suite: number, ciphertext: Uint8Array, secretKey: Uint8Array) {
  requireSuite(suite);
  requireBytes(ciphertext, 1120, 'X-Wing ciphertext');
  requireBytes(secretKey, 32, 'X-Wing secret key');
  return xwing.decapsulate(ciphertext, secretKey);
}
