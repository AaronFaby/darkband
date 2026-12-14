import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { isBytes, requireBytes } from './bytes.ts';

export const ML_DSA_SEED_BYTES = 32;
export const ML_DSA_SIGNATURE_BYTES = 3309;
export const ML_DSA_PUBLIC_KEY_BYTES = 1952;

const contexts = new Set([
  'asm/v1/envelope',
  'asm/v1/request',
  'asm/v1/cert',
  'asm/v1/directory',
  'asm/v1/directory-refresh',
  'asm/v1/prekey',
  'asm/v1/membership',
  'asm/v1/revocation',
  'asm/v1/revoke-instruction',
  'asm/v1/session-ack',
  'asm/v1/session-reset',
  'asm/v1/room-invite',
  'asm/v1/enroll',
  'asm/v1/enrollment-grant',
]);

function encodeContext(context: string): Uint8Array {
  if (typeof context !== 'string' || !contexts.has(context)) {
    throw new TypeError('Unsupported ML-DSA context');
  }
  return new TextEncoder().encode(context);
}

export function generateSigningKeyPair(seed?: Uint8Array) {
  if (seed !== undefined) requireBytes(seed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const privateSeed = seed === undefined
    ? crypto.getRandomValues(new Uint8Array(ML_DSA_SEED_BYTES))
    : new Uint8Array(seed);
  try {
    const { publicKey, secretKey } = ml_dsa65.keygen(privateSeed);
    secretKey.fill(0);
    return { privateSeed, publicKey };
  } catch (error) {
    privateSeed.fill(0);
    throw error;
  }
}

export function sign(context: string, message: Uint8Array, privateSeed: Uint8Array) {
  const contextBytes = encodeContext(context);
  requireBytes(message, undefined, 'ML-DSA message');
  requireBytes(privateSeed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const { secretKey } = ml_dsa65.keygen(privateSeed);
  try {
    return ml_dsa65.sign(message, secretKey, { context: contextBytes });
  } finally {
    secretKey.fill(0);
  }
}

export function verify(context: string, message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  const contextBytes = encodeContext(context);
  if (!isBytes(message) || !isBytes(signature, ML_DSA_SIGNATURE_BYTES) || !isBytes(publicKey, ML_DSA_PUBLIC_KEY_BYTES)) {
    return false;
  }
  return ml_dsa65.verify(signature, message, publicKey, { context: contextBytes });
}
