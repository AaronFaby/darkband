import { equalBytes } from '@noble/post-quantum/utils.js';
import { requireBytes } from './bytes.ts';
import { ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './mldsa.ts';
import { encapsulate, XWING_PUBLIC_KEY_BYTES, XWING_SUITE } from './xwing.ts';

export type PrekeyKind = 'one-time' | 'fallback';

export class PrekeyValidityError extends RangeError {}

const PREKEY_CONTEXT = 'asm/v1/prekey';
const KEY_ID_OFFSET = 18;
const PUBLIC_KEY_OFFSET = KEY_ID_OFFSET + 32;
const BODY_BYTES = PUBLIC_KEY_OFFSET + XWING_PUBLIC_KEY_BYTES;
const RECORD_BYTES = BODY_BYTES + ML_DSA_SIGNATURE_BYTES;

function requireUnixSeconds(timestamp: number): void {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) {
    throw new RangeError('Prekey timestamps must be nonnegative safe integer UNIX seconds');
  }
}

function requireInterval(kind: PrekeyKind, validFrom: number, expiresAt: number): void {
  requireUnixSeconds(validFrom);
  requireUnixSeconds(expiresAt);
  if (expiresAt <= validFrom || (kind === 'fallback' && expiresAt - validFrom > 86400)) {
    throw new RangeError('Invalid prekey validity interval');
  }
}

export async function signPrekey(
  publicKey: Uint8Array,
  kind: PrekeyKind,
  validFrom: number,
  expiresAt: number,
  privateSeed: Uint8Array,
) {
  requireBytes(publicKey, XWING_PUBLIC_KEY_BYTES, 'X-Wing public key');
  requireBytes(privateSeed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  if (kind !== 'one-time' && kind !== 'fallback') throw new TypeError('Invalid prekey kind');
  requireInterval(kind, validFrom, expiresAt);

  const record = new Uint8Array(RECORD_BYTES);
  const body = record.subarray(0, BODY_BYTES);
  const times = new DataView(record.buffer);
  body[0] = XWING_SUITE;
  body[1] = kind === 'one-time' ? 1 : 2;
  times.setBigUint64(2, BigInt(validFrom));
  times.setBigUint64(10, BigInt(expiresAt));
  body.set(publicKey, PUBLIC_KEY_OFFSET);

  const signingSeed = new Uint8Array(privateSeed);
  try {
    const digest = await crypto.subtle.digest('SHA-256', body.subarray(PUBLIC_KEY_OFFSET));
    body.set(new Uint8Array(digest), KEY_ID_OFFSET);
    record.set(sign(PREKEY_CONTEXT, body, signingSeed), BODY_BYTES);
    return record;
  } finally {
    signingSeed.fill(0);
  }
}

export async function verifyPrekey(record: Uint8Array, signerPublicKey: Uint8Array, now: number) {
  requireBytes(record, RECORD_BYTES, 'Signed prekey');
  requireUnixSeconds(now);
  const bytes = new Uint8Array(record);
  const body = bytes.subarray(0, BODY_BYTES);
  if (body[0] !== XWING_SUITE) throw new RangeError('Unsupported prekey suite');
  if (body[1] !== 1 && body[1] !== 2) throw new TypeError('Invalid prekey kind');
  const kind = body[1] === 1 ? 'one-time' : 'fallback';
  const times = new DataView(bytes.buffer);
  const validFrom = Number(times.getBigUint64(2));
  const expiresAt = Number(times.getBigUint64(10));
  requireInterval(kind, validFrom, expiresAt);
  if (!verify(PREKEY_CONTEXT, body, bytes.subarray(BODY_BYTES), signerPublicKey)) {
    throw new Error('Invalid prekey signature');
  }
  const keyId = body.subarray(KEY_ID_OFFSET, PUBLIC_KEY_OFFSET);
  const publicKey = body.subarray(PUBLIC_KEY_OFFSET);
  const digest = await crypto.subtle.digest('SHA-256', publicKey);
  if (!equalBytes(keyId, new Uint8Array(digest))) throw new Error('Invalid prekey ID');
  if (now < validFrom || now >= expiresAt) throw new PrekeyValidityError('Prekey is outside its validity interval');
  return { publicKey, keyId, kind, validFrom, expiresAt } as const;
}

export async function encapsulatePrekey(record: Uint8Array, signerPublicKey: Uint8Array, now: number) {
  const { publicKey } = await verifyPrekey(record, signerPublicKey, now);
  return encapsulate(XWING_SUITE, publicKey);
}
