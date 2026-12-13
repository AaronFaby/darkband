import { requireBytes } from './crypto/bytes.ts';
import { CLOCK_SKEW } from './crypto/identity.ts';
import { ML_DSA_PUBLIC_KEY_BYTES, ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { decodeField, requireInteger, utf8 } from './crypto/pairwise-wire.ts';
import { decode, encode, fields, requireGrant, type Grant } from './local.ts';

export type Invite = { grant: Grant; signature: string };
export type HostedOperation = 'enroll' | 'directory' | 'pending' | 'deny';

const context = 'asm/v1/enrollment-grant';
const requestContext = 'asm/v1/request';

export class EnrollmentExpiredError extends Error {}

export function invite(grant: Grant, masterSeed: Uint8Array): Invite {
  const approved = requireGrant(grant);
  const body = utf8.encode(JSON.stringify(approved));
  const signature = sign(context, body, masterSeed);
  if (!verify(context, body, signature, decode(approved.master))) throw new Error('Grant does not match the signing master');
  return { grant: approved, signature: encode(signature) };
}

export async function verifyInviteSignature(value: Invite, masterHash: string): Promise<Grant> {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, 'grant') || !Object.hasOwn(value, 'signature')) {
    throw new TypeError('Invalid enrollment invitation');
  }
  const grant = requireGrant(value.grant);
  const master = decode(grant.master);
  const signature = decode(value.signature, ML_DSA_SIGNATURE_BYTES);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', master));
  const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
  if (hex !== masterHash || !verify(context, utf8.encode(JSON.stringify(grant)), signature, master)) {
    throw new Error('Invalid enrollment invitation signature or master fingerprint');
  }
  return grant;
}

export function requireFreshInvite(grant: Grant, now: number) {
  requireInteger(now);
  if (now >= grant.expiresAt) throw new EnrollmentExpiredError('Enrollment grant has expired');
}

export async function verifyInvite(value: Invite, masterHash: string, now: number): Promise<Grant> {
  const grant = await verifyInviteSignature(value, masterHash);
  requireFreshInvite(grant, now);
  return grant;
}

async function requestMessage(operation: HostedOperation, body: string, ts: number, nonce: string) {
  if (typeof body !== 'string' || !body.isWellFormed()) throw new TypeError('Invalid hosted request body text');
  const purpose = operation === 'pending' || operation === 'deny' ? 'darkband-hosted-admin' : 'darkband-hosted-member';
  const digest = encode(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(body))));
  return utf8.encode(JSON.stringify({ purpose, method: 'POST', path: `/v1/hosted/${operation}`, digest, ts, nonce }));
}

export async function signHostedRequest(operation: HostedOperation, body: string, seed: Uint8Array, ts: number) {
  requireInteger(ts);
  requireBytes(seed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const signingSeed = new Uint8Array(seed);
  try {
    const nonce = encode(crypto.getRandomValues(new Uint8Array(16)));
    const message = await requestMessage(operation, body, ts, nonce);
    return { ts, nonce, signature: encode(sign(requestContext, message, signingSeed)) };
  } finally {
    signingSeed.fill(0);
  }
}

export async function verifyHostedRequest(operation: HostedOperation, body: string, auth: unknown, key: Uint8Array, now: number) {
  const { ts, nonce, signature } = fields(auth, 'ts', 'nonce', 'signature');
  requireInteger(ts);
  requireInteger(now);
  const nonceText = encode(decodeField(nonce, 16));
  const signatureBytes = decodeField(signature, ML_DSA_SIGNATURE_BYTES);
  requireBytes(key, ML_DSA_PUBLIC_KEY_BYTES, 'ML-DSA public key');
  const publicKey = new Uint8Array(key);
  if (Math.abs(ts - now) > CLOCK_SKEW) throw new Error('Hosted request timestamp is outside its authentication window');
  const message = await requestMessage(operation, body, ts, nonceText);
  if (!verify(requestContext, message, signatureBytes, publicKey)) {
    throw new Error('Invalid hosted request signature');
  }
  return { ts, nonce: nonceText };
}
