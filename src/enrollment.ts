import { ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { requireInteger, utf8 } from './crypto/pairwise-wire.ts';
import { decode, encode, requireGrant, type Grant } from './local.ts';

export type Invite = { grant: Grant; signature: string };

const context = 'asm/v1/enrollment-grant';

export function invite(grant: Grant, masterSeed: Uint8Array): Invite {
  const approved = requireGrant(grant);
  const body = utf8.encode(JSON.stringify(approved));
  const signature = sign(context, body, masterSeed);
  if (!verify(context, body, signature, decode(approved.master))) throw new Error('Grant does not match the signing master');
  return { grant: approved, signature: encode(signature) };
}

export async function verifyInvite(value: Invite, masterHash: string, now: number): Promise<Grant> {
  requireInteger(now);
  if (value === null || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 2 ||
    !Object.hasOwn(value, 'grant') || !Object.hasOwn(value, 'signature')) {
    throw new TypeError('Invalid enrollment invitation');
  }
  const grant = requireGrant(value.grant);
  if (now >= grant.expiresAt) throw new Error('Enrollment grant has expired');
  const master = decode(grant.master);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', master));
  const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
  if (hex !== masterHash || !verify(context, utf8.encode(JSON.stringify(grant)), decode(value.signature, ML_DSA_SIGNATURE_BYTES), master)) {
    throw new Error('Invalid enrollment invitation signature or master fingerprint');
  }
  return grant;
}
