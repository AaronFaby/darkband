import { requireBytes } from './crypto/bytes.ts';
import { CERTIFICATE_BYTES, certificateMetadata, CLOCK_SKEW, readCertificatePublicKey, Trust } from './crypto/identity.ts';
import { ML_DSA_PUBLIC_KEY_BYTES, ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { decodeField, requireInteger, utf8 } from './crypto/pairwise-wire.ts';
import { decode, encode, fields, requireAgentName, requireGrant, type Grant } from './local.ts';

export type Invite = { grant: Grant; signature: string; adminCert?: string; owner?: true; identityName?: string };
export const PENDING_BATCH_SIZE = 16;
export type HostedOperation = 'enroll' | 'directory' | 'pending' | 'deny' | 'rotation-base' | 'recovery';

const context = 'asm/v1/enrollment-grant';
const requestContext = 'asm/v1/request';

export class EnrollmentExpiredError extends Error {}

function invitationGrant(value: unknown) {
  const grant = requireGrant(value);
  if (grant.name !== undefined) requireAgentName(grant.name);
  return grant;
}

function invitationBody(grant: Grant, adminCert: string | undefined, owner: boolean, identityName?: string) {
  if (owner && (!adminCert || grant.kind !== 'human' || !grant.name)) throw new Error('Expected a named human owner');
  if (grant.name !== undefined && adminCert === undefined) throw new Error('Named agent grants require a delegated admin');
  if (grant.coHosted && adminCert === undefined) throw new Error('Co-hosted grants require a delegated admin');
  if (grant.kind === 'human' && adminCert === undefined) throw new Error('Human grants require a delegated admin');
  // A name on the grant itself creates an identity. This label only identifies an existing one.
  if (identityName !== undefined) {
    if (grant.kind !== 'human' || grant.name !== undefined) throw new Error('Expected an additional human instance');
    requireAgentName(identityName);
  }
  return utf8.encode(JSON.stringify(adminCert === undefined ? grant : { grant, adminCert,
    ...(owner ? { owner: true } : {}), ...(identityName !== undefined ? { identityName } : {}) }));
}

export function invite(grant: Grant, signingSeed: Uint8Array, adminCert?: string, owner = false, identityName?: string): Invite {
  const approved = invitationGrant(grant);
  const body = invitationBody(approved, adminCert, owner, identityName);
  const signature = sign(context, body, signingSeed);
  const key = adminCert === undefined ? decode(approved.master) : readCertificatePublicKey(decode(adminCert, CERTIFICATE_BYTES));
  if (!verify(context, body, signature, key)) throw new Error('Grant does not match the signing key');
  return { grant: approved, signature: encode(signature), ...(adminCert === undefined ? {} : { adminCert }),
    ...(owner ? { owner: true } : {}), ...(identityName !== undefined ? { identityName } : {}) };
}

export async function verifyInviteSignature(value: Invite, masterHash: string, now?: number): Promise<Grant> {
  const delegated = Object.hasOwn(value ?? {}, 'adminCert');
  const owner = value?.owner === true;
  const identityName = Object.hasOwn(value ?? {}, 'identityName') ? requireAgentName(value.identityName) : undefined;
  fields(value, 'grant', 'signature', ...(delegated ? ['adminCert'] : []), ...(owner ? ['owner'] : []),
    ...(identityName ? ['identityName'] : []));
  const grant = invitationGrant(value.grant);
  const body = invitationBody(grant, delegated ? value.adminCert : undefined, owner, identityName);
  const master = decode(grant.master);
  const signature = decode(value.signature, ML_DSA_SIGNATURE_BYTES);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', master));
  const hex = Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
  if (hex !== masterHash) throw new Error('Invalid enrollment invitation master fingerprint');
  let key = master;
  if (delegated) {
    const admin = decodeField(value.adminCert, CERTIFICATE_BYTES);
    ({ publicKey: key } = await new Trust(master).verifyAdminCertificate(admin, now ?? certificateMetadata(admin).validFrom));
  }
  if (!verify(context, body, signature, key)) throw new Error('Invalid enrollment invitation signature');
  return grant;
}

export function requireFreshInvite(grant: Grant, now: number) {
  requireInteger(now);
  if (now >= grant.expiresAt) throw new EnrollmentExpiredError('Enrollment grant has expired');
}

export async function verifyInvite(value: Invite, masterHash: string, now: number): Promise<Grant> {
  const grant = await verifyInviteSignature(value, masterHash, now);
  requireFreshInvite(grant, now);
  return grant;
}

async function requestMessage(operation: HostedOperation, body: string, ts: number, nonce: string) {
  if (typeof body !== 'string' || !body.isWellFormed()) throw new TypeError('Invalid hosted request body text');
  const purpose = operation === 'pending' || operation === 'deny' || operation === 'rotation-base' || operation === 'recovery'
    ? 'darkband-hosted-admin' : 'darkband-hosted-member';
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
