import { equalBytes } from '@noble/post-quantum/utils.js';
import { requireBytes } from './crypto/bytes.ts';
import { CERTIFICATE_BYTES, CLOCK_SKEW, NO_EXPIRY, certificateMetadata, readCertificatePublicKey, revocationInterval, signAdmin, signInstance, signRevocations, signRevocationSigner, Trust } from './crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_PUBLIC_KEY_BYTES as KEY_BYTES, ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import type { Pair, Peer } from './crypto/pairwise.ts';
import { base64url, decodeField, requireInteger, utf8 } from './crypto/pairwise-wire.ts';

export type Grant = {
  master: string; relay: string; agentId: string; instanceId: string; nonce: string; expiresAt: number; name?: string; coHosted?: true;
  kind?: 'human';
};
export type Proof = { grant: Grant; publicKey: string; signature: string };
export type Manifest = { body: string; signature: string };
export type Retention = 'ephemeral' | 'persistent';
export type RoomMembership = Readonly<{
  epoch: number; members: readonly number[]; admins: readonly number[]; root: string; head: string;
}>;
export type Room = {
  id: string; strict: boolean; fallbackDays: number; retention: Retention; relay: string; cutoff: number;
  trust: Trust; peers: Peer[]; keys: Uint8Array[]; allowCoHosted?: boolean; allowHumans?: boolean;
  quarantined?: readonly string[]; membership?: RoomMembership;
};
export type Auth = { instance: string; ts: number; nonce: string; signature: string };

export const roles = ['author', 'reviewer', 'tester', 'operator'] as const;
export const MAX_ROOM_MEMBERS = 4;
export const MAX_FALLBACK_DAYS = 30;
const ID_BYTES = 16;
const DAY = 86400;
const REQUEST_WINDOW = 300;
const ENROLL_CONTEXT = 'asm/v1/enroll';
const ROOM_CONTEXT = 'asm/v1/membership';
const REQUEST_CONTEXT = 'asm/v1/request';
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const operations = new Set(['files', 'publish', 'claim', 'send', 'pull', 'ack', 'status', 'session-ack', 'session-reset', 'events', 'rooms', 'membership', 'webhook', 'presence']);

export function encode(bytes: Uint8Array): string {
  requireBytes(bytes, undefined, 'Bytes to encode');
  return base64url(bytes);
}

export function decode(value: string, length?: number): Uint8Array<ArrayBuffer> {
  return decodeField(value, length);
}

export function roomPair(room: Room, sender: number, recipient: number, prekey: Uint8Array,
  epoch = room.membership?.epoch ?? 1): Pair {
  return {
    room: decode(room.id, 32), epoch, strict: room.strict, allowCoHosted: room.allowCoHosted === true,
    allowHumans: room.allowHumans === true, sender: room.peers[sender], recipient: room.peers[recipient], prekey,
  };
}

function encodedField(value: unknown, length?: number) {
  if (typeof value !== 'string') throw new TypeError('Expected an encoded field');
  decode(value, length);
  return value;
}

export function fields(value: unknown, ...names: string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)
    || Object.keys(value).length !== names.length || !names.every((name) => Object.hasOwn(value, name))) {
    throw new TypeError('Unexpected local record fields');
  }
  return value as Record<string, unknown>;
}

export function isHttpsRelayOrigin(input: unknown): boolean {
  return typeof input === 'string' && input.startsWith('https://') && URL.canParse(input) && new URL(input).origin === input;
}

export function relayOrigin(input: string): string {
  if (isHttpsRelayOrigin(input)) return input;
  const match = typeof input === 'string' && /^http:\/\/127\.0\.0\.1:([1-9][0-9]{0,4})$/.exec(input);
  if (!match || match[0] !== input || Number(match[1]) === 80 || Number(match[1]) > 65535) {
    throw new TypeError('Expected a canonical HTTPS relay origin or a loopback origin with a nondefault port');
  }
  return input;
}

// Existing signed proofs predate the broadcast name. Keep their original syntax valid.
function readAgentName(value: unknown): string {
  if (typeof value !== 'string' || value.length > 21 || /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/.exec(value)?.[0] !== value
    || roles.some(role => role === value)) {
    throw new TypeError('Agent name must be a nonreserved lowercase kebab-case slug of 1–21 characters starting with a letter');
  }
  return value;
}

export function requireAgentName(value: unknown): string {
  if (value === 'everyone') throw new TypeError('Agent name "everyone" is reserved for room mentions');
  return readAgentName(value);
}

export function requireGrant(value: unknown): Grant {
  const named = Object.hasOwn(value ?? {}, 'name');
  const hasHosting = Object.hasOwn(value ?? {}, 'coHosted');
  const hasKind = Object.hasOwn(value ?? {}, 'kind');
  const { master, relay, agentId, instanceId, nonce, expiresAt, name, coHosted, kind } = fields(value,
    'master', 'relay', 'agentId', 'instanceId', 'nonce', 'expiresAt', ...(named ? ['name'] : []),
    ...(hasHosting ? ['coHosted'] : []), ...(hasKind ? ['kind'] : []));
  if (typeof relay !== 'string') throw new TypeError('Expected a relay origin');
  if (hasHosting && coHosted !== true) throw new TypeError('Invalid co-hosted enrollment label');
  if (hasKind && kind !== 'human') throw new TypeError('Invalid enrollment kind');
  requireInteger(expiresAt);
  return {
    master: encodedField(master, KEY_BYTES), relay: relayOrigin(relay), agentId: encodedField(agentId, ID_BYTES),
    instanceId: encodedField(instanceId, ID_BYTES), nonce: encodedField(nonce, ID_BYTES), expiresAt,
    ...(named ? { name: readAgentName(name) } : {}),
    ...(hasHosting ? { coHosted: true } : {}),
    ...(hasKind ? { kind: 'human' } : {}),
  };
}

function proofBody(grant: Grant, publicKey: string) {
  return utf8.encode(JSON.stringify({ grant, publicKey, kind: grant.kind ?? 'agent', coHosted: grant.coHosted === true }));
}

export function readProof(value: unknown): Proof {
  const object = fields(value, 'grant', 'publicKey', 'signature');
  const grant = requireGrant(object.grant);
  const publicKey = encodedField(object.publicKey, KEY_BYTES);
  const signature = encodedField(object.signature, ML_DSA_SIGNATURE_BYTES);
  return { grant, publicKey, signature };
}

export function requireProof(value: unknown): Proof {
  const { grant, publicKey, signature } = readProof(value);
  if (!verify(ENROLL_CONTEXT, proofBody(grant, publicKey), decode(signature), decode(publicKey))) {
    throw new Error('Invalid enrollment proof signature');
  }
  return { grant, publicKey, signature };
}

function fresh(grant: Grant, now: number) {
  if (now >= grant.expiresAt) throw new Error('Enrollment grant has expired');
}

function signingPublicKey(seed: Uint8Array) {
  requireBytes(seed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const pair = generateSigningKeyPair(seed);
  pair.privateSeed.fill(0);
  return pair.publicKey;
}

export function prove(grant: Grant, seed: Uint8Array, now: number): Proof {
  requireInteger(now);
  const approved = requireGrant(grant);
  fresh(approved, now);
  const publicKey = encode(signingPublicKey(seed));
  return { grant: approved, publicKey, signature: encode(sign(ENROLL_CONTEXT, proofBody(approved, publicKey), seed)) };
}

function requireDistinctMembers(grants: Grant[], allowHumans: boolean, allowCoHosted: boolean) {
  const [first] = grants;
  if (grants.length === 1) {
    if (!allowHumans || first.kind !== 'human' || (first.coHosted && !allowCoHosted)) {
      throw new Error('Enrollment requires two to four agents or a permitted human owner');
    }
    requireAgentName(first.name);
    return;
  }
  if (grants.some(({ name }) => name !== undefined)) throw new Error('Genesis enrollment grants cannot name agents');
  if (grants.some(({ coHosted }) => coHosted)) throw new Error('Genesis enrollment requires independently hosted agents');
  if (grants.some(({ kind }) => kind === 'human')) throw new Error('Genesis enrollment requires agent grants');
  if (grants.some(({ master, relay }) => master !== first.master || relay !== first.relay)) {
    throw new Error('Enrollment grants disagree on the organization or relay');
  }
  for (const field of ['agentId', 'instanceId', 'nonce'] as const) {
    if (new Set(grants.map((grant) => grant[field])).size !== grants.length) {
      throw new Error('Enrollment requires distinct agents, instances and grants');
    }
  }
}

function requireDistinctKeys(keys: string[]) {
  if (new Set(keys).size !== keys.length) throw new Error('Enrollment requires distinct signing keys for each role');
}

function randomId() {
  return crypto.getRandomValues(new Uint8Array(ID_BYTES));
}

export function requireRetention(value: unknown = 'ephemeral'): Retention {
  if (value !== 'ephemeral' && value !== 'persistent') throw new TypeError('Invalid room retention policy');
  return value;
}

function roomPolicy(fallbackDays: unknown, retention: Retention, allowCoHosted: boolean, allowHumans: boolean) {
  requireInteger(fallbackDays);
  if (fallbackDays > MAX_FALLBACK_DAYS) throw new RangeError('Invalid fallback prekey policy duration');
  if (typeof allowCoHosted !== 'boolean') throw new TypeError('Invalid room co-hosting policy');
  if (typeof allowHumans !== 'boolean') throw new TypeError('Invalid room human participation policy');
  const fallback = fallbackDays === 0 ? { strict: true } : { strict: false, fallbackDays };
  return { ...fallback, ...(retention === 'persistent' ? { retention } : {}),
    ...(allowCoHosted ? { allowCoHosted: true as const } : {}), ...(allowHumans ? { allowHumans: true as const } : {}) };
}

export async function issue(
  masterSeed: Uint8Array, adminSeed: Uint8Array, revokerSeed: Uint8Array,
  grants: Grant[], proofs: Proof[], now: number, fallbackDays = 0, retention?: Retention, allowHumans = false,
): Promise<Manifest> {
  requireBytes(masterSeed, ML_DSA_SEED_BYTES, 'Master seed');
  const master = new Uint8Array(masterSeed);
  try {
    return await issueRoom(adminSeed, revokerSeed, grants, proofs, now, fallbackDays, retention, false, allowHumans, (publicKey, grant) => {
      if (grant.master !== encode(signingPublicKey(master))) {
        throw new Error('Enrollment grant does not match the issuing master');
      }
      const validFrom = Math.max(0, now - CLOCK_SKEW);
      return signAdmin(master, { publicKey, serial: randomId(), validFrom, expiresAt: validFrom + 365 * DAY });
    });
  } finally {
    master.fill(0);
  }
}

export async function issueWithAdmin(
  adminRecord: Uint8Array, adminSeed: Uint8Array, revokerSeed: Uint8Array,
  grants: Grant[], proofs: Proof[], now: number, fallbackDays = 0, retention?: Retention, allowCoHosted = false, allowHumans = false, eventDriven = false,
): Promise<Manifest> {
  requireBytes(adminRecord, CERTIFICATE_BYTES, 'Admin certificate');
  const adminCert = new Uint8Array(adminRecord);
  return issueRoom(adminSeed, revokerSeed, grants, proofs, now, fallbackDays, retention, allowCoHosted, allowHumans, () => adminCert, eventDriven, true);
}

async function issueRoom(
  adminSeed: Uint8Array, revokerSeed: Uint8Array, grants: Grant[], proofs: Proof[], now: number, fallbackDays: number,
  retention: Retention | undefined, allowCoHosted: boolean, allowHumans: boolean,
  issuerCertificate: (adminKey: Uint8Array, grant: Grant) => Uint8Array | Promise<Uint8Array>, eventDriven = false, hosted = false,
): Promise<Manifest> {
  requireInteger(now);
  const policy = roomPolicy(fallbackDays, requireRetention(retention), allowCoHosted, allowHumans);
  if (!Array.isArray(grants) || !Array.isArray(proofs)
    || grants.length < (hosted ? 1 : 2) || grants.length > MAX_ROOM_MEMBERS || grants.length !== proofs.length) {
    throw new Error(hosted
      ? 'Enrollment requires matching grants and proofs for two to four agents or one human owner'
      : 'Enrollment requires two to four matching grants and proofs');
  }
  const approved = Array.from(grants, requireGrant);
  const enrolled = Array.from(proofs, requireProof);
  requireDistinctMembers(approved, allowHumans, allowCoHosted);
  for (const [index, grant] of approved.entries()) {
    fresh(grant, now);
    if (JSON.stringify(grant) !== JSON.stringify(enrolled[index].grant)) throw new Error('Enrollment proof does not match its issued grant');
  }

  const seeds = [adminSeed, revokerSeed];
  for (const seed of seeds) requireBytes(seed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const [admin, revoker] = seeds.map((seed) => new Uint8Array(seed));
  try {
    const adminKey = signingPublicKey(admin);
    const revokerKey = signingPublicKey(revoker);
    requireDistinctKeys([approved[0].master, encode(adminKey), encode(revokerKey), ...enrolled.map(({ publicKey }) => publicKey)]);
    const adminCert = await issuerCertificate(adminKey, approved[0]);
    const issuer = certificateMetadata(adminCert);
    const serials = Array.from({ length: approved.length + 1 }, randomId);
    if (new Set([issuer.serial, ...serials].map(encode)).size !== serials.length + 1) throw new Error('Repeated certificate serial');
    const validFrom = Math.max(0, now - CLOCK_SKEW, issuer.validFrom);
    const expiresAt = issuer.expiresAt === NO_EXPIRY ? NO_EXPIRY : Math.min(validFrom + 30 * DAY, issuer.expiresAt);
    const signerExpiry = issuer.expiresAt === NO_EXPIRY ? NO_EXPIRY : Math.min(validFrom + 90 * DAY, issuer.expiresAt);
    const signer = await signRevocationSigner(adminCert, admin, {
      publicKey: revokerKey, serial: serials[0], validFrom, expiresAt: signerExpiry,
    });
    const list = await signRevocations(signer, revoker, {
      sequence: 1, issuedAt: now, nextUpdate: eventDriven ? signerExpiry : Math.min(now + DAY, signerExpiry),
      deniedInstanceIds: [], revokedSerials: [],
    }, eventDriven);
    const members = [];
    for (const [index, grant] of approved.entries()) {
      const { publicKey } = enrolled[index];
      const instance = await signInstance(adminCert, admin, {
        publicKey: decode(publicKey), serial: serials[index + 1], validFrom, expiresAt,
        agentId: decode(grant.agentId), instanceId: decode(grant.instanceId), kind: grant.kind ?? 'agent', coHosted: !!grant.coHosted,
      });
      members.push({ grant, publicKey, instance: encode(instance) });
    }
    const body = utf8.encode(JSON.stringify({
      epoch: 1, ...policy, admin: encode(adminCert), signer: encode(signer), list: encode(list), members,
    }));
    const manifest = { body: encode(body), signature: encode(sign(ROOM_CONTEXT, body, admin)) };
    await verifyRoom(manifest, now, enrolled[0], hosted);
    return manifest;
  } finally {
    for (const seed of [admin, revoker]) seed.fill(0);
  }
}

async function digest(bytes: Uint8Array<ArrayBuffer>) {
  return encode(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)));
}

export function readRoomManifest(manifest: Manifest) {
  const input = fields(manifest, 'body', 'signature');
  const body = decode(encodedField(input.body));
  const signature = decode(encodedField(input.signature, ML_DSA_SIGNATURE_BYTES));
  const parsed = JSON.parse(decoder.decode(body));
  const fallback = parsed?.strict === false;
  const hasRetention = Object.hasOwn(parsed ?? {}, 'retention');
  const hasHosting = Object.hasOwn(parsed ?? {}, 'allowCoHosted');
  const hasHumans = Object.hasOwn(parsed ?? {}, 'allowHumans');
  const object = fields(parsed, 'epoch', 'strict', 'admin', 'signer', 'list', 'members',
    ...(fallback ? ['fallbackDays'] : []), ...(hasRetention ? ['retention'] : []), ...(hasHosting ? ['allowCoHosted'] : []),
    ...(hasHumans ? ['allowHumans'] : []));
  if (hasRetention && object.retention !== 'persistent') throw new Error('Invalid room retention policy');
  if (hasHosting && object.allowCoHosted !== true) throw new Error('Invalid room co-hosting policy');
  if (hasHumans && object.allowHumans !== true) throw new Error('Invalid room human participation policy');
  const policy = roomPolicy(fallback ? object.fallbackDays : 0, hasRetention ? 'persistent' : 'ephemeral', hasHosting, hasHumans);
  if (object.strict !== policy.strict) throw new Error('Invalid strict room policy');
  if (object.epoch !== 1 || !Array.isArray(object.members) || object.members.length < 1 || object.members.length > MAX_ROOM_MEMBERS) {
    throw new Error('Expected an epoch 1 room with two to four agents or one human owner');
  }
  const members = object.members.map((entry) => {
    const { grant, publicKey, instance } = fields(entry, 'grant', 'publicKey', 'instance');
    return { grant: requireGrant(grant), publicKey: encodedField(publicKey, KEY_BYTES), instance: encodedField(instance, CERTIFICATE_BYTES) };
  });
  requireDistinctMembers(members.map(({ grant }) => grant), hasHumans, hasHosting);
  const data = {
    epoch: 1, ...policy, admin: encodedField(object.admin, CERTIFICATE_BYTES), signer: encodedField(object.signer, CERTIFICATE_BYTES),
    list: encodedField(object.list), members,
  };
  if (!equalBytes(body, utf8.encode(JSON.stringify(data)))) throw new Error('Noncanonical local room manifest');
  return { body, signature, data };
}

// shortcut: without an enrollment proof, verification trusts the organization key supplied in the manifest.
export async function verifyRoom(manifest: Manifest, now: number, ownProof?: Proof, hosted = false): Promise<Room> {
  requireInteger(now);
  const { body, signature, data } = readRoomManifest(manifest);
  if (data.members.length === 1 && !hosted) throw new Error('Human-first enrollment requires a hosted directory');
  const own = ownProof === undefined ? undefined : requireProof(ownProof);
  if (own && !data.members.some(({ grant, publicKey }) => JSON.stringify(grant) === JSON.stringify(own.grant) && publicKey === own.publicKey)) {
    throw new Error('Enrollment proof does not match this room');
  }
  const { master, relay } = own?.grant ?? data.members[0].grant;
  const admin = decode(data.admin);
  const signer = decode(data.signer);
  const adminKey = readCertificatePublicKey(admin);
  if (!verify(ROOM_CONTEXT, body, signature, adminKey)) throw new Error('Invalid room manifest signature');
  // The administrator-signed genesis pins the revocation policy for all later revisions.
  const list = decode(data.list);
  const { eventDriven, persistent } = revocationInterval(list);
  if (eventDriven && !hosted) throw new Error('Event-driven revocation requires a hosted directory');
  const trust = new Trust(decode(master), persistent ? 'persistent' : eventDriven);
  await trust.update(admin, signer, list, now);
  const cutoff = trust.cutoff!;
  requireDistinctKeys([master, encode(adminKey), encode(readCertificatePublicKey(signer)), ...data.members.map(({ publicKey }) => publicKey)]);
  const peers = data.members.map(({ grant, instance }) => ({
    agentId: decode(grant.agentId), instanceId: decode(grant.instanceId), chain: { admin: admin.slice(), instance: decode(instance) },
  }));
  const keys = await Promise.all(peers.map(async (peer, index) => {
    const certified = await trust.verify(peer.chain, peer.agentId, peer.instanceId, now);
    const { grant, publicKey } = data.members[index];
    if (certified.kind !== (grant.kind ?? 'agent') || certified.coHosted !== !!grant.coHosted || encode(certified.publicKey) !== publicKey) {
      throw new Error('Room membership does not match the certified key or agent policy');
    }
    return certified.publicKey;
  }));
  return {
    id: await digest(body), strict: data.strict, fallbackDays: data.fallbackDays ?? 0, retention: data.retention ?? 'ephemeral',
    relay, cutoff, trust, peers, keys, ...(data.allowCoHosted ? { allowCoHosted: true } : {}),
    ...(data.allowHumans ? { allowHumans: true } : {}),
  };
}

function requestRoom(path: string) {
  if (typeof path !== 'string') throw new TypeError('Invalid local relay path');
  const parts = path.split('/');
  if (parts.length !== 4 || parts[0] !== '' || parts[1] !== 'v1' || !operations.has(parts[3])) {
    throw new TypeError('Invalid local relay path');
  }
  return encodedField(parts[2], 32);
}

async function requestBody(path: string, body: string, instance: string, ts: number, nonce: string) {
  if (typeof body !== 'string' || !body.isWellFormed()) throw new TypeError('Invalid relay request body text');
  const method = path.endsWith('/events') ? 'GET' : 'POST';
  if (method === 'GET' && body !== '') throw new TypeError('Relay events require an empty request body');
  return utf8.encode(JSON.stringify({
    purpose: 'darkband-local-relay', method, path, digest: await digest(utf8.encode(body)), instance, ts, nonce,
  }));
}

export async function authenticate(path: string, body: string, instance: string, seed: Uint8Array, now: number): Promise<Auth> {
  requestRoom(path);
  decode(instance, ID_BYTES);
  requireInteger(now);
  requireBytes(seed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const signingSeed = new Uint8Array(seed);
  try {
    const nonce = encode(randomId());
    const message = await requestBody(path, body, instance, now, nonce);
    return { instance, ts: now, nonce, signature: encode(sign(REQUEST_CONTEXT, message, signingSeed)) };
  } finally {
    signingSeed.fill(0);
  }
}

export async function verifyRequest(path: string, body: string, auth: Auth, room: Room, now: number): Promise<number> {
  if (requestRoom(path) !== room.id) throw new Error('Request does not match this room');
  requireInteger(now);
  const values = fields(auth, 'instance', 'ts', 'nonce', 'signature');
  const instance = encodedField(values.instance, ID_BYTES);
  const nonce = encodedField(values.nonce, ID_BYTES);
  const signature = decode(encodedField(values.signature, ML_DSA_SIGNATURE_BYTES));
  const { ts } = values;
  requireInteger(ts);
  if (Math.abs(ts - now) > REQUEST_WINDOW) throw new Error('Request timestamp is outside its authentication window');
  const index = room.peers.findIndex((peer) => encode(peer.instanceId) === instance);
  if (index < 0 || (room.membership && !room.membership.members.includes(index))) {
    throw new Error('Request instance is outside the room');
  }
  const message = await requestBody(path, body, instance, ts, nonce);
  const { chain, agentId, instanceId } = room.peers[index];
  const sequence = room.trust.sequence;
  const member = await room.trust.verify(chain, agentId, instanceId, now);
  if (room.trust.sequence !== sequence) throw new Error('Trust changed during request authentication');
  if ((member.kind === 'human' && room.allowHumans !== true) || (member.coHosted && !room.allowCoHosted)
    || !verify(REQUEST_CONTEXT, message, signature, member.publicKey)) {
    throw new Error('Invalid request signature or room credential');
  }
  return index;
}
