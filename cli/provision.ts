import { createHash, randomBytes } from 'node:crypto';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { generateSigningKeyPair, ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import {
  decode, encode, issue, prove, relayOrigin, roles, requireGrant, requireProof, requireRetention, verifyRoom,
  type Grant, type Manifest, type Proof, type Retention, type Room,
} from '../src/local.ts';
import { directory, metadata, readDocument, requireManualProvisioning, storeMetadata, transaction, writeDocument } from './state.ts';
import type { HostedEnrollment } from './hosted-agent.ts';

interface Admin {
  masterSeed: string;
  adminSeed: string;
  revokerSeed: string;
  grants: Grant[];
  fallbackDays?: number;
  retention?: Retention;
}

interface Approval {
  proofs: string[];
  manifest: Manifest;
}

interface LocalEnrollment {
  hosted?: false;
  seed: string;
  proof: Proof;
}

export type Enrollment = LocalEnrollment | HostedEnrollment;

export interface PinnedRoom {
  id: string;
  alias: string;
  manifest: string;
  cursor: number;
}

export const nowSeconds = (): number => Math.floor(Date.now() / 1000);
export const randomId = (): string => encode(randomBytes(16));
export const fingerprint = (bytes: Uint8Array): string => createHash('sha256').update(bytes).digest('hex');
export { roles };

export function requiredMembers(values: (string | undefined)[], count: number): string[] {
  for (const [index, role] of roles.entries()) {
    if (index < count && !values[index]) throw new Error(`Missing required option --${role}`);
    if (index >= count && values[index] !== undefined) throw new Error(`--${role} is not configured for this room`);
  }
  return values.slice(0, count) as string[];
}

function compareGrant(grant: Grant): string {
  return JSON.stringify([grant.master, grant.relay, grant.agentId, grant.instanceId, grant.nonce, grant.expiresAt]);
}

function compareProof(proof: Proof): string {
  return JSON.stringify([compareGrant(proof.grant), proof.publicKey, proof.signature]);
}

function sameManifest(a: Manifest, b: Manifest): boolean {
  return a.body === b.body && a.signature === b.signature;
}

function newAdmin(relay: string, members: number, fallbackDays: number | undefined, retention: Retention): Admin {
  const master = generateSigningKeyPair();
  const admin = randomBytes(ML_DSA_SEED_BYTES);
  const revoker = randomBytes(ML_DSA_SEED_BYTES);
  try {
    const makeGrant = (): Grant => ({
      master: encode(master.publicKey), relay, agentId: randomId(), instanceId: randomId(), nonce: randomId(),
      expiresAt: nowSeconds() + 3600,
    });
    return {
      masterSeed: encode(master.privateSeed), adminSeed: encode(admin), revokerSeed: encode(revoker),
      grants: Array.from({ length: members }, makeGrant),
      ...(fallbackDays === undefined ? {} : { fallbackDays }),
      ...(retention === 'persistent' ? { retention } : {}),
    };
  } finally {
    master.privateSeed.fill(0);
    admin.fill(0);
    revoker.fill(0);
  }
}

export function initialize(
  db: DatabaseSync, relay: string, output: string, members?: number, fallbackDays?: number, retention?: Retention,
): void {
  const origin = relayOrigin(relay);
  const policy = requireRetention(retention);
  if (!origin.startsWith('http://127.0.0.1:')) throw new Error('Use init --remote with an HTTPS relay');
  const admin = transaction(db, () => {
    requireManualProvisioning(db);
    if (metadata(db, 'hosted:admin') || metadata(db, 'hosted:enrollment')) throw new Error('This is a hosted state directory');
    if (metadata<LocalEnrollment>(db, 'enrollment')) throw new Error('This is an agent state directory');
    const saved = metadata<Admin>(db, 'admin');
    if (saved) {
      if (saved.grants[0].relay !== origin) throw new Error('This state directory already has a different relay');
      if (members !== undefined && saved.grants.length !== members) throw new Error('This room already has a different member count');
      if (fallbackDays !== undefined && saved.fallbackDays !== fallbackDays) throw new Error('This room already has a different fallback policy');
      if (retention !== undefined && (saved.retention ?? 'ephemeral') !== policy) throw new Error('This room already has a different retention policy');
      return saved;
    }
    const created = newAdmin(origin, members ?? 2, fallbackDays, policy);
    storeMetadata(db, 'admin', created);
    return created;
  });
  const destination = directory(output, true, true);
  for (const [index, grant] of admin.grants.entries()) writeDocument(join(destination, `${roles[index]}.json`), grant);
}

export function enroll(db: DatabaseSync, source: string, output: string): void {
  const grant = requireGrant(readDocument<unknown>(source));
  if (grant.kind === 'human') throw new Error('A human instance requires a signed hosted enrollment invitation');
  if (grant.coHosted) throw new Error('A co-hosted instance requires a signed hosted enrollment invitation');
  if (!grant.relay.startsWith('http://127.0.0.1:')) throw new Error('Use a signed hosted enrollment invite with an HTTPS relay');
  const enrollment = transaction(db, () => {
    requireManualProvisioning(db);
    if (metadata(db, 'hosted:admin') || metadata(db, 'hosted:enrollment')) throw new Error('This is a hosted state directory');
    if (metadata<Admin>(db, 'admin')) throw new Error('This is an administrator state directory');
    const saved = metadata<LocalEnrollment>(db, 'enrollment');
    if (saved) {
      if (compareGrant(grant) !== compareGrant(saved.proof.grant)) {
        throw new Error('This state directory already has a different enrollment');
      }
      return saved;
    }
    const seed = randomBytes(ML_DSA_SEED_BYTES);
    try {
      const created = { seed: encode(seed), proof: prove(grant, seed, nowSeconds()) };
      storeMetadata(db, 'enrollment', created);
      return created;
    } finally {
      seed.fill(0);
    }
  });
  console.error(`Enrollment key SHA-256 ${fingerprint(decode(enrollment.proof.publicKey, 1952))}`);
  writeDocument(output, enrollment.proof);
}

export async function approve(db: DatabaseSync, sources: (string | undefined)[], output: string): Promise<void> {
  const admin = metadata<Admin>(db, 'admin');
  if (!admin) throw new Error('Initialize administrator state first');
  const proofs = requiredMembers(sources, admin.grants.length).map((source) => requireProof(readDocument<unknown>(source)));
  const matching = proofs.map(compareProof);
  const checked = (approved: Approval): Manifest => {
    if (approved.proofs.some((proof, index) => proof !== matching[index])) {
      throw new Error('This administrator state already approved different proofs');
    }
    return approved.manifest;
  };
  const saved = metadata<Approval>(db, 'approval');
  let manifest: Manifest;
  if (saved) {
    manifest = checked(saved);
  } else {
    const seeds = [admin.masterSeed, admin.adminSeed, admin.revokerSeed].map((seed) => decode(seed, ML_DSA_SEED_BYTES));
    try {
      const issued = await issue(seeds[0], seeds[1], seeds[2], admin.grants, proofs, nowSeconds(), admin.fallbackDays, admin.retention);
      manifest = transaction(db, () => {
        const concurrent = metadata<Approval>(db, 'approval');
        if (concurrent) return checked(concurrent);
        storeMetadata(db, 'approval', { proofs: matching, manifest: issued });
        return issued;
      });
    } finally {
      for (const seed of seeds) seed.fill(0);
    }
  }
  for (const [index] of proofs.entries()) {
    const role = roles[index];
    const name = role[0].toUpperCase() + role.slice(1);
    console.error(`${name} key SHA-256 ${fingerprint(decode(proofs[index].publicKey, 1952))}`);
  }
  writeDocument(output, manifest);
}

export function requireEnrollment(db: DatabaseSync): Enrollment {
  const enrollment = metadata<HostedEnrollment>(db, 'hosted:enrollment') ?? metadata<LocalEnrollment>(db, 'enrollment');
  if (!enrollment) throw new Error('Enroll this instance first');
  if (enrollment.hosted && enrollment.invite) throw new Error('Resume hosted enrollment before using this instance');
  return enrollment;
}

export async function loadRoom(manifest: Manifest, enrollment: Enrollment, now: number): Promise<Room> {
  const room = await verifyRoom(manifest, now, enrollment.proof);
  if (relayOrigin(room.relay) !== relayOrigin(enrollment.proof.grant.relay)) {
    throw new Error('Room relay does not match the enrollment grant');
  }
  return room;
}

export function requireAlias(alias: string): void {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(alias)) throw new Error('Invalid room alias');
}

export function pinRoom(db: DatabaseSync, room: Room, manifest: Manifest, alias: string, assertCurrent?: () => void): void {
  requireAlias(alias);
  transaction(db, () => {
    assertCurrent?.();
    const existing = db.prepare('SELECT * FROM rooms WHERE alias = ? OR id = ?').all(alias, room.id) as unknown as PinnedRoom[];
    if (existing.length !== 0) {
      if (existing.length !== 1 || existing[0].alias !== alias || existing[0].id !== room.id
        || !sameManifest(JSON.parse(existing[0].manifest) as Manifest, manifest)) {
        throw new Error('Room ID, alias or manifest already pinned differently');
      }
      return;
    }
    db.prepare('INSERT INTO rooms (id, alias, manifest) VALUES (?, ?, ?)').run(room.id, alias, JSON.stringify(manifest));
  });
}

export async function acceptRoom(db: DatabaseSync, enrollment: LocalEnrollment, source: string, alias: string) {
  requireAlias(alias);
  const manifest = readDocument<Manifest>(source);
  const room = await loadRoom(manifest, enrollment, nowSeconds());
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  try {
    const keys = generateSigningKeyPair(seed);
    keys.privateSeed.fill(0);
    if (encode(keys.publicKey) !== enrollment.proof.publicKey) throw new Error('Saved seed does not match the approved key');
  } finally {
    seed.fill(0);
  }
  pinRoom(db, room, manifest, alias);
  return { room, manifest };
}
