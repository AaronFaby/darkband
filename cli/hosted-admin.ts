import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { CLOCK_SKEW, RevocationListFreshnessError, signAdmin } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_PUBLIC_KEY_BYTES, ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { createDirectory, directoryCertificate, directoryDeadlines, directoryMembers, directoryVersion, reviseDirectory, verifyDirectory, type Authority, type Directory } from '../src/directory.ts';
import { invite, type Invite } from '../src/enrollment.ts';
import { decode, encode, issueWithAdmin, relayOrigin, requireProof, requireRetention, type Proof, type Retention } from '../src/local.ts';
import { authenticatedHostedRequest, hostedRequest, relayResponseLimit, RelayResponseError, RelayUnavailableError } from './http.ts';
import { fingerprint, nowSeconds, randomId, requiredMembers, roles } from './provision.ts';
import { directory, metadata, readDocument, setMetadata, storeMetadata, transaction, writeDocument } from './state.ts';

interface Admin extends Authority {
  relay: string;
  masterHash: string;
  adminCert: string;
  invites: Invite[];
  fallbackDays?: number;
  retention?: Retention;
}

type Revision = { directory: Directory; certificate?: string; target?: number };

class StagedListCutoffError extends Error {}

const adminKey = 'hosted:admin';
const directoryKey = 'hosted:admin-directory';
const publicationKey = 'hosted:published-version';
const day = 86400;

export function roleIndex(role: string | undefined): number {
  const target = roles.findIndex((name) => name === role);
  if (target === -1) throw new Error('Choose author, reviewer, tester or operator');
  return target;
}

function requireRole(admin: Admin, target: number): void {
  if (!admin.invites[target]) throw new Error(`The ${roles[target]} role is not configured for this room`);
}

function requireAdmin(db: DatabaseSync): Admin {
  const admin = metadata<Admin>(db, adminKey);
  if (!admin) throw new Error('Initialize hosted administrator state with init --remote first');
  return admin;
}

function requireUnused(db: DatabaseSync): void {
  if (metadata(db, 'admin') || metadata(db, 'enrollment') || metadata(db, 'hosted:enrollment')) {
    throw new Error('This state directory already serves another Darkband role');
  }
}

export async function initializeHosted(
  db: DatabaseSync, workspace: string, origin: string, output: string, members?: number, fallbackDays?: number, retention?: Retention,
): Promise<void> {
  const relay = relayOrigin(origin);
  const policy = requireRetention(retention);
  const destination = directory(output, true, true);
  if (destination === workspace) throw new Error('Choose a grant output directory separate from administrator state');
  const masterPath = join(workspace, 'master.json');
  const setup = transaction<{ admin?: Admin; masterSeed?: string }>(db, () => {
    requireUnused(db);
    const saved = metadata<Admin>(db, adminKey);
    if (saved) return { admin: saved };
    if (existsSync(masterPath)) return readDocument<{ masterSeed: string }>(masterPath);
    const master = generateSigningKeyPair();
    try {
      const record = { masterSeed: encode(master.privateSeed) };
      writeDocument(masterPath, record);
      return record;
    } finally {
      master.privateSeed.fill(0);
    }
  });
  let admin = setup.admin;
  if (!admin) {
    const seed = decode(setup.masterSeed!, ML_DSA_SEED_BYTES);
    const master = generateSigningKeyPair(seed);
    const administrator = generateSigningKeyPair();
    const revoker = generateSigningKeyPair();
    try {
      const now = nowSeconds();
      const masterHash = fingerprint(master.publicKey);
      const validFrom = Math.max(0, now - CLOCK_SKEW);
      const adminCert = await signAdmin(seed, {
        publicKey: administrator.publicKey, serial: decode(randomId()), validFrom, expiresAt: validFrom + 365 * day,
      });
      const makeInvite = () => invite({
        master: encode(master.publicKey), relay, agentId: randomId(), instanceId: randomId(), nonce: randomId(), expiresAt: now + 3600,
      }, seed);
      const created: Admin = {
        relay, masterHash, adminCert: encode(adminCert), adminSeed: encode(administrator.privateSeed),
        revokerSeed: encode(revoker.privateSeed), invites: Array.from({ length: members ?? 2 }, makeInvite),
        ...(fallbackDays === undefined ? {} : { fallbackDays }),
        ...(policy === 'persistent' ? { retention: policy } : {}),
      };
      admin = transaction(db, () => {
        requireUnused(db);
        const saved = metadata<Admin>(db, adminKey);
        if (saved) return saved;
        storeMetadata(db, adminKey, created);
        return created;
      });
    } finally {
      for (const privateSeed of [seed, master.privateSeed, administrator.privateSeed, revoker.privateSeed]) privateSeed.fill(0);
    }
  }
  if (admin.relay !== relay) throw new Error('This state directory already has a different relay');
  if (members !== undefined && admin.invites.length !== members) throw new Error('This room already has a different member count');
  if (fallbackDays !== undefined && admin.fallbackDays !== fallbackDays) throw new Error('This room already has a different fallback policy');
  if (retention !== undefined && (admin.retention ?? 'ephemeral') !== policy) throw new Error('This room already has a different retention policy');
  for (const [index, invite] of admin.invites.entries()) writeDocument(join(destination, `${roles[index]}.json`), invite);
  console.error(`Organization master key SHA-256 ${admin.masterHash}`);
  console.error(`Keep ${masterPath} offline after initialization`);
}

async function enrollmentProofs(admin: Admin): Promise<(Proof | null)[]> {
  const { proofs } = await authenticatedHostedRequest(admin.relay, 'pending',
    { invites: admin.invites, adminCert: admin.adminCert }, admin.adminSeed, nowSeconds());
  if (!Array.isArray(proofs) || proofs.length !== admin.invites.length) throw new Error('Invalid pending enrollment response');
  return proofs.map((value: unknown, index) => {
    if (value === null) return null;
    const proof = requireProof(value);
    if (JSON.stringify(proof.grant) !== JSON.stringify(admin.invites[index].grant)) {
      throw new Error('Enrollment proof does not match its issued grant');
    }
    return proof;
  });
}

function publicKeyFingerprint(publicKey: string): string {
  return fingerprint(decode(publicKey, ML_DSA_PUBLIC_KEY_BYTES));
}

export async function pending(db: DatabaseSync): Promise<void> {
  const proofs = await enrollmentProofs(requireAdmin(db));
  console.log(JSON.stringify(proofs.map((proof, index) => ({
    role: roles[index], ...(proof ? {
      agent_id: proof.grant.agentId, instance_id: proof.grant.instanceId,
      fingerprint: publicKeyFingerprint(proof.publicKey),
    } : { status: 'awaiting_enrollment' }),
  }))));
}

export async function deny(db: DatabaseSync, target: number): Promise<void> {
  const admin = requireAdmin(db);
  requireRole(admin, target);
  const result = await authenticatedHostedRequest(admin.relay, 'deny',
    { invites: admin.invites, target, adminCert: admin.adminCert }, admin.adminSeed, nowSeconds());
  if (result.ok !== true) {
    throw new Error('Invalid enrollment denial response');
  }
}

function wantedDirectory(db: DatabaseSync): Directory {
  const current = metadata<Directory>(db, directoryKey);
  if (!current) throw new Error('Approve hosted enrollment first');
  return current;
}

export async function publishHosted(db: DatabaseSync): Promise<void> {
  const admin = requireAdmin(db);
  for (;;) {
    const directory = wantedDirectory(db);
    const version = directoryVersion(directory);
    if ((metadata<number>(db, publicationKey) ?? 0) >= version) return;
    const now = nowSeconds();
    try {
      await verifyDirectory(directory, admin.masterHash, now);
      const output = await hostedRequest(admin.relay, 'publish', { directory });
      if (output.ok !== true || output.version !== version) throw new Error('Invalid directory publication response');
    } catch (error) {
      if (directoryVersion(wantedDirectory(db)) > version) continue;
      if ((metadata<number>(db, publicationKey) ?? 0) >= version) return;
      if (error instanceof RevocationListFreshnessError && now >= directoryDeadlines(directory).list - CLOCK_SKEW) {
        throw new StagedListCutoffError('The staged revocation list reached its cutoff. Run refresh to sign and publish the latest state', { cause: error });
      }
      throw error;
    }
    transaction(db, () => {
      if ((metadata<number>(db, publicationKey) ?? 0) < version) setMetadata(db, publicationKey, version);
    });
  }
}

export async function approveHosted(db: DatabaseSync, confirmed: (string | undefined)[]): Promise<void> {
  const admin = requireAdmin(db);
  const expected = requiredMembers(confirmed, admin.invites.length);
  const check = (members: { publicKey: string }[]) => {
    for (const [index, member] of members.entries()) {
      if (publicKeyFingerprint(member.publicKey) !== expected[index]) throw new Error(`Confirmed ${roles[index]} fingerprint does not match`);
    }
  };
  const current = metadata<Directory>(db, directoryKey);
  if (current) {
    check(directoryMembers(current));
  } else {
    const proofs = await enrollmentProofs(admin);
    if (proofs.some((proof) => proof === null)) throw new Error('All configured agents must submit enrollment proofs first');
    const approved = proofs as Proof[];
    check(approved);
    const adminSeed = decode(admin.adminSeed, ML_DSA_SEED_BYTES);
    const revokerSeed = decode(admin.revokerSeed, ML_DSA_SEED_BYTES);
    try {
      const now = nowSeconds();
      const manifest = await issueWithAdmin(decode(admin.adminCert), adminSeed, revokerSeed,
        admin.invites.map(({ grant }) => grant), approved, now, admin.fallbackDays, admin.retention);
      const issued = await createDirectory(manifest, admin, now);
      transaction(db, () => {
        const concurrent = metadata<Directory>(db, directoryKey);
        if (concurrent) check(directoryMembers(concurrent));
        else storeMetadata(db, directoryKey, issued);
      });
    } finally {
      adminSeed.fill(0);
      revokerSeed.fill(0);
    }
  }
  await publishHosted(db);
}

async function revise(db: DatabaseSync, action: Parameters<typeof reviseDirectory>[2], target?: number, output?: string): Promise<Revision> {
  const admin = requireAdmin(db);
  if (target !== undefined) requireRole(admin, target);
  const id = output ? `hosted:renewal:${output}` : action === 'revoke' ? `hosted:revoked:${target}` : undefined;
  const readRevision = () => {
    const saved = id ? metadata<Revision>(db, id) : undefined;
    if (output && id) {
      if (saved && saved.target !== target) {
        throw new Error('That renewal path belongs to another instance');
      }
      if (!saved && existsSync(output)) throw new Error('Choose a new path for the renewal document');
    }
    return saved;
  };
  for (;;) {
    const saved = transaction(db, readRevision);
    if (saved) return saved;
    const previous = wantedDirectory(db);
    const directory = await reviseDirectory(previous, admin, action, target, nowSeconds());
    const revision: Revision = action === 'renew' && target !== undefined
      ? { directory, target, certificate: directoryCertificate(directory, target) } : { directory };
    const committed = transaction(db, () => {
      const concurrent = readRevision();
      if (concurrent) return concurrent;
      if (directoryVersion(wantedDirectory(db)) !== directoryVersion(previous)) return undefined;
      setMetadata(db, directoryKey, revision.directory);
      if (id) storeMetadata(db, id, revision);
      return revision;
    });
    if (committed) return committed;
  }
}

export async function renewHosted(db: DatabaseSync, target: number, output: string): Promise<void> {
  const admin = requireAdmin(db);
  const file = resolve(output);
  directory(dirname(file));
  const id = `hosted:renewal:${file}`;
  const issued = await revise(db, 'renew', target, file);
  for (;;) {
    await publishHosted(db);
    const current = wantedDirectory(db);
    const now = nowSeconds();
    const room = await verifyDirectory(current, admin.masterHash, now);
    const member = room.peers[target];
    if (encode(member.chain.instance) !== issued.certificate) throw new Error('A later certificate has already replaced this renewal');
    await room.trust.verify(member.chain, member.agentId, member.instanceId, now);
    const written = transaction(db, () => {
      const version = directoryVersion(current);
      if (directoryVersion(wantedDirectory(db)) !== version || (metadata<number>(db, publicationKey) ?? 0) < version) return false;
      const saved = metadata<Directory>(db, id + ':document') ?? current;
      setMetadata(db, id + ':document', saved);
      writeDocument(file, { instance_id: admin.invites[target].grant.instanceId, certificate: issued.certificate, directory: saved },
        relayResponseLimit * 2);
      return true;
    });
    if (written) return;
  }
}

export async function revokeHosted(db: DatabaseSync, target: number): Promise<void> {
  await revise(db, 'revoke', target);
  await publishHosted(db);
}

export async function setSenderQuarantine(db: DatabaseSync, target: number, action: 'quarantine' | 'release'): Promise<void> {
  await revise(db, action, target);
  await publishHosted(db);
}

export async function refreshHosted(db: DatabaseSync, follow: boolean): Promise<void> {
  for (;;) {
    await revise(db, 'refresh');
    for (;;) {
      try {
        await publishHosted(db);
        break;
      } catch (error) {
        const stale = error instanceof StagedListCutoffError
          || (error instanceof RelayResponseError && error.status === 403 && error.code === 'stale_directory');
        if (!follow || !(stale || error instanceof RelayUnavailableError)) throw error;
        await sleep(5000);
        const cutoff = directoryDeadlines(wantedDirectory(db)).list - CLOCK_SKEW;
        if (stale || cutoff - nowSeconds() < 3600) await revise(db, 'refresh');
      }
    }
    if (!follow) return;
    await sleep(12 * 3600 * 1000);
  }
}
