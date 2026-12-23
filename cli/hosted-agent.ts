import { randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { certificateMetadata, CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../src/crypto/identity.ts';
import { ML_DSA_PUBLIC_KEY_BYTES, ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { directoryCertificate, directoryDeadlines, directoryRoom, sameDirectory, serialOrder, verifyDirectory, type Directory } from '../src/directory.ts';
import { verifyInvite, type Invite } from '../src/enrollment.ts';
import { decode, encode, prove, requireGrant, type Proof, type Room } from '../src/local.ts';
import { authenticatedHostedRequest, directoryResponseLimit, RelayResponseError, RelayUnavailableError } from './http.ts';
import { fingerprint, nowSeconds, pinRoom, requireAlias } from './provision.ts';
import { metadata, readDocument, requireManualProvisioning, setMetadata, storeMetadata, transaction } from './state.ts';

export interface HostedEnrollment {
  hosted: true;
  seed: string;
  proof: Proof;
  masterHash: string;
  alias: string;
  invite?: Invite;
  installed?: string;
  autoRenew?: true;
}

export const defaultHostedAlias = 'code-review';

const enrollmentKey = 'hosted:enrollment';
const expiredMessage = 'Instance certificate expired. Ask the administrator to review and renew this instance individually.';
const directoryKey = 'hosted:accepted-directory';

export class CertificateInstallRequiredError extends Error {
  constructor() {
    super('A new instance certificate is available. Run darkband cert install with the renewal file');
  }
}

export class HostedDirectoryChangedError extends RelayUnavailableError {}

export function hostedEnrollment(db: DatabaseSync): HostedEnrollment | undefined {
  return metadata<HostedEnrollment>(db, enrollmentKey);
}

function sameInvite(a: Invite, b: Invite): boolean {
  return a.signature === b.signature && a.adminCert === b.adminCert
    && JSON.stringify(requireGrant(a.grant)) === JSON.stringify(requireGrant(b.grant));
}

function checkOrigin(room: Room, enrollment: HostedEnrollment): number {
  if (room.relay !== enrollment.proof.grant.relay) throw new Error('Hosted directory relay does not match the enrollment grant');
  const own = room.peers.findIndex((peer) => encode(peer.instanceId) === enrollment.proof.grant.instanceId);
  if (own === -1) throw new Error('Enrollment does not identify a hosted room member');
  return own;
}

class StaleDirectoryError extends RelayUnavailableError {
  constructor(cause: RevocationListFreshnessError) {
    super(cause);
    this.message = 'Revocation list is not current. Check the clock and ask the administrator to run darkband refresh. Keep this profile.';
  }
}

function retryStaleList(error: unknown): never {
  if (error instanceof RevocationListFreshnessError) throw new StaleDirectoryError(error);
  throw error;
}

async function applyDirectory(
  db: DatabaseSync, enrollment: HostedEnrollment, candidate: Directory, install?: 'bootstrap' | 'renewal' | 'observe',
): Promise<{ room: Room; directory: Directory; assertCurrent: () => void }> {
  for (;;) {
    const previous = metadata<Directory>(db, directoryKey);
    const now = nowSeconds();
    const room = await verifyDirectory(candidate, enrollment.masterHash, now, previous, enrollment.proof).catch(retryStaleList);
    const own = checkOrigin(room, enrollment);
    const member = room.peers[own];
    const certificate = encode(member.chain.instance);
    const requireCurrentEnrollment = () => {
      const saved = hostedEnrollment(db);
      if (!saved || saved.proof.signature !== enrollment.proof.signature) throw new Error('Hosted enrollment changed');
      if (saved.installed && saved.installed !== certificate && serialOrder(certificateMetadata(member.chain.instance).serial,
        certificateMetadata(decode(saved.installed)).serial) <= 0) {
        throw new Error('Certificate installation would roll back the active certificate');
      }
      return saved;
    };
    const accepted = transaction(db, () => {
      if (!sameDirectory(previous, metadata<Directory>(db, directoryKey))) return false;
      requireCurrentEnrollment();
      if (!sameDirectory(previous, candidate)) setMetadata(db, directoryKey, candidate);
      return true;
    });
    if (!accepted) continue;

    // Record verified denials before failing authorization.
    if (room.trust.revocations?.deniedInstanceIds.some((id) => encode(id) === enrollment.proof.grant.instanceId)) {
      throw new RevokedCertificateError('Revoked instance. Contact your administrator.');
    }
    const verified = await room.trust.verify(member.chain, member.agentId, member.instanceId, nowSeconds()).catch((error: unknown) => {
      if (error instanceof CertificateValidityError && nowSeconds() >= certificateMetadata(member.chain.instance).expiresAt) {
        throw new CertificateValidityError(expiredMessage);
      }
      return retryStaleList(error);
    });
    const assertValidity = () => {
      const current = nowSeconds();
      if (current >= room.cutoff) throw new RelayUnavailableError(new Error('The signed revocation list is at its freshness cutoff'));
      if (current >= verified.expiresAt) throw new CertificateValidityError(expiredMessage);
    };
    const authorized = transaction(db, () => {
      if (!sameDirectory(candidate, metadata<Directory>(db, directoryKey))) return false;
      assertValidity();
      const saved = requireCurrentEnrollment();
      if (install !== 'observe' && saved.installed !== certificate) {
        if (install === 'renewal' || (install === 'bootstrap' && saved.invite)
          || (!saved.invite && saved.installed && saved.autoRenew === true)) {
          setMetadata(db, enrollmentKey, { ...saved, installed: certificate });
        } else {
          throw new CertificateInstallRequiredError();
        }
      }
      return true;
    });
    if (!authorized) continue;

    const assertCurrent = () => {
      const saved = hostedEnrollment(db);
      if (saved?.proof.signature !== enrollment.proof.signature || saved.installed !== certificate) {
        throw new HostedDirectoryChangedError(new Error('The installed certificate changed during this operation. Retry with current trust'));
      }
      if (!sameDirectory(candidate, metadata<Directory>(db, directoryKey))) {
        throw new HostedDirectoryChangedError(new Error('The verified directory changed during this operation. Retry with current trust'));
      }
      assertValidity();
    };
    return { room, directory: candidate, assertCurrent };
  }
}

export function setCertificateAutoRenew(db: DatabaseSync, enrollment: HostedEnrollment, enable: boolean): void {
  transaction(db, () => {
    const saved = hostedEnrollment(db);
    if (!saved || saved.proof.signature !== enrollment.proof.signature || saved.invite || !saved.installed) {
      throw new Error('Complete hosted enrollment before changing certificate installation settings');
    }
    const { autoRenew, ...retained } = saved;
    if ((autoRenew === true) !== enable) setMetadata(db, enrollmentKey, enable ? { ...retained, autoRenew: true } : retained);
  });
}

export async function currentHostedRoom(db: DatabaseSync, enrollment: HostedEnrollment) {
  const read = async () => applyDirectory(db, enrollment, await fetchDirectory(enrollment) as Directory);
  try {
    return await read();
  } catch (error) {
    // Retry only the read, before the caller can perform a protected operation.
    if (!(error instanceof StaleDirectoryError)) throw error;
    await sleep(1000);
    return read();
  }
}

async function fetchDirectory(enrollment: HostedEnrollment) {
  const { directory } = await authenticatedHostedRequest(enrollment.proof.grant.relay, 'directory',
    { proof: enrollment.proof }, enrollment.seed, nowSeconds());
  return directory;
}

export async function enrollHosted(db: DatabaseSync, submitted: Invite, alias: string) {
  requireAlias(alias);
  const grant = requireGrant(submitted?.grant);
  const masterHash = fingerprint(decode(grant.master, ML_DSA_PUBLIC_KEY_BYTES));
  const saved = hostedEnrollment(db);
  if (!saved) await verifyInvite(submitted, masterHash, nowSeconds());
  const enrollment = transaction(db, () => {
    requireManualProvisioning(db);
    if (metadata(db, 'admin') || metadata(db, 'hosted:admin') || metadata(db, 'enrollment')) {
      throw new Error('This state directory already serves another Darkband role');
    }
    const concurrent = hostedEnrollment(db);
    if (concurrent) {
      if (masterHash !== concurrent.masterHash || JSON.stringify(grant) !== JSON.stringify(concurrent.proof.grant)
        || (concurrent.invite && !sameInvite(submitted, concurrent.invite)) || alias !== concurrent.alias) {
        throw new Error('This state directory already has a different enrollment or alias');
      }
      return concurrent;
    }
    const seed = randomBytes(ML_DSA_SEED_BYTES);
    try {
      const created: HostedEnrollment = {
        hosted: true, autoRenew: true, masterHash, alias, seed: encode(seed), proof: prove(grant, seed, nowSeconds()), invite: submitted,
      };
      storeMetadata(db, enrollmentKey, created);
      return created;
    } finally {
      seed.fill(0);
    }
  });
  console.error(`Enrollment key SHA-256 ${fingerprint(decode(enrollment.proof.publicKey, ML_DSA_PUBLIC_KEY_BYTES))}`);
  if (grant.kind === 'human') console.error('Enrollment kind human');
  console.error(`Enrollment hosting ${grant.coHosted ? 'co-hosted' : 'independent'}`);
  let candidate: unknown;
  let expiredByRelay = false;
  for (;;) {
    if (enrollment.invite && !expiredByRelay && nowSeconds() < grant.expiresAt) {
      try {
        const result = await authenticatedHostedRequest(grant.relay, 'enroll',
          { invite: enrollment.invite, proof: enrollment.proof }, enrollment.seed, nowSeconds());
        if (result.status === 'approved') {
          candidate = result.directory;
          break;
        }
        if (result.status !== 'pending') throw new Error('Invalid hosted enrollment response');
      } catch (error) {
        if (error instanceof RelayResponseError && error.status === 403 && error.code === 'enrollment_expired') {
          expiredByRelay = true;
          continue;
        }
        if (!(error instanceof RelayUnavailableError)) throw error;
      }
      await sleep(1000);
    } else {
      try {
        candidate = await fetchDirectory(enrollment);
      } catch (error) {
        if (error instanceof RelayResponseError && error.status === 404 && error.code === 'unknown_enrollment'
          && (expiredByRelay || nowSeconds() >= grant.expiresAt)) {
          throw new Error('Enrollment grant expired before approval', { cause: error });
        }
        throw error;
      }
      break;
    }
  }
  const context = await applyDirectory(db, enrollment, candidate as Directory, enrollment.invite ? 'bootstrap' : undefined);
  pinRoom(db, context.room, context.directory.manifest, alias, context.assertCurrent);
  return { ...context, enrollment };
}

export function finishHostedEnrollment(db: DatabaseSync, enrollment: HostedEnrollment, assertCurrent: () => void): void {
  transaction(db, () => {
    assertCurrent();
    const saved = hostedEnrollment(db);
    if (!saved || saved.proof.signature !== enrollment.proof.signature) throw new Error('Hosted enrollment changed');
    const { invite, ...retained } = saved;
    if (invite) setMetadata(db, enrollmentKey, retained);
  });
}

export async function installCertificate(db: DatabaseSync, enrollment: HostedEnrollment, source: string): Promise<void> {
  if (enrollment.invite || !enrollment.installed) throw new Error('Complete hosted enrollment before installing certificates');
  const input = readDocument<{ instance_id: string; certificate: string; directory: Directory }>(source, directoryResponseLimit);
  if (!input || Object.keys(input).length !== 3 || typeof input.certificate !== 'string' || !Object.hasOwn(input, 'directory')) {
    throw new Error('Invalid renewal document');
  }
  if (input.instance_id !== enrollment.proof.grant.instanceId) throw new Error('Renewal document is for another instance');
  const deadlines = directoryDeadlines(input.directory);
  const original = await verifyDirectory(input.directory, enrollment.masterHash, deadlines.issuedAt, undefined, enrollment.proof);
  const own = checkOrigin(original, enrollment);
  if (input.certificate !== encode(original.peers[own].chain.instance)) throw new Error('Renewal document does not match its signed certificate');
  const candidate = await fetchDirectory(enrollment) as Directory;
  if (directoryRoom(candidate) !== original.id) throw new Error('Relay directory does not match the renewal room');
  if (input.certificate !== directoryCertificate(candidate, own)) {
    await applyDirectory(db, enrollment, candidate, 'observe');
    throw new Error('Certificate installation would roll back the active certificate');
  }
  if (!sameDirectory(candidate, input.directory)) {
    await verifyDirectory(candidate, enrollment.masterHash, nowSeconds(), input.directory, enrollment.proof).catch(retryStaleList);
  }
  await applyDirectory(db, enrollment, candidate, 'renewal');
}
