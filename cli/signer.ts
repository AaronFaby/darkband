import { readdirSync } from 'node:fs';
import { relative, resolve } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { CLOCK_SKEW } from '../src/crypto/identity.ts';
import { directoryBaseline, directoryDeadlines, directoryVersion, refreshDirectory, sameDirectory, verifyDirectory, type Directory } from '../src/directory.ts';
import { hostedRequest, RelayResponseError, RelayUnavailableError } from './http.ts';
import { nowSeconds } from './provision.ts';
import { attachSignerDatabase, directory, metadata, openState, setMetadata, storeMetadata, transaction } from './state.ts';

export const directoryKey = 'hosted:admin-directory';
export const publicationKey = 'hosted:published-version';
export const enrollmentPublicationKey = 'hosted:sibling-publication';
const rotationClaimKey = 'hosted:rotation-claim';
const bindingKey = 'hosted:signer-workspace';
const identityKey = 'signer:identity';
const interval = 12 * 3600;
const attached = new WeakMap<DatabaseSync, string>();
type Identity = { masterHash: string; relay: string; revokerSeed: string };
type SharedKey = typeof directoryKey | typeof publicationKey | typeof enrollmentPublicationKey;

function attach(db: DatabaseSync, workspace: string) {
  if (attached.get(db) === workspace) return;
  if (db.isTransaction) throw new Error('Signer state was bound during this operation. Retry the administrator command');
  attachSignerDatabase(db, workspace);
  attached.set(db, workspace);
}

export function connectBoundSigner(db: DatabaseSync) {
  const workspace = metadata<string>(db, bindingKey);
  if (workspace === undefined) return false;
  attach(db, workspace);
  const admin = metadata<Identity>(db, 'hosted:admin');
  const signer = metadata<Identity>(db, identityKey, 'signer');
  if (!admin || !signer || admin.masterHash !== signer.masterHash || admin.relay !== signer.relay || admin.revokerSeed !== signer.revokerSeed) {
    throw new Error('The attached signer state does not match this hosted administrator');
  }
  return true;
}

export function adminDirectoryState<T>(db: DatabaseSync, key: SharedKey): T | undefined {
  if (!connectBoundSigner(db)) return metadata<T>(db, key);
  const row = db.prepare(`SELECT
    (SELECT value FROM main.metadata WHERE name = ?) AS local,
    (SELECT value FROM signer.metadata WHERE name = ?) AS shared,
    (SELECT value FROM main.metadata WHERE name = ?) AS floor`).get(key, key, publicationKey)!;
  const local = row.local === null ? undefined : JSON.parse(String(row.local)) as T;
  const shared = row.shared === null ? undefined : JSON.parse(String(row.shared)) as T;
  if (key === enrollmentPublicationKey) {
    if (!sameDirectory(local as Directory | undefined, shared as Directory | undefined)) {
      throw new Error('Signer state enrollment draft differs from administrator state');
    }
  } else if (key === directoryKey) {
    const snapshot = shared as Directory | undefined;
    const floor = row.floor === null ? 0 : Number(row.floor);
    if (!snapshot || !sameDirectory(local as Directory | undefined, directoryBaseline(snapshot)) || directoryVersion(snapshot) < floor) {
      throw new Error('Signer state directory differs from the administrator baseline or rolled back');
    }
  } else {
    const snapshot = adminDirectoryState<Directory>(db, directoryKey)!;
    const adminVersion = directoryVersion(directoryBaseline(snapshot));
    // A signer receipt cannot attest to the administrator's newest change.
    if (Number(local ?? 0) < adminVersion) return local;
    if (!Number.isSafeInteger(shared) || Number(shared) < Number(local ?? 0) || Number(shared) > directoryVersion(snapshot)) {
      throw new Error('Signer state has an invalid publication revision');
    }
  }
  return shared;
}

export function setAdminDirectoryState(db: DatabaseSync, key: SharedKey, value: Directory | number) {
  const shared = connectBoundSigner(db);
  if (shared) {
    const local = key === directoryKey ? directoryBaseline(value as Directory) : value;
    setMetadata(db, key, local);
    if (key !== publicationKey || Number(value) > (metadata<number>(db, publicationKey, 'signer') ?? 0)) {
      setMetadata(db, key, value, 'signer');
    }
  } else {
    setMetadata(db, key, value);
  }
}

export function clearAdminEnrollmentDraft(db: DatabaseSync) {
  if (connectBoundSigner(db)) db.prepare('DELETE FROM signer.metadata WHERE name = ?').run(enrollmentPublicationKey);
  db.prepare('DELETE FROM metadata WHERE name = ?').run(enrollmentPublicationKey);
}

export class PendingRotationError extends Error {
  constructor() {
    super('Run admin install to finish the pending administrator rotation');
  }
}

export function requireNoRotationClaim(db: DatabaseSync) {
  if (rotationClaim(db)) throw new PendingRotationError();
}

export function rotationClaim(db: DatabaseSync) {
  return metadata<string | true>(db, rotationClaimKey);
}

export function setRotationClaim(db: DatabaseSync, claim?: string) {
  const schemas = connectBoundSigner(db) ? ['main', 'signer'] as const : ['main'] as const;
  for (const schema of schemas) {
    if (claim !== undefined) setMetadata(db, rotationClaimKey, claim, schema);
    else db.prepare(`DELETE FROM ${schema}.metadata WHERE name = ?`).run(rotationClaimKey);
  }
}

export async function initializeSigner(db: DatabaseSync, workspace: string, output: string): Promise<void> {
  const admin = metadata<Identity>(db, 'hosted:admin');
  if (!admin) throw new Error('Initialize hosted administrator state with init --remote first');
  const { masterHash, relay, revokerSeed } = admin;
  const snapshot = metadata<Directory>(db, directoryKey);
  if (!snapshot) throw new Error('Approve hosted enrollment before initializing a signer');
  if (directoryDeadlines(snapshot).eventDriven) throw new Error('Event-driven revocation does not use a refresh signer workspace');
  const contains = (parent: string, child: string) => {
    const path = relative(parent, child);
    return path !== '..' && !path.startsWith('../');
  };
  const requireSeparate = (path: string) => {
    if (contains(workspace, path) || contains(path, workspace)) {
      throw new Error('Choose a signer state directory separate from administrator state');
    }
  };
  requireSeparate(resolve(output));
  const destination = directory(output, true, true);
  requireSeparate(destination);
  const stateFiles = ['state.sqlite', 'state.sqlite-journal', 'state.sqlite-shm', 'state.sqlite-wal'];
  if (readdirSync(destination).some((file) => !stateFiles.includes(file))) {
    throw new Error('Signer requires a dedicated state directory without unrelated files');
  }
  const existing = metadata<string>(db, bindingKey);
  if (existing !== undefined) {
    if (existing !== destination) throw new Error('The administrator already has a bound signer state directory');
    adminDirectoryState(db, directoryKey);
    return;
  }
  await verifyDirectory(snapshot, masterHash, directoryDeadlines(snapshot).issuedAt);
  openState(destination, 'signer').close();
  attach(db, destination);
  transaction(db, () => {
    requireNoRotationClaim(db);
    if (metadata(db, bindingKey)) throw new Error('The administrator already has a bound signer state directory');
    if (!sameDirectory(snapshot, metadata(db, directoryKey)) || metadata(db, enrollmentPublicationKey)
      || metadata(db, publicationKey) !== directoryVersion(snapshot)) {
      throw new Error('Run publish to resolve the staged directory before initializing a signer');
    }
    storeMetadata(db, identityKey, { masterHash, relay, revokerSeed }, 'signer');
    storeMetadata(db, directoryKey, snapshot, 'signer');
    storeMetadata(db, publicationKey, directoryVersion(snapshot), 'signer');
    storeMetadata(db, bindingKey, destination);
  });
}

export async function postDirectory(relay: string, snapshot: Directory): Promise<void> {
  const output = await hostedRequest(relay, 'publish', { directory: snapshot }).catch((error: unknown) => {
    if (error instanceof RelayResponseError && error.status === 409 && error.code === 'directory_changed') {
      return hostedRequest(relay, 'publish', { directory: snapshot });
    }
    throw error;
  });
  if (output.ok !== true || output.version !== directoryVersion(snapshot)) throw new Error('Invalid directory publication response');
}

class PendingEnrollmentError extends Error {}

async function publishRefresh(db: DatabaseSync, identity: Identity) {
  for (;;) {
    const row = db.prepare(`SELECT
      EXISTS(SELECT 1 FROM metadata WHERE name = ?) AS rotation,
      EXISTS(SELECT 1 FROM metadata WHERE name = ?) AS enrollment,
      (SELECT value FROM metadata WHERE name = ?) AS snapshot,
      (SELECT value FROM metadata WHERE name = ?) AS published`).get(rotationClaimKey, enrollmentPublicationKey, directoryKey, publicationKey)!;
    if (row.rotation) throw new PendingRotationError();
    if (row.enrollment) throw new PendingEnrollmentError('Run administrator publish to finish the pending enrollment');
    if (row.snapshot === null) throw new Error('Signer state does not contain an approved hosted directory');
    const saved = JSON.parse(String(row.snapshot)) as Directory;
    const version = directoryVersion(saved);
    const published = Number(row.published);
    if (!Number.isSafeInteger(published) || published < 1 || published > version) {
      throw new Error('Signer state has an invalid publication revision');
    }
    const now = nowSeconds();
    const { list, signer } = directoryDeadlines(saved);
    const cutoff = list - CLOCK_SKEW;
    let pending = saved;
    if (published === version || now >= cutoff || (list < signer && now + 3600 >= cutoff)) {
      pending = await refreshDirectory(saved, identity.revokerSeed, identity.masterHash, now);
      const committed = transaction(db, () => {
        requireNoRotationClaim(db);
        if (metadata(db, enrollmentPublicationKey) || !sameDirectory(saved, metadata(db, directoryKey))) return false;
        setMetadata(db, directoryKey, pending);
        return true;
      });
      if (!committed) continue;
    } else {
      await verifyDirectory(pending, identity.masterHash, now);
    }
    try {
      requireNoRotationClaim(db);
      if (!sameDirectory(pending, metadata(db, directoryKey)) || metadata(db, enrollmentPublicationKey)) continue;
      await postDirectory(identity.relay, pending);
    } catch (error) {
      if (!sameDirectory(pending, metadata(db, directoryKey))) continue;
      throw error;
    }
    transaction(db, () => {
      const acknowledged = directoryVersion(pending);
      if ((metadata<number>(db, publicationKey) ?? 0) < acknowledged) setMetadata(db, publicationKey, acknowledged);
    });
    return directoryDeadlines(pending).issuedAt;
  }
}

export async function refreshSigner(db: DatabaseSync, follow: boolean): Promise<void> {
  const identity = metadata<Identity>(db, identityKey);
  if (!identity) throw new Error('Initialize a dedicated signer state directory with signer init first');
  for (;;) {
    try {
      const issuedAt = await publishRefresh(db, identity);
      if (!follow) return;
      await sleep(Math.max(0, issuedAt + interval - nowSeconds()) * 1000);
    } catch (error) {
      const stale = error instanceof RelayResponseError && error.status === 403 && error.code === 'stale_directory';
      if (!follow || !(stale || error instanceof RelayUnavailableError || error instanceof PendingEnrollmentError
        || error instanceof PendingRotationError)) throw error;
      await sleep(5000);
    }
  }
}
