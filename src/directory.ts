import { equalBytes } from '@noble/post-quantum/utils.js';
import {
  CERTIFICATE_BYTES, CLOCK_SKEW, COMPACT_INSTANCE_CERTIFICATE_BYTES, MAX_HISTORICAL_AGE, NO_EXPIRY, certificateMetadata, CertificateValidityError,
  compactInstanceCertificate, expandInstanceCertificate, readCertificatePublicKey, readInstanceCoHosted, readInstanceKind,
  RevokedCertificateError, revocationInterval,
  signInstance, signRevocations, signRevocationSigner, Trust, type RevocationFields,
} from './crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_PUBLIC_KEY_BYTES, ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { EnvelopeError } from './crypto/pairwise.ts';
import { decodeField, MAX_RECIPIENTS, parseEnvelopes, requireInteger, utf8, type Envelope } from './crypto/pairwise-wire.ts';
import { decode, encode, fields, readProof, readRoomManifest, requireAgentName, requireProof, verifyRoom, type Manifest, type Proof, type Room } from './local.ts';
import { memberSince, membershipAt, membershipRoot } from './membership.ts';

export type Directory = { manifest: Manifest; body: string; signature: string };
export type Authority = { adminSeed: string; revokerSeed: string; adminCert?: string };

const CONTEXT = 'asm/v1/directory';
const REFRESH_CONTEXT = 'asm/v1/directory-refresh';
const DAY = 86400;
export const MAX_DIRECTORY_INSTANCES = MAX_RECIPIENTS + 1;
export const MAX_DIRECTORY_AGENTS = 64;
export const MAX_DIRECTORY_RECORDS = 256;
const LEGACY_CERTIFICATE_LIMIT = 80;
// Retired devices keep their anchor and renewals inside the verification window.
const RETAINED_CERTIFICATE_LIMIT = 5 * MAX_DIRECTORY_RECORDS;
export const DIRECTORY_WIRE_LIMIT = 16 * 1024 * 1024;
const HISTORY_WINDOW = MAX_HISTORICAL_AGE + 2 * CLOCK_SKEW;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
type Enrollment = { proof: Proof; enrolledAt: number };
// Checkpoint entries occupy the consecutive positions between the first certificate and the retained suffix.
type CertificateCommitment = [hash: string, serial: string, validFrom: number, expiresAt: number];
type Refresh = { version: number; list: string; signature: string };
// Each handover freezes the previous issuer's certificate count for every enrolled instance.
type AdminRotation = { certificate: string; version: number; activatedAt: number; issued: number[] };
type Body = {
  room: string; version: number; signer: string; list: string; certificates: string[][];
  quarantined?: string[]; enrollments?: Enrollment[]; revokedAgents?: string[]; checkpoint?: CertificateCommitment[][];
  refresh?: Refresh; admins?: AdminRotation[];
};
type Genesis = ReturnType<typeof readRoomManifest>['data'];
type HistoricalCertificate = ReturnType<typeof certificateMetadata> & {
  admin: Uint8Array<ArrayBuffer>; record: Uint8Array<ArrayBuffer>;
};
const verified = new WeakMap<Room, { body: string; version: number; history: Map<string, HistoricalCertificate>[] }>();

function copyDirectory(directory: Directory): Directory {
  fields(directory, 'manifest', 'body', 'signature');
  return { ...directory, manifest: { ...directory.manifest } };
}

export function sameDirectory(a: Directory | undefined, b: Directory | undefined): boolean {
  return a === undefined ? b === undefined : a.body === b?.body && a.signature === b?.signature
    && a.manifest.body === b.manifest.body && a.manifest.signature === b.manifest.signature;
}

function directoryBytes({ room, version, signer, list, certificates, quarantined, enrollments, revokedAgents, checkpoint, refresh, admins }: Body) {
  return utf8.encode(JSON.stringify({ room, version, signer, list, certificates, quarantined, enrollments, revokedAgents, checkpoint, refresh, admins }));
}

function directoryBody(directory: Directory): Body {
  fields(directory, 'manifest', 'body', 'signature');
  const bytes = decode(directory.body);
  const parsed = JSON.parse(decoder.decode(bytes));
  const hasQuarantine = Object.hasOwn(parsed ?? {}, 'quarantined');
  const hasEnrollments = Object.hasOwn(parsed ?? {}, 'enrollments');
  const hasRevokedAgents = Object.hasOwn(parsed ?? {}, 'revokedAgents');
  const hasCheckpoint = Object.hasOwn(parsed ?? {}, 'checkpoint');
  const hasRefresh = Object.hasOwn(parsed ?? {}, 'refresh');
  const hasAdmins = Object.hasOwn(parsed ?? {}, 'admins');
  const { room, version, signer, list, certificates, quarantined, enrollments, revokedAgents, checkpoint, refresh, admins } = fields(parsed,
    'room', 'version', 'signer', 'list', 'certificates', ...(hasQuarantine ? ['quarantined'] : []),
    ...(hasEnrollments ? ['enrollments'] : []), ...(hasRevokedAgents ? ['revokedAgents'] : []),
    ...(hasCheckpoint ? ['checkpoint'] : []), ...(hasRefresh ? ['refresh'] : []), ...(hasAdmins ? ['admins'] : []));
  decodeField(room, 32);
  decodeField(signer, CERTIFICATE_BYTES);
  decodeField(list);
  requireInteger(version);
  let delegation: Refresh | undefined;
  if (hasRefresh) {
    const { version: baseVersion, list: baseList, signature } = fields(refresh, 'version', 'list', 'signature');
    requireInteger(baseVersion);
    if (baseVersion < 1 || baseVersion >= version) throw new Error('Invalid directory refresh base revision');
    decodeField(baseList);
    decodeField(signature, ML_DSA_SIGNATURE_BYTES);
    delegation = { version: baseVersion, list: baseList as string, signature: signature as string };
  }
  if (version < 1 || !Array.isArray(certificates) || certificates.length < 1 || certificates.length > MAX_DIRECTORY_RECORDS
    || certificates.some((member) => !Array.isArray(member) || member.length < 1)) {
    throw new Error('Invalid directory revision or membership history');
  }
  const limit = hasCheckpoint ? RETAINED_CERTIFICATE_LIMIT : LEGACY_CERTIFICATE_LIMIT;
  if (certificateCount(certificates) > limit) {
    throw new Error(`Directory certificate history exceeds ${limit} records`);
  }
  if (hasCheckpoint) {
    if (version === 1 || !Array.isArray(checkpoint) || checkpoint.length !== certificates.length
      || checkpoint.some((entries, index) => !Array.isArray(entries) || (entries.length > 0 && certificates[index].length < 2))) {
      throw new Error('Invalid directory certificate checkpoint');
    }
    for (const entries of checkpoint) {
      for (const record of entries) {
        if (!Array.isArray(record) || record.length !== 4) throw new Error('Invalid directory certificate commitment');
        const [hash, serial, from, until] = record;
        decodeField(hash, 32);
        decodeField(serial, 16);
        requireInteger(from);
        requireInteger(until);
        if (until <= from || until - from > 30 * DAY) throw new Error('Invalid checkpoint certificate validity');
      }
    }
  }
  if (hasQuarantine) {
    if (version === 1) throw new Error('Directory revision 1 cannot quarantine instances');
    if (!Array.isArray(quarantined) || !quarantined.length || quarantined.length > certificates.length) {
      throw new Error('Invalid directory quarantine list');
    }
    for (const id of quarantined) decodeField(id, 16);
  }
  if (hasRevokedAgents) {
    if (version === 1 || !Array.isArray(revokedAgents) || !revokedAgents.length || revokedAgents.length > MAX_DIRECTORY_RECORDS) {
      throw new Error('Invalid directory revoked agent list');
    }
    for (const id of revokedAgents) decodeField(id, 16);
  }
  let appended: Enrollment[] | undefined;
  if (hasEnrollments) {
    if (version === 1 || !Array.isArray(enrollments) || !enrollments.length || enrollments.length >= certificates.length) {
      throw new Error('Invalid directory enrollments');
    }
    appended = enrollments.map((entry) => {
      const { proof, enrolledAt } = fields(entry, 'proof', 'enrolledAt');
      requireInteger(enrolledAt);
      return { proof: readProof(proof), enrolledAt };
    });
  }
  for (const history of certificates) {
    for (const [i, record] of history.entries()) {
      decodeField(record, hasAdmins && i > 0 ? COMPACT_INSTANCE_CERTIFICATE_BYTES : CERTIFICATE_BYTES);
    }
  }
  let rotations: AdminRotation[] | undefined;
  if (hasAdmins) {
    if (!Array.isArray(admins) || !admins.length || admins.length >= (delegation?.version ?? version)) {
      throw new Error('Invalid directory admin rotation history');
    }
    rotations = admins.map((entry) => {
      const { certificate, version, activatedAt, issued } = fields(entry, 'certificate', 'version', 'activatedAt', 'issued');
      decodeField(certificate, CERTIFICATE_BYTES);
      requireInteger(version);
      requireInteger(activatedAt);
      if (!Array.isArray(issued) || issued.length < 1 || issued.length > certificates.length) {
        throw new Error('Invalid directory admin issuance checkpoint');
      }
      for (const count of issued) {
        requireInteger(count);
        if (!count) throw new Error('Invalid directory admin issuance checkpoint');
      }
      return { certificate: certificate as string, version, activatedAt, issued };
    });
  }
  const data = { room, version, signer, list, certificates, quarantined, enrollments: appended, revokedAgents,
    checkpoint, refresh: delegation, admins: rotations } as Body;
  if (!equalBytes(bytes, directoryBytes(data))) throw new Error('Noncanonical directory');
  requireDirectorySize(directory, bytes.length, data);
  return data;
}

function requireDirectorySize(directory: Directory, bodyBytes: number, data: Body): void {
  const encoded = (bytes: number) => Math.ceil(bytes * 4 / 3);
  // Reserve the revocation entries, wrapper, and duplicate certificate in a renewal document.
  const listReserve = encoded(ML_DSA_SIGNATURE_BYTES + 81 + 16 * MAX_DIRECTORY_RECORDS + 24 * RETAINED_CERTIFICATE_LIMIT);
  const idReserve = 25 * (MAX_DIRECTORY_INSTANCES + MAX_DIRECTORY_RECORDS
    - (data.quarantined?.length ?? 0) - (data.revokedAgents?.length ?? 0));
  const refreshReserve = data.refresh ? 0 : Math.max(listReserve, data.list.length) + encoded(ML_DSA_SIGNATURE_BYTES) + 64;
  const size = encoded(bodyBytes + Math.max(0, listReserve - data.list.length) + idReserve + refreshReserve)
    + directory.manifest.body.length + directory.manifest.signature.length + directory.signature.length
    + encoded(CERTIFICATE_BYTES) + 512;
  if (size > DIRECTORY_WIRE_LIMIT) throw new Error('Directory certificate history exceeds its wire size limit');
}

function certificateCount(certificates: string[][]): number {
  return certificates.reduce((total, history) => total + history.length, 0);
}

function requireCertificateCapacity(retained: number, limit: number, required: number, pendingInvitations: boolean): void {
  if (retained + required > limit) {
    throw new Error(`Directory certificate history is full${pendingInvitations ? ' including pending invitations' : ''}`);
  }
}

function fullInstance(record: string, first: string): string {
  if (record.length === Math.ceil(CERTIFICATE_BYTES * 4 / 3)) return record;
  return encode(expandInstanceCertificate(decode(record), readCertificatePublicKey(decode(first))));
}

function compactableEnd(history: string[], now: number, replacingLatest = false) {
  let end = 1;
  const limit = history.length - (replacingLatest ? 0 : 1);
  while (end < limit && certificateMetadata(decode(fullInstance(history[end], history[0]))).expiresAt < now - HISTORY_WINDOW) end++;
  return end;
}

export function requireDirectoryCertificateCapacity(directory: Directory, required = 1, now?: number): void {
  requireInteger(required);
  if (now !== undefined) requireInteger(now);
  const { certificates } = directoryBody(directory);
  const compactable = now === undefined ? 0
    : certificates.reduce((total, history) => total + compactableEnd(history, now) - 1, 0);
  requireCertificateCapacity(certificateCount(certificates) - compactable,
    RETAINED_CERTIFICATE_LIMIT, required, required > 1);
}

export function directoryVersion(directory: Directory): number {
  return directoryBody(directory).version;
}

// Only the publishing relay knows the latest accepted revision. Readers can miss any number of publications.
export function directoryPublicationVersion(directory: Directory, previous?: Directory): number {
  const data = directoryBody(directory);
  if (data.refresh) {
    const prior = previous && directoryBody(previous);
    const last = prior && prior.version > data.refresh.version ? prior : data.refresh;
    if (data.version > last.version + 1) {
      // An unpublished refresh can be replaced when it is within an hour of its freshness cutoff.
      const elapsed = revocationInterval(decode(data.list)).issuedAt - revocationInterval(decode(last.list)).issuedAt;
      if (data.version - last.version - 1 > Math.floor(elapsed / (DAY - CLOCK_SKEW - 3600))) {
        throw new Error('Delegated refresh skipped a directory revision');
      }
    }
  }
  return data.version;
}

export function directoryRoom(directory: Directory): string {
  return directoryBody(directory).room;
}

function activeAdmin(data: Body, genesis: Genesis): string {
  return data.admins?.at(-1)?.certificate ?? genesis.admin;
}

export function directoryAdmin(directory: Directory): string {
  return activeAdmin(directoryBody(directory), readRoomManifest(directory.manifest).data);
}

export function directoryRotation(directory: Directory, previous: Directory) {
  const prior = directoryBody(previous);
  const next = directoryBody(directory);
  const rotation = next.admins?.[prior.admins?.length ?? 0];
  if (!rotation || rotation.version !== prior.version + 1) return undefined;
  return {
    publicKey: encode(readCertificatePublicKey(decode(rotation.certificate))),
    direct: rotation.version === next.version && next.refresh === undefined,
  };
}

export async function adminRotationSerial(room: string, previousAdmin: string, publicKey: string): Promise<Uint8Array<ArrayBuffer>> {
  decodeField(room, 32);
  decodeField(previousAdmin, CERTIFICATE_BYTES);
  decodeField(publicKey, ML_DSA_PUBLIC_KEY_BYTES);
  const binding = utf8.encode(JSON.stringify({ context: 'asm/v1/admin-rotation', room, previousAdmin, publicKey }));
  return new Uint8Array(await crypto.subtle.digest('SHA-256', binding)).subarray(0, 16);
}

export function directoryMembers(directory: Directory) {
  return roster(directoryBody(directory), readRoomManifest(directory.manifest).data);
}

// Invitation preflight on saved directories only. Verification counts actual matching denials.
export function directoryInstanceCount(directory: Directory): number {
  const { certificates, list } = directoryBody(directory);
  return certificates.length - revocationInterval(decode(list)).instanceCount;
}

export function directoryRevokedAgents(directory: Directory): readonly string[] {
  return directoryBody(directory).revokedAgents ?? [];
}

function roster(body: Body, genesis: Genesis) {
  const members = [...genesis.members, ...(body.enrollments ?? []).map(({ proof }) => proof)];
  if (members.length !== body.certificates.length) throw new Error('Directory changed the room membership');
  return members.map(({ grant, publicKey }) => ({ grant, publicKey }));
}

export function directoryCertificate(directory: Directory, target: number): string {
  const { certificates } = directoryBody(directory);
  if (!Number.isInteger(target) || target < 0 || target >= certificates.length) throw new TypeError('Invalid directory member');
  const history = certificates[target];
  return fullInstance(history.at(-1)!, history[0]);
}

export function directoryDeadlines(directory: Directory) {
  const data = directoryBody(directory);
  const { signer, list } = data;
  const { data: genesis } = readRoomManifest(directory.manifest);
  const { issuedAt, nextUpdate, eventDriven, persistent } = revocationInterval(decode(list));
  const signerMeta = certificateMetadata(decode(signer));
  return { issuedAt, eventDriven, persistent, list: nextUpdate, signer: signerMeta.expiresAt, signerValidFrom: signerMeta.validFrom,
    admin: certificateMetadata(decode(activeAdmin(data, genesis))).expiresAt };
}

async function fingerprint(master: string) {
  const hash = await crypto.subtle.digest('SHA-256', decode(master));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function baseline(data: Body): Body {
  const { refresh } = data;
  return refresh ? { ...data, version: refresh.version, list: refresh.list, refresh: undefined } : data;
}

export function directoryBaseline(directory: Directory): Directory {
  const data = directoryBody(directory);
  return data.refresh ? { ...directory, body: encode(directoryBytes(baseline(data))) } : directory;
}

function refreshBinding(adminSignature: string, { version, list }: Body) {
  return utf8.encode(JSON.stringify({ adminSignature, version, list }));
}

function requireSignature(directory: Directory, admin: Uint8Array, data: Body) {
  if (!verify(CONTEXT, directoryBytes(baseline(data)), decode(directory.signature, ML_DSA_SIGNATURE_BYTES), readCertificatePublicKey(admin))) {
    throw new Error('Invalid directory signature');
  }
  if (data.refresh && !verify(REFRESH_CONTEXT, refreshBinding(directory.signature, data),
    decode(data.refresh.signature, ML_DSA_SIGNATURE_BYTES), readCertificatePublicKey(decode(data.signer)))) {
    throw new Error('Invalid directory refresh signature');
  }
}

async function requireUnchangedRevocations(
  data: Body, admin: Uint8Array, signer: Uint8Array, master: string, updated: RevocationFields,
) {
  if (!data.refresh) return;
  // Even a first-time reader must reject exhaustion. This exceeds 120 publications/minute for a 90-day delegation.
  if (data.version - data.refresh.version > 2 ** 24) throw new Error('Delegated refresh revision limit exceeded');
  const baselineList = decode(data.refresh.list);
  const { issuedAt } = revocationInterval(baselineList);
  const trust = new Trust(decode(master));
  await trust.update(admin, signer, baselineList, issuedAt);
  const original = trust.revocations!;
  if (original.sequence !== data.refresh.version || updated.issuedAt < original.issuedAt
    || !sameRevocations(original, updated)) {
    throw new Error('Directory refresh changed the admin-approved revocation list');
  }
}

function sameRevocations(original: RevocationFields, updated: RevocationFields) {
  return original.deniedInstanceIds.length === updated.deniedInstanceIds.length
    && original.deniedInstanceIds.every((id, index) => equalBytes(id, updated.deniedInstanceIds[index]))
    && original.revokedSerials.length === updated.revokedSerials.length
    && original.revokedSerials.every(({ serial, expiresAt }, index) =>
      expiresAt === updated.revokedSerials[index].expiresAt && equalBytes(serial, updated.revokedSerials[index].serial));
}

export function serialOrder(first: Uint8Array, second: Uint8Array) {
  for (let i = 0; i < first.length; i++) {
    if (first[i] !== second[i]) return first[i] - second[i];
  }
  return 0;
}

function historySize(data: Body, member: number) {
  return (data.certificates[member]?.length ?? 0) + (data.checkpoint?.[member]?.length ?? 0);
}

function historyRecord(data: Body, member: number, position: number) {
  const entries = data.checkpoint?.[member]?.length ?? 0;
  if (position > 0 && position <= entries) return data.checkpoint![member][position - 1];
  const history = data.certificates[member];
  return fullInstance(history[position === 0 ? 0 : position - entries], history[0]);
}

type Issuer = { admin: Uint8Array<ArrayBuffer>; activatedAt?: number; rotation?: AdminRotation };

function issuerAt(issuers: Issuer[], member: number, position: number) {
  return issuers.find(({ rotation }) => !rotation || position < (rotation.issued[member] ?? 0))!;
}

function historyCounts(data: Body) {
  return data.certificates.map((_, index) => historySize(data, index));
}

function countChanges(next: number[], previous: number[]) {
  if (previous.some((count, i) => count > (next[i] ?? 0))) {
    throw new Error('Directory admin issuance checkpoint dropped certificate history');
  }
  return next.reduce((total, count, i) => total + count - (previous[i] ?? 0), 0);
}

async function directoryIssuers(data: Body, initial: Body, genesisAdmin: string, trust: Trust, genesisTime: number, issuedAt: number) {
  const issuers: Issuer[] = [];
  let certificate = genesisAdmin;
  let version = initial.version;
  let activatedAt = genesisTime;
  let counts = historyCounts(initial);
  let admin = decode(certificate);
  for (const rotation of data.admins ?? []) {
    if (rotation.version <= version || rotation.version > data.version || rotation.activatedAt < activatedAt
      || rotation.activatedAt > issuedAt || (rotation.version === data.version && rotation.activatedAt !== issuedAt)
      || countChanges(rotation.issued, counts) >= rotation.version - version) {
      throw new Error('Directory admin rotation is out of revision, time or issuance order');
    }
    issuers.push({ admin, activatedAt: version === 1 ? undefined : activatedAt, rotation });
    const priorPersistent = certificateMetadata(admin).expiresAt === NO_EXPIRY;
    admin = decode(rotation.certificate);
    if (priorPersistent !== (certificateMetadata(admin).expiresAt === NO_EXPIRY)) {
      throw new Error('Administrator rotation cannot change identity policy');
    }
    const { serial, publicKey } = await trust.verifyAdminCertificate(admin, rotation.activatedAt);
    if (!equalBytes(serial, await adminRotationSerial(data.room, certificate, encode(publicKey)))) {
      throw new Error('Directory admin rotation certificate does not match the room or previous admin');
    }
    certificate = rotation.certificate;
    version = rotation.version;
    activatedAt = rotation.activatedAt;
    counts = rotation.issued;
  }
  if (data.admins && countChanges(historyCounts(data), counts) > data.version - version) {
    throw new Error('Too many certificate changes after the last directory admin rotation');
  }
  issuers.push({ admin, activatedAt: version === 1 ? undefined : activatedAt });
  return issuers;
}

async function certificateCommitment(encoded: string): Promise<CertificateCommitment> {
  const record = decode(encoded);
  const { serial, validFrom, expiresAt } = certificateMetadata(record);
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', record));
  return [encode(hash), encode(serial), validFrom, expiresAt];
}

async function requireAppendOnly(next: Body, previous: Body, priorIssuedAt: number) {
  if (next.version < previous.version) throw new Error('Directory revision rollback');
  if (previous.revokedAgents?.some((id) => !next.revokedAgents?.includes(id))) {
    throw new Error('Directory dropped a revoked agent');
  }
  if (previous.enrollments?.some((entry, i) => JSON.stringify(entry) !== JSON.stringify(next.enrollments?.[i]))) {
    throw new Error('Directory enrollment history rollback or conflict');
  }
  if (previous.admins?.some((entry, i) => JSON.stringify(entry) !== JSON.stringify(next.admins?.[i]))) {
    throw new Error('Directory admin history rollback or conflict');
  }
  const rotations = next.admins?.slice(previous.admins?.length ?? 0) ?? [];
  if (rotations.length) {
    const first = rotations[0];
    if (first.activatedAt < priorIssuedAt || countChanges(first.issued, historyCounts(previous)) >= first.version - previous.version) {
      throw new Error('Directory admin rotation precedes the previous revision or conflicts with its issuance');
    }
  }
  if (previous.checkpoint && !next.checkpoint) throw new Error('Directory certificate checkpoint rollback');
  let added = 0;
  for (let i = 0; i < next.certificates.length || i < previous.certificates.length; i++) {
    const before = historySize(previous, i);
    const after = historySize(next, i);
    if (after < before) throw new Error('Directory certificate history rollback or conflict');
    added += after - before;
    for (let position = 0; position < before; position++) {
      const oldRecord = historyRecord(previous, i, position);
      const newRecord = historyRecord(next, i, position);
      if (typeof newRecord === 'string') {
        if (newRecord !== oldRecord) throw new Error('Directory certificate history rollback or conflict');
      } else {
        const expected = typeof oldRecord === 'string' ? await certificateCommitment(oldRecord) : oldRecord;
        if (JSON.stringify(expected) !== JSON.stringify(newRecord)) {
          throw new Error('Directory certificate history rollback or conflict');
        }
      }
    }
    for (let position = before; position < after; position++) {
      const record = historyRecord(next, i, position);
      const validFrom = typeof record === 'string' ? certificateMetadata(decode(record)).validFrom : record[2];
      if (validFrom < priorIssuedAt - CLOCK_SKEW) throw new Error('Directory certificate time precedes the previous revision');
    }
  }
  if (added + rotations.length > next.version - previous.version) throw new Error('Too many certificate changes for the directory revision');
}

function snapshotGenesis(room: Room, genesis: Genesis): Body {
  return {
    room: room.id, version: 1, signer: genesis.signer, list: genesis.list,
    certificates: genesis.members.map(({ instance }) => [instance]),
  };
}

export async function verifyDirectory(
  directory: Directory, masterHash: string, now: number, previous?: Directory, ownProof?: Proof,
): Promise<Room> {
  requireInteger(now);
  directory = copyDirectory(directory);
  previous = previous === undefined ? undefined : copyDirectory(previous);
  const own = ownProof === undefined ? undefined : requireProof(ownProof);
  const data = directoryBody(directory);
  const { data: genesis } = readRoomManifest(directory.manifest);
  const { master, relay } = genesis.members[0].grant;
  if (await fingerprint(master) !== masterHash) throw new Error('Directory organization does not match the pinned master');
  const genesisTime = revocationInterval(decode(genesis.list)).issuedAt;
  const room = await verifyRoom(directory.manifest, genesisTime, undefined, true);
  if (data.room !== room.id) throw new Error('Directory does not match its room');
  const admin = decode(activeAdmin(data, genesis));
  requireSignature(directory, admin, data);
  const base = baseline(data);
  const initial = snapshotGenesis(room, genesis);
  await requireAppendOnly(base, initial, genesisTime);
  if (base.version === 1 && (base.list !== initial.list || base.signer !== initial.signer)) {
    throw new Error('Directory revision 1 does not match the genesis credentials');
  }

  const originalSignerKey = readCertificatePublicKey(decode(genesis.signer));
  const signer = decode(data.signer);
  if (!equalBytes(originalSignerKey, readCertificatePublicKey(signer))) throw new Error('Directory changed the revocation signing key');
  const list = decode(data.list);
  const { issuedAt, eventDriven } = revocationInterval(list);
  if (eventDriven && data.refresh) throw new Error('Event-driven lists require an administrator signature');
  const baseIssuedAt = revocationInterval(decode(base.list)).issuedAt;
  const issuers = await directoryIssuers(base, initial, genesis.admin, room.trust, genesisTime, baseIssuedAt);
  const members = roster(data, genesis);
  if (own && !members.some(({ grant, publicKey }) => JSON.stringify(grant) === JSON.stringify(own.grant) && publicKey === own.publicKey)) {
    throw new Error('Enrollment proof does not match this room');
  }
  const agentKinds = new Map<string, 'agent' | 'human'>(genesis.members.map(({ grant }) => [grant.agentId, grant.kind ?? 'agent']));
  const names = new Set(genesis.members.flatMap(({ grant }) => grant.name ? [grant.name] : []));
  const instanceIds = new Set(genesis.members.map(({ grant }) => grant.instanceId));
  const nonces = new Set(genesis.members.map(({ grant }) => grant.nonce));
  const keys = new Set([master, encode(originalSignerKey), ...genesis.members.map(({ publicKey }) => publicKey)]);
  const serials = new Set([encode(certificateMetadata(decode(genesis.signer)).serial)]);
  for (const { admin } of issuers) {
    const key = encode(readCertificatePublicKey(admin));
    if (keys.has(key)) throw new Error('Directory admin rotations require distinct signing keys');
    keys.add(key);
    const serial = encode(certificateMetadata(admin).serial);
    if (serials.has(serial)) throw new Error('Repeated certificate serial');
    serials.add(serial);
  }
  if (data.signer !== genesis.signer) {
    const serial = encode(certificateMetadata(signer).serial);
    if (serials.has(serial)) throw new Error('Repeated certificate serial');
    serials.add(serial);
  }
  let lastEnrollment = genesisTime;
  for (const [i, { proof, enrolledAt }] of (data.enrollments ?? []).entries()) {
    const { grant, publicKey } = requireProof(proof);
    const { agentId, instanceId, nonce, expiresAt, name, coHosted, kind = 'agent' } = grant;
    if (grant.master !== master || grant.relay !== relay) {
      throw new Error('Directory enrollment must match the organization and relay');
    }
    if (coHosted && !genesis.allowCoHosted) throw new Error('Directory does not permit co-hosted enrollment');
    if (kind === 'human' && !genesis.allowHumans) throw new Error('Directory does not permit human enrollment');
    if (name === undefined) {
      const previousKind = agentKinds.get(agentId);
      if (previousKind === undefined) throw new Error('Unnamed directory enrollment requires an existing agent');
      if (kind !== previousKind) throw new Error('Directory enrollment changed the participant kind');
    } else {
      if (agentKinds.has(agentId)) throw new Error('Cannot name an existing agent');
      if (names.has(name)) throw new Error('Agent name is already registered');
      agentKinds.set(agentId, kind);
      names.add(name);
    }
    if (instanceIds.has(instanceId) || nonces.has(nonce) || keys.has(publicKey)) {
      throw new Error('Directory enrollment requires a distinct instance ID, grant nonce and signing key');
    }
    const memberIndex = genesis.members.length + i;
    const issuer = issuerAt(issuers, memberIndex, 0);
    const instance = decode(data.certificates[memberIndex][0]);
    const initial = certificateMetadata(instance);
    if (enrolledAt < lastEnrollment || enrolledAt > baseIssuedAt || enrolledAt >= expiresAt || enrolledAt >= initial.expiresAt
      || (issuer.activatedAt !== undefined && enrolledAt < issuer.activatedAt)
      || (issuer.rotation && enrolledAt > issuer.rotation.activatedAt)
      || initial.validFrom !== Math.max(0, enrolledAt - CLOCK_SKEW, certificateMetadata(issuer.admin).validFrom)) {
      throw new Error('Invalid directory enrollment or initial certificate time');
    }
    instanceIds.add(instanceId);
    nonces.add(nonce);
    keys.add(publicKey);
    lastEnrollment = enrolledAt;
    room.peers.push({ agentId: decode(agentId), instanceId: decode(instanceId), chain: { admin: issuer.admin, instance } });
    room.keys.push(decode(publicKey));
  }
  let rotationRevocations: RevocationFields | undefined;
  if (previous) {
    const prior = directoryBody(previous);
    if (prior.room !== room.id || previous.manifest.body !== directory.manifest.body
      || previous.manifest.signature !== directory.manifest.signature) throw new Error('Directory changed the room genesis');
    const previousAdmin = activeAdmin(prior, genesis);
    const previousAdminBytes = decode(previousAdmin);
    requireSignature(previous, previousAdminBytes, prior);
    const priorBase = baseline(prior);
    if (prior.version > data.version) throw new Error('Directory revision rollback');
    const priorList = decode(prior.list);
    const priorIssuedAt = revocationInterval(priorList).issuedAt;
    const sameBaseline = base.version === priorBase.version;
    await requireAppendOnly(base, sameBaseline ? priorBase : prior, priorIssuedAt);
    if (prior.version === data.version && previous.body !== directory.body) throw new Error('Conflicting directory at the same revision');
    if (issuedAt < priorIssuedAt) throw new Error('Directory issuance time rollback');
    if (sameBaseline) {
      if (!equalBytes(directoryBytes(base), directoryBytes(priorBase))) throw new Error('Conflicting admin directory revision');
    } else {
      if (base.version <= prior.version) throw new Error('Directory revision rollback');
      if (baseIssuedAt < priorIssuedAt) throw new Error('Directory admin issuance time rollback');
    }
    if (prior.signer !== data.signer) {
      const previousSigner = certificateMetadata(decode(prior.signer));
      const currentSigner = certificateMetadata(signer);
      if (serialOrder(currentSigner.serial, previousSigner.serial) <= 0 || currentSigner.expiresAt < previousSigner.expiresAt
        || (previousAdmin === activeAdmin(data, genesis) && currentSigner.expiresAt === previousSigner.expiresAt)) {
        throw new Error('Directory revocation signer rollback or conflict');
      }
    }
    await room.trust.update(previousAdminBytes, decode(prior.signer), priorList, priorIssuedAt);
    if (room.trust.sequence !== prior.version) throw new Error('Previous directory and revocation sequence disagree');
    await requireUnchangedRevocations(prior, previousAdminBytes, decode(prior.signer), master, room.trust.revocations!);
    if (base.version === prior.version + 1 && data.admins?.at(-1)?.version === base.version) {
      if (JSON.stringify(prior.quarantined) !== JSON.stringify(base.quarantined)
        || JSON.stringify(prior.revokedAgents) !== JSON.stringify(base.revokedAgents)) {
        throw new Error('Directory admin rotation changed quarantine or revoked agents');
      }
      rotationRevocations = room.trust.revocations!;
    }
    const previouslyDenied = new Set(room.trust.revocations!.deniedInstanceIds.map(encode));
    if (data.enrollments?.slice(prior.enrollments?.length ?? 0).some(({ enrolledAt }) => enrolledAt < priorIssuedAt)) {
      throw new Error('Directory enrollment time precedes the previous revision');
    }
    for (const [i, member] of members.entries()) {
      if (historySize(data, i) === historySize(prior, i)) continue;
      if (prior.revokedAgents?.includes(member.grant.agentId)) throw new Error('Directory issued a certificate to a revoked agent');
      if (previouslyDenied.has(member.grant.instanceId)) throw new Error('Directory issued a certificate to a denied instance');
    }
  }
  await room.trust.update(admin, signer, list, now);
  if (room.trust.sequence !== data.version) throw new Error('Directory and revocation sequence disagree');
  const revocations = room.trust.revocations!;
  if (rotationRevocations && !sameRevocations(rotationRevocations, revocations)) {
    throw new Error('Directory admin rotation changed the revocation list');
  }
  await requireUnchangedRevocations(data, admin, signer, master, revocations);
  const revoked = new Map(revocations.revokedSerials.map(({ serial, expiresAt }) => [encode(serial), expiresAt]));
  const denied = new Set(revocations.deniedInstanceIds.map(encode));
  const { quarantined, revokedAgents: revokedAgentIds } = data;
  const revokedAgents = new Set(revokedAgentIds);
  const orderedRevoked = [...agentKinds.keys()].filter((id) => revokedAgents.has(id));
  if (revokedAgentIds && (orderedRevoked.length !== revokedAgentIds.length
    || orderedRevoked.some((id, index) => id !== revokedAgentIds[index]))) {
    throw new Error('Invalid directory revoked agent membership or order');
  }
  if (agentKinds.size - revokedAgents.size > MAX_DIRECTORY_AGENTS) throw new Error('Directory agent roster is full');
  for (const id of denied) if (!instanceIds.has(id)) throw new Error('Directory denied an unknown instance');
  if (members.length - denied.size > MAX_DIRECTORY_INSTANCES) {
    throw new Error('Directory instance roster is full');
  }
  if (quarantined) {
    if (quarantined.some((id) => denied.has(id))) throw new Error('Directory quarantines a denied instance');
    const ordered = members.map(({ grant }) => grant.instanceId).filter((id) => quarantined.includes(id));
    if (ordered.length !== quarantined.length || ordered.some((id, i) => id !== quarantined[i])) {
      throw new Error('Invalid directory quarantine membership or order');
    }
    room.quarantined = Object.freeze(quarantined);
  }
  const histories = [];
  const hashes = new Set<string>();
  const compactBefore = baseIssuedAt - HISTORY_WINDOW;
  for (const i of data.certificates.keys()) {
    const peer = room.peers[i];
    const retired = revokedAgents.has(members[i].grant.agentId);
    const instanceDenied = denied.has(members[i].grant.instanceId);
    if (retired && !instanceDenied) throw new Error('Directory revocation omitted an instance of a revoked agent');
    const retainAfter = baseIssuedAt - (retired ? HISTORY_WINDOW : CLOCK_SKEW);
    let prior: ReturnType<typeof certificateMetadata> | undefined;
    let latest: Uint8Array<ArrayBuffer> | undefined;
    let latestAdmin: Uint8Array<ArrayBuffer> | undefined;
    const records = new Map<string, HistoricalCertificate>();
    for (let position = 0; position < historySize(data, i); position++) {
      const value = historyRecord(data, i, position);
      const issuer = issuerAt(issuers, i, position);
      let hash: string;
      let metadata: ReturnType<typeof certificateMetadata>;
      if (typeof value === 'string') {
        latest = decode(value);
        latestAdmin = issuer.admin;
        const { validFrom } = certificateMetadata(latest);
        const cert = await room.trust.verifyInstanceCertificate({ admin: issuer.admin, instance: latest }, peer.agentId, peer.instanceId, validFrom);
        const { kind = 'agent', coHosted } = members[i].grant;
        if (cert.kind !== kind || cert.coHosted !== (coHosted === true) || !equalBytes(cert.publicKey, room.keys[i])) {
          throw new Error('Directory renewal changed the certified instance identity');
        }
        hash = encode(cert.certHash);
        metadata = cert;
        records.set(hash, { admin: issuer.admin, record: latest, serial: cert.serial, validFrom, expiresAt: cert.expiresAt });
      } else {
        const [digest, serial, validFrom, expiresAt] = value;
        const adminMeta = certificateMetadata(issuer.admin);
        if (expiresAt >= compactBefore || validFrom < adminMeta.validFrom || expiresAt > adminMeta.expiresAt) {
          throw new Error('Directory checkpoint removed a certificate within the historical verification window');
        }
        hash = digest;
        metadata = { serial: decode(serial), validFrom, expiresAt };
      }
      const { serial, validFrom, expiresAt } = metadata;
      if (validFrom > (issuer.rotation?.activatedAt ?? baseIssuedAt)
        || (issuer.activatedAt !== undefined && validFrom < issuer.activatedAt - CLOCK_SKEW)
        || (prior && (serialOrder(serial, prior.serial) <= 0
        || validFrom < prior.validFrom || expiresAt < prior.expiresAt))) {
        throw new Error('Directory renewal is out of serial or validity order');
      }
      const id = encode(serial);
      if (serials.has(id)) throw new Error('Repeated certificate serial');
      serials.add(id);
      if (hashes.has(hash)) throw new Error('Repeated certificate hash');
      hashes.add(hash);
      const revokedExpiry = revoked.get(id);
      if ((revokedExpiry !== undefined && revokedExpiry !== expiresAt)
        || (instanceDenied && retainAfter < expiresAt && revokedExpiry === undefined)) {
        throw new Error('Directory revocation omitted a live serial or changed its expiry');
      }
      prior = metadata;
    }
    peer.chain = { admin: latestAdmin!, instance: latest! };
    histories.push(records);
  }
  room.cutoff = room.trust.cutoff!;
  verified.set(room, { body: directory.body, version: data.version, history: histories });
  return room;
}

function signedDirectory(manifest: Manifest, body: Body, seed: Uint8Array): Directory {
  const bytes = directoryBytes(body);
  return { manifest, body: encode(bytes), signature: encode(sign(CONTEXT, bytes, seed)) };
}

export function requireSignerSeed(seed: Uint8Array, cert: Uint8Array, role = 'Revocation') {
  const key = generateSigningKeyPair(seed);
  key.privateSeed.fill(0);
  if (!equalBytes(readCertificatePublicKey(cert), key.publicKey)) throw new Error(`${role} seed does not match the certified signer`);
}

export async function createDirectory(manifest: Manifest, authority: Authority, now: number): Promise<Directory> {
  manifest = { ...manifest };
  const { data } = readRoomManifest(manifest);
  const adminSeed = decode(authority.adminSeed, ML_DSA_SEED_BYTES);
  const revokerSeed = decode(authority.revokerSeed, ML_DSA_SEED_BYTES);
  try {
    requireSignerSeed(revokerSeed, decode(data.signer));
    const room = await verifyRoom(manifest, now, undefined, true);
    const initial = snapshotGenesis(room, data);
    const directory = signedDirectory(manifest, initial, adminSeed);
    requireSignature(directory, decode(data.admin), initial);
    return directory;
  } finally {
    adminSeed.fill(0);
    revokerSeed.fill(0);
  }
}

export async function refreshDirectory(previous: Directory, revokerSeed: string, masterHash: string, now: number): Promise<Directory> {
  requireInteger(now);
  previous = copyDirectory(previous);
  const data = directoryBody(previous);
  const { issuedAt: priorTime, eventDriven } = revocationInterval(decode(data.list));
  if (eventDriven) throw new Error('Delegated refresh is disabled for event-driven revocation');
  if (now < priorTime) throw new Error('Directory issuance time rollback');
  const room = await verifyDirectory(previous, masterHash, priorTime);
  const signer = decode(data.signer);
  const nextUpdate = Math.min(now + DAY, certificateMetadata(signer).expiresAt);
  if (nextUpdate <= now + CLOCK_SKEW) throw new Error('Run an administrator refresh to renew the revocation signer chain');
  const seed = decode(revokerSeed, ML_DSA_SEED_BYTES);
  const sequence = data.version + 1;
  try {
    const { version, list } = baseline(data);
    const refreshed: Body = { ...data, version: sequence, list: encode(await signRevocations(signer, seed, {
      ...room.trust.revocations!, sequence, issuedAt: now, nextUpdate,
    })) };
    refreshed.refresh = { version, list, signature: encode(sign(REFRESH_CONTEXT, refreshBinding(previous.signature, refreshed), seed)) };
    const directory = { ...previous, body: encode(directoryBytes(refreshed)) };
    await verifyDirectory(directory, masterHash, now, previous);
    return directory;
  } finally {
    seed.fill(0);
  }
}

function nextSerial(previous: Uint8Array, used: Set<string>) {
  const serial = previous.slice();
  do {
    let i = serial.length - 1;
    while (i >= 0 && serial[i] === 255) serial[i--] = 0;
    if (i < 0) throw new Error('Certificate serial space exhausted');
    serial[i]++;
  } while (used.has(encode(serial)));
  return serial;
}

export async function reviseDirectory(
  previous: Directory, authority: Authority,
  action: 'renew' | 'renew-due' | 'revoke' | 'revoke-agent' | 'refresh' | 'quarantine' | 'release' | 'enroll' | 'rotate-admin',
  target: number | undefined, now: number, enrollment?: Proof, reservedEnrollments = 0,
): Promise<Directory> {
  requireInteger(now);
  requireInteger(reservedEnrollments);
  previous = copyDirectory(previous);
  authority = { ...authority };
  const body = directoryBody(previous);
  const rotateAdmin = action === 'rotate-admin';
  const targeted = action === 'renew' || action === 'revoke' || action === 'revoke-agent' || action === 'quarantine' || action === 'release';
  if (targeted ? target === undefined || !Number.isInteger(target) || target < 0 || target >= body.certificates.length
    : (action !== 'refresh' && action !== 'enroll' && action !== 'renew-due' && !rotateAdmin) || target !== undefined) {
    throw new TypeError('Invalid directory revision action or member');
  }
  if (rotateAdmin && authority.adminCert === undefined) throw new Error('Admin rotation requires a replacement certificate');
  if ((action === 'enroll') !== (enrollment !== undefined)) throw new TypeError('Directory enrollment requires a proof');
  if (action === 'enroll' && body.certificates.length === MAX_DIRECTORY_RECORDS) throw new Error('Directory enrollment history is full');
  const proof = enrollment === undefined ? undefined : requireProof(enrollment);
  if (proof?.grant.name !== undefined) requireAgentName(proof.grant.name);
  if (proof && now >= proof.grant.expiresAt) throw new Error('Enrollment grant has expired');
  const { data: genesis } = readRoomManifest(previous.manifest);
  if (proof?.grant.coHosted && !genesis.allowCoHosted) throw new Error('Directory does not permit co-hosted enrollment');
  if (proof?.grant.kind === 'human' && !genesis.allowHumans) throw new Error('Directory does not permit human enrollment');
  const { issuedAt: priorTime, eventDriven, persistent } = revocationInterval(decode(body.list));
  if (persistent && (action === 'renew' || action === 'refresh')) {
    throw new Error('Persistent identities do not require renewal or refresh');
  }
  if (now < priorTime) throw new Error('Directory issuance time rollback');
  const masterHash = await fingerprint(genesis.members[0].grant.master);
  const room = await verifyDirectory(previous, masterHash, priorTime);
  if (proof && body.revokedAgents?.includes(proof.grant.agentId)) throw new Error('Cannot enroll an instance of a revoked agent');
  const { deniedInstanceIds, revokedSerials } = room.trust.revocations!;
  // A peer at the earliest accepted list time still applies its own revocation grace period.
  const retainAfter = now - HISTORY_WINDOW;
  const revoked = new Map(revokedSerials.filter(({ expiresAt }) => rotateAdmin || retainAfter < expiresAt)
    .map((entry) => [encode(entry.serial), entry]));
  const denied = new Set(deniedInstanceIds.map(encode));
  const quarantined = new Set(body.quarantined);
  const admin = decode(rotateAdmin ? authority.adminCert! : activeAdmin(body, genesis));
  const adminMeta = certificateMetadata(admin);
  if (action === 'renew-due' && now >= adminMeta.expiresAt - CLOCK_SKEW) {
    throw new Error('A current revocation list requires a fresh admin certificate');
  }
  const earliest = Math.max(0, now - CLOCK_SKEW, adminMeta.validFrom);
  let signer = decode(body.signer);
  let signerMeta = certificateMetadata(signer);
  const used = new Set([adminMeta.serial, signerMeta.serial, certificateMetadata(decode(genesis.signer)).serial,
    ...[genesis.admin, ...(body.admins ?? []).map(({ certificate }) => certificate)]
      .map((certificate) => certificateMetadata(decode(certificate)).serial),
    ...body.certificates.flatMap((history) => history.map((record) => certificateMetadata(decode(fullInstance(record, history[0]))).serial)),
    ...revokedSerials.map(({ serial }) => serial)].map(encode));
  for (const entries of body.checkpoint ?? []) {
    for (const [, serial] of entries) used.add(serial);
  }
  const renewals = new Set<number>();
  if (action === 'renew') renewals.add(target!);
  if (action === 'renew-due' && !persistent) {
    for (const [index, { instanceId, chain }] of room.peers.entries()) {
      const { validFrom, expiresAt } = certificateMetadata(chain.instance);
      const nextExpiry = Math.min(Math.max(earliest, validFrom) + 30 * DAY, adminMeta.expiresAt);
      if (!denied.has(encode(instanceId)) && now < expiresAt && expiresAt <= now + 4 * DAY && expiresAt < nextExpiry) renewals.add(index);
    }
  }
  const signerValidFrom = Math.max(earliest, signerMeta.validFrom);
  const signerExpiry = persistent ? NO_EXPIRY : Math.min(signerValidFrom + 90 * DAY, adminMeta.expiresAt);
  // An event list must cover the full lifetime of any newly issued instance.
  const rotateSigner = rotateAdmin || signerMeta.expiresAt < signerExpiry && (eventDriven
    ? signerMeta.expiresAt <= now + 30 * DAY + CLOCK_SKEW
    : action === 'renew-due' ? signerMeta.expiresAt <= now + 4 * DAY : signerMeta.expiresAt < now + DAY);
  const adminSeed = decode(authority.adminSeed, ML_DSA_SEED_BYTES);
  const revokerSeed = decode(authority.revokerSeed, ML_DSA_SEED_BYTES);
  try {
    const unchanged = () => {
      requireSignerSeed(adminSeed, admin, 'Admin');
      requireSignerSeed(revokerSeed, signer);
      return previous;
    };
    if (action === 'renew-due' && !renewals.size && !rotateSigner) return unchanged();
    if (rotateAdmin) {
      if (signerExpiry < signerMeta.expiresAt) throw new Error('Admin rotation cannot shorten the revocation signer lifetime');
      if (!body.admins) {
        for (const history of body.certificates) {
          for (let i = 1; i < history.length; i++) history[i] = encode(compactInstanceCertificate(decode(history[i])));
        }
      }
      (body.admins ??= []).push({
        certificate: authority.adminCert!, version: body.version + 1, activatedAt: now, issued: historyCounts(body),
      });
    }
    for (const [index, history] of body.certificates.entries()) {
      const end = compactableEnd(history, now, renewals.has(index));
      if (end <= 1) continue;
      body.checkpoint ??= body.certificates.map(() => []);
      body.checkpoint[index].push(...await Promise.all(history.splice(1, end - 1)
        .map((record) => certificateCommitment(fullInstance(record, history[0])))));
    }
    if (renewals.size || proof) {
      const retained = certificateCount(body.certificates);
      const required = (proof ? 1 : renewals.size) + reservedEnrollments;
      if (retained + required > LEGACY_CERTIFICATE_LIMIT) {
        body.checkpoint ??= body.certificates.map(() => []);
      }
      requireCertificateCapacity(retained, body.checkpoint ? RETAINED_CERTIFICATE_LIMIT : LEGACY_CERTIFICATE_LIMIT,
        required, reservedEnrollments > 0);
    }
    for (const index of renewals) {
      const { agentId, instanceId, chain } = room.peers[index];
      if (denied.has(encode(instanceId))) throw new Error('Cannot renew a denied instance');
      const prior = certificateMetadata(chain.instance);
      const serial = nextSerial(prior.serial, used);
      const validFrom = Math.max(earliest, prior.validFrom);
      const instance = await signInstance(admin, adminSeed, {
        publicKey: room.keys[index], serial, validFrom, expiresAt: Math.min(validFrom + 30 * DAY, adminMeta.expiresAt),
        agentId, instanceId, kind: readInstanceKind(chain.instance), coHosted: readInstanceCoHosted(chain.instance),
      });
      body.certificates[index].push(encode(body.admins ? compactInstanceCertificate(instance) : instance));
      used.add(encode(serial));
    }
    if (proof) {
      const { agentId, instanceId, kind = 'agent', coHosted } = proof.grant;
      const serial = crypto.getRandomValues(new Uint8Array(16));
      if (used.has(encode(serial))) throw new Error('Repeated certificate serial');
      const instance = await signInstance(admin, adminSeed, {
        publicKey: decode(proof.publicKey), serial, validFrom: earliest, expiresAt: persistent ? NO_EXPIRY : Math.min(earliest + 30 * DAY, adminMeta.expiresAt),
        agentId: decode(agentId), instanceId: decode(instanceId), kind, coHosted: coHosted === true,
      });
      (body.enrollments ??= []).push({ proof, enrolledAt: now });
      body.certificates.push([encode(instance)]);
      body.checkpoint?.push([]);
      used.add(encode(serial));
    } else if (target !== undefined && action !== 'renew') {
      const { agentId, instanceId } = room.peers[target];
      const id = encode(instanceId);
      if (action === 'revoke') {
        if (denied.has(id)) return unchanged();
        denied.add(id);
        quarantined.delete(id);
      } else if (action === 'revoke-agent') {
        const revokedAgents = new Set(body.revokedAgents);
        const agent = encode(agentId);
        if (revokedAgents.has(agent)) return unchanged();
        revokedAgents.add(agent);
        const agents = new Set<string>();
        for (const peer of room.peers) {
          const enrolled = encode(peer.agentId);
          agents.add(enrolled);
          if (enrolled === agent) {
            const instance = encode(peer.instanceId);
            denied.add(instance);
            quarantined.delete(instance);
          }
        }
        body.revokedAgents = [...agents].filter((id) => revokedAgents.has(id));
      } else {
        if (denied.has(id)) throw new Error('Cannot change quarantine for a denied instance');
        const block = action === 'quarantine';
        if (quarantined.has(id) === block) return unchanged();
        if (block) quarantined.add(id);
        else quarantined.delete(id);
      }
    }
    if (quarantined.size) body.quarantined = room.peers.map(({ instanceId }) => encode(instanceId)).filter((id) => quarantined.has(id));
    else delete body.quarantined;
    for (const [index, history] of verified.get(room)!.history.entries()) {
      if (rotateAdmin || !denied.has(encode(room.peers[index].instanceId))) continue;
      for (const { serial, expiresAt } of history.values()) {
        if (retainAfter < expiresAt) revoked.set(encode(serial), { serial, expiresAt });
      }
    }
    if (rotateSigner) {
      const serial = nextSerial(signerMeta.serial, used);
      signer = await signRevocationSigner(admin, adminSeed, {
        publicKey: readCertificatePublicKey(signer), serial, validFrom: signerValidFrom, expiresAt: signerExpiry,
      });
      signerMeta = certificateMetadata(signer);
      body.signer = encode(signer);
    }
    const nextUpdate = eventDriven ? signerMeta.expiresAt : Math.min(now + DAY, signerMeta.expiresAt);
    if (nextUpdate <= now + CLOCK_SKEW) throw new Error('A current revocation list requires a fresh admin and signer chain');
    body.version += Math.max(1, renewals.size);
    body.list = encode(await signRevocations(signer, revokerSeed, {
      sequence: body.version, issuedAt: now, nextUpdate, deniedInstanceIds: [...denied].map((id) => decode(id)),
      revokedSerials: [...revoked.values()],
    }, eventDriven));
    delete body.refresh;
    const next = signedDirectory(previous.manifest, body, adminSeed);
    await verifyDirectory(next, masterHash, now, previous);
    return next;
  } finally {
    adminSeed.fill(0);
    revokerSeed.fill(0);
  }
}

export class NoEligibleRecipientsError extends Error {
  constructor() {
    super('Room has no eligible recipients');
  }
}

export async function recipientEligibility(room: Room, sender: number, now: number) {
  const from = room.peers[sender];
  const members = room.membership?.members;
  if (!Number.isInteger(sender) || !from || (members && !members.includes(sender))) throw new TypeError('Invalid room sender');
  const sequence = room.trust.sequence;
  const senderCert = await room.trust.verify(from.chain, from.agentId, from.instanceId, now);
  if (senderCert.kind === 'human' && room.allowHumans !== true) throw new Error('Room does not permit human participants');
  const eligible: number[] = [];
  const skipped: {
    index: number; reason: 'revoked' | 'expired'; error: RevokedCertificateError | CertificateValidityError;
  }[] = [];
  for (const [index, { chain, agentId, instanceId }] of room.peers.entries()) {
    if (index === sender || (members && !members.includes(index))) continue;
    try {
      const recipient = await room.trust.verify(chain, agentId, instanceId, now);
      if (recipient.kind === 'human' && room.allowHumans !== true) throw new Error('Room does not permit human participants');
      eligible.push(index);
    } catch (error) {
      if (error instanceof RevokedCertificateError) {
        skipped.push({ index, reason: 'revoked', error });
      } else if (error instanceof CertificateValidityError) {
        const denied = room.trust.revocations?.deniedInstanceIds.some((id) => equalBytes(id, instanceId));
        skipped.push(denied
          ? { index, reason: 'revoked', error: new RevokedCertificateError('Revoked instance or certificate') }
          : { index, reason: 'expired', error });
      } else throw error;
    }
  }
  if (room.trust.sequence !== sequence) throw new Error('Trust changed during recipient selection');
  return { eligible, skipped };
}

export async function eligibleRecipients(room: Room, sender: number, now: number): Promise<number[]> {
  const { eligible, skipped } = await recipientEligibility(room, sender, now);
  if (!eligible.length) {
    if ((room.membership?.members.length ?? room.peers.length) === 2) throw skipped[0].error;
    throw new NoEligibleRecipientsError();
  }
  return eligible;
}

export async function deliveryRoom(directory: Directory, room: Room, wire: string, now: number, recipientIndex?: number): Promise<Room> {
  const snapshot = verified.get(membershipRoot(room) ?? room);
  if (!snapshot || snapshot.body !== directory.body || snapshot.version !== room.trust.sequence) {
    throw new Error('Delivery requires the verified directory snapshot');
  }
  let envelopes: Envelope[];
  try {
    envelopes = parseEnvelopes(wire);
  } catch (error) {
    throw new EnvelopeError('Invalid delivery envelope', { cause: error });
  }
  const { room: roomId, epoch, senderInstance, senderAgent, ts } = envelopes[0];
  const sender = room.peers.findIndex(({ instanceId }) => equalBytes(instanceId, senderInstance));
  const members = membershipAt(room, epoch)?.members;
  if (encode(roomId) !== room.id || !members?.includes(sender) || !equalBytes(room.peers[sender].agentId, senderAgent)) {
    throw new EnvelopeError('Envelope does not match the room peers');
  }
  const recipients = envelopes.map((entry) => {
    const index = room.peers.findIndex(({ instanceId }) => equalBytes(instanceId, entry.recipientInstance));
    if (!members.includes(index) || index === sender) throw new EnvelopeError('Envelope does not match the room peers');
    return { index, entry };
  });
  const selected = recipientIndex === undefined ? recipients : recipients.filter(({ index }) => index === recipientIndex);
  if (!selected.length || (recipientIndex !== undefined && (memberSince(room, recipientIndex) ?? Infinity) > epoch)) {
    throw new EnvelopeError('Envelope does not match the room peers');
  }

  const sequence = room.trust.sequence;
  if (room.trust.revocations!.deniedInstanceIds.some((id) => equalBytes(id, senderInstance))) {
    throw new EnvelopeError('Revoked sender instance');
  }
  const peers = room.peers.slice();
  const openings = selected.flatMap(({ entry }) => entry.hasSetup
    ? [{ hash: encode(entry.senderCertHash), at: entry.openedAt }] : []);
  const checkPeer = async (index: number, setup: typeof openings) => {
    const peer = room.peers[index];
    const { chain, agentId, instanceId } = peer;
    try {
      const current = await room.trust.verify(chain, agentId, instanceId, now);
      if (current.kind === 'human' && room.allowHumans !== true) throw new EnvelopeError('Room does not permit human participants');
    } catch (error) {
      if (index === sender && error instanceof RevokedCertificateError) throw new EnvelopeError(error.message, { cause: error });
      throw error;
    }
    const timeline = snapshot.history[index];
    const verifyAt = async (cert: HistoricalCertificate | undefined, at: number) => {
      if (!cert || at < cert.validFrom || at >= cert.expiresAt) {
        throw new EnvelopeError('Envelope time or certificate hash does not match the room certificate history');
      }
      const historicalChain = { admin: cert.admin, instance: cert.record };
      try {
        const historical = await room.trust.verifyHistorical(historicalChain, agentId, instanceId, now, at);
        if (historical.kind === 'human' && room.allowHumans !== true) throw new EnvelopeError('Room does not permit human participants');
      } catch (error) {
        if (error instanceof RevokedCertificateError || error instanceof CertificateValidityError) {
          throw new EnvelopeError(error.message, { cause: error });
        }
        throw error;
      }
      return historicalChain;
    };
    const messageCert = [...timeline.values()].findLast(({ validFrom, expiresAt }) => validFrom <= ts && ts < expiresAt);
    const [messageChain, ...historicalChains] = await Promise.all([
      verifyAt(messageCert, ts), ...setup.map(({ hash, at }) => verifyAt(timeline.get(hash), at)),
    ]);
    peers[index] = { ...peer, messageChain, historicalChain: historicalChains[0], historicalChains };
  };
  await Promise.all([
    checkPeer(sender, openings),
    ...selected.map(({ index, entry }) => checkPeer(index, entry.hasSetup
      ? [{ hash: encode(entry.recipientCertHash), at: entry.openedAt }] : [])),
  ]);
  if (room.trust.sequence !== sequence) throw new Error('Trust changed during delivery authentication');
  return { ...room, peers };
}
