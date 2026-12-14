import { equalBytes } from '@noble/post-quantum/utils.js';
import {
  CERTIFICATE_BYTES, CLOCK_SKEW, MAX_HISTORICAL_AGE, certificateMetadata, CertificateValidityError, readCertificatePublicKey, RevokedCertificateError, revocationInterval,
  signInstance, signRevocations, signRevocationSigner,
} from './crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { EnvelopeError } from './crypto/pairwise.ts';
import { decodeField, MAX_RECIPIENTS, parseEnvelopes, requireInteger, utf8, type Envelope } from './crypto/pairwise-wire.ts';
import { decode, encode, fields, readProof, readRoomManifest, requireProof, verifyRoom, type Manifest, type Proof, type Room } from './local.ts';
import { memberSince, membershipAt, membershipRoot } from './membership.ts';

export type Directory = { manifest: Manifest; body: string; signature: string };
export type Authority = { adminSeed: string; revokerSeed: string };

const CONTEXT = 'asm/v1/directory';
const DAY = 86400;
export const MAX_DIRECTORY_INSTANCES = MAX_RECIPIENTS + 1;
export const MAX_DIRECTORY_AGENTS = 16;
// shortcut: fit 80 certificates and enrollment proofs in the relay's 2 MiB limit until history can be compacted.
const MAX_CERTIFICATES = 80;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
type Enrollment = { proof: Proof; enrolledAt: number };
type Body = {
  room: string; version: number; signer: string; list: string; certificates: string[][];
  quarantined?: string[]; enrollments?: Enrollment[]; revokedAgents?: string[];
};
type Genesis = ReturnType<typeof readRoomManifest>['data'];
type HistoricalCertificate = ReturnType<typeof certificateMetadata> & { record: Uint8Array<ArrayBuffer> };
const verified = new WeakMap<Room, { body: string; version: number; history: Map<string, HistoricalCertificate>[] }>();

function copyDirectory(directory: Directory): Directory {
  fields(directory, 'manifest', 'body', 'signature');
  return { ...directory, manifest: { ...directory.manifest } };
}

function directoryBytes({ room, version, signer, list, certificates, quarantined, enrollments, revokedAgents }: Body) {
  return utf8.encode(JSON.stringify({ room, version, signer, list, certificates, quarantined, enrollments, revokedAgents }));
}

function directoryBody(directory: Directory): Body {
  fields(directory, 'manifest', 'body', 'signature');
  const bytes = decode(directory.body);
  const parsed = JSON.parse(decoder.decode(bytes));
  const hasQuarantine = Object.hasOwn(parsed ?? {}, 'quarantined');
  const hasEnrollments = Object.hasOwn(parsed ?? {}, 'enrollments');
  const hasRevokedAgents = Object.hasOwn(parsed ?? {}, 'revokedAgents');
  const { room, version, signer, list, certificates, quarantined, enrollments, revokedAgents } = fields(parsed,
    'room', 'version', 'signer', 'list', 'certificates', ...(hasQuarantine ? ['quarantined'] : []),
    ...(hasEnrollments ? ['enrollments'] : []), ...(hasRevokedAgents ? ['revokedAgents'] : []));
  decodeField(room, 32);
  decodeField(signer, CERTIFICATE_BYTES);
  decodeField(list);
  requireInteger(version);
  if (version < 1 || !Array.isArray(certificates) || certificates.length < 2 || certificates.length > MAX_DIRECTORY_INSTANCES
    || certificates.some((member) => !Array.isArray(member) || member.length < 1)) {
    throw new Error('Invalid directory revision or membership history');
  }
  if (certificateCount(certificates) > MAX_CERTIFICATES) {
    throw new Error('Directory certificate history exceeds 80 records');
  }
  if (hasQuarantine) {
    if (version === 1) throw new Error('Directory revision 1 cannot quarantine instances');
    if (!Array.isArray(quarantined) || !quarantined.length || quarantined.length > certificates.length) {
      throw new Error('Invalid directory quarantine list');
    }
    for (const id of quarantined) decodeField(id, 16);
  }
  if (hasRevokedAgents) {
    if (version === 1 || !Array.isArray(revokedAgents) || !revokedAgents.length || revokedAgents.length > MAX_DIRECTORY_AGENTS) {
      throw new Error('Invalid directory revoked agent list');
    }
    for (const id of revokedAgents) decodeField(id, 16);
  }
  let appended: Enrollment[] | undefined;
  if (hasEnrollments) {
    if (version === 1 || !Array.isArray(enrollments) || !enrollments.length || enrollments.length > certificates.length - 2) {
      throw new Error('Invalid directory enrollments');
    }
    appended = enrollments.map((entry) => {
      const { proof, enrolledAt } = fields(entry, 'proof', 'enrolledAt');
      requireInteger(enrolledAt);
      return { proof: readProof(proof), enrolledAt };
    });
  }
  for (const history of certificates) for (const record of history) decodeField(record, CERTIFICATE_BYTES);
  const data = { room, version, signer, list, certificates, quarantined, enrollments: appended, revokedAgents } as Body;
  if (!equalBytes(bytes, directoryBytes(data))) throw new Error('Noncanonical directory');
  return data;
}

function certificateCount(certificates: string[][]): number {
  return certificates.reduce((total, history) => total + history.length, 0);
}

function requireCertificateCapacity(certificates: string[][], required = 1): void {
  if (certificateCount(certificates) + required > MAX_CERTIFICATES) {
    throw new Error(`Directory certificate history is full${required > 1 ? ' including pending invitations' : ''}`);
  }
}

export function requireDirectoryCertificateCapacity(directory: Directory, required = 1): void {
  requireCertificateCapacity(directoryBody(directory).certificates, required);
}

export function directoryVersion(directory: Directory): number {
  return directoryBody(directory).version;
}

export function directoryMembers(directory: Directory) {
  return roster(directoryBody(directory), readRoomManifest(directory.manifest).data);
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
  return certificates[target].at(-1)!;
}

export function directoryDeadlines(directory: Directory) {
  const { signer, list } = directoryBody(directory);
  const { data: genesis } = readRoomManifest(directory.manifest);
  const { issuedAt, nextUpdate } = revocationInterval(decode(list));
  const signerMeta = certificateMetadata(decode(signer));
  return { issuedAt, list: nextUpdate, signer: signerMeta.expiresAt, signerValidFrom: signerMeta.validFrom,
    admin: certificateMetadata(decode(genesis.admin)).expiresAt };
}

async function fingerprint(master: string) {
  const hash = await crypto.subtle.digest('SHA-256', decode(master));
  return Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function requireSignature(directory: Directory, admin: Uint8Array) {
  if (!verify(CONTEXT, decode(directory.body), decode(directory.signature, ML_DSA_SIGNATURE_BYTES), readCertificatePublicKey(admin))) {
    throw new Error('Invalid directory signature');
  }
}

function serialOrder(first: Uint8Array, second: Uint8Array) {
  for (let i = 0; i < first.length; i++) {
    if (first[i] !== second[i]) return first[i] - second[i];
  }
  return 0;
}

function requireAppendOnly(next: Body, previous: Body) {
  if (next.version < previous.version) throw new Error('Directory revision rollback');
  if (previous.revokedAgents?.some((id) => !next.revokedAgents?.includes(id))) {
    throw new Error('Directory dropped a revoked agent');
  }
  if (previous.enrollments?.some((entry, i) => JSON.stringify(entry) !== JSON.stringify(next.enrollments?.[i]))) {
    throw new Error('Directory enrollment history rollback or conflict');
  }
  for (const [i, history] of previous.certificates.entries()) {
    if (history.some((record, position) => next.certificates[i]?.[position] !== record)) {
      throw new Error('Directory certificate history rollback or conflict');
    }
  }
  const added = certificateCount(next.certificates) - certificateCount(previous.certificates);
  if (added > next.version - previous.version) throw new Error('Too many certificate changes for the directory revision');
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
  const room = await verifyRoom(directory.manifest, genesisTime);
  if (data.room !== room.id) throw new Error('Directory does not match its room');
  const admin = decode(genesis.admin);
  requireSignature(directory, admin);
  const initial = snapshotGenesis(room, genesis);
  requireAppendOnly(data, initial);
  if (data.version === 1 && (data.list !== initial.list || data.signer !== initial.signer)) {
    throw new Error('Directory revision 1 does not match the genesis credentials');
  }

  const originalSignerKey = readCertificatePublicKey(decode(genesis.signer));
  const signer = decode(data.signer);
  if (!equalBytes(originalSignerKey, readCertificatePublicKey(signer))) throw new Error('Directory changed the revocation signing key');
  const list = decode(data.list);
  const { issuedAt } = revocationInterval(list);
  const members = roster(data, genesis);
  if (own && !members.some(({ grant, publicKey }) => JSON.stringify(grant) === JSON.stringify(own.grant) && publicKey === own.publicKey)) {
    throw new Error('Enrollment proof does not match this room');
  }
  const agentIds = new Set(genesis.members.map(({ grant }) => grant.agentId));
  const names = new Set<string>();
  const instanceIds = new Set(genesis.members.map(({ grant }) => grant.instanceId));
  const nonces = new Set(genesis.members.map(({ grant }) => grant.nonce));
  const keys = new Set([master, encode(readCertificatePublicKey(admin)), encode(originalSignerKey), ...genesis.members.map(({ publicKey }) => publicKey)]);
  const adminMeta = certificateMetadata(admin);
  let lastEnrollment = genesisTime;
  for (const [i, { proof, enrolledAt }] of (data.enrollments ?? []).entries()) {
    const { grant, publicKey } = requireProof(proof);
    const { agentId, instanceId, nonce, expiresAt, name } = grant;
    if (grant.master !== master || grant.relay !== relay) {
      throw new Error('Directory enrollment must match the organization and relay');
    }
    if (name === undefined) {
      if (!agentIds.has(agentId)) throw new Error('Unnamed directory enrollment requires an existing agent');
    } else {
      if (agentIds.has(agentId)) throw new Error('Cannot name an existing agent');
      if (names.has(name)) throw new Error('Agent name is already registered');
      if (agentIds.size === MAX_DIRECTORY_AGENTS) throw new Error('Directory agent roster is full');
      agentIds.add(agentId);
      names.add(name);
    }
    if (instanceIds.has(instanceId) || nonces.has(nonce) || keys.has(publicKey)) {
      throw new Error('Directory enrollment requires a distinct instance ID, grant nonce and signing key');
    }
    const instance = decode(data.certificates[genesis.members.length + i][0]);
    const initial = certificateMetadata(instance);
    if (enrolledAt < lastEnrollment || enrolledAt > issuedAt || enrolledAt >= expiresAt || enrolledAt >= initial.expiresAt
      || initial.validFrom !== Math.max(0, enrolledAt - CLOCK_SKEW, adminMeta.validFrom)) {
      throw new Error('Invalid directory enrollment or initial certificate time');
    }
    instanceIds.add(instanceId);
    nonces.add(nonce);
    keys.add(publicKey);
    lastEnrollment = enrolledAt;
    room.peers.push({ agentId: decode(agentId), instanceId: decode(instanceId), chain: { admin, instance } });
    room.keys.push(decode(publicKey));
  }
  if (previous) {
    const prior = directoryBody(previous);
    if (prior.room !== room.id || previous.manifest.body !== directory.manifest.body
      || previous.manifest.signature !== directory.manifest.signature) throw new Error('Directory changed the room genesis');
    requireSignature(previous, admin);
    requireAppendOnly(data, prior);
    if (prior.version === data.version && previous.body !== directory.body) throw new Error('Conflicting directory at the same revision');
    const priorList = decode(prior.list);
    const priorIssuedAt = revocationInterval(priorList).issuedAt;
    if (issuedAt < priorIssuedAt) throw new Error('Directory issuance time rollback');
    if (prior.signer !== data.signer) {
      const previousSigner = certificateMetadata(decode(prior.signer));
      const currentSigner = certificateMetadata(signer);
      if (serialOrder(currentSigner.serial, previousSigner.serial) <= 0 || currentSigner.expiresAt <= previousSigner.expiresAt) {
        throw new Error('Directory revocation signer rollback or conflict');
      }
    }
    await room.trust.update(admin, decode(prior.signer), priorList, priorIssuedAt);
    if (room.trust.sequence !== prior.version) throw new Error('Previous directory and revocation sequence disagree');
    const previouslyDenied = new Set(room.trust.revocations!.deniedInstanceIds.map(encode));
    if (data.enrollments?.slice(prior.enrollments?.length ?? 0).some(({ enrolledAt }) => enrolledAt < priorIssuedAt)) {
      throw new Error('Directory enrollment time precedes the previous revision');
    }
    for (const [i, member] of members.entries()) {
      if (data.certificates[i].length === (prior.certificates[i]?.length ?? 0)) continue;
      if (prior.revokedAgents?.includes(member.grant.agentId)) throw new Error('Directory issued a certificate to a revoked agent');
      if (previouslyDenied.has(member.grant.instanceId)) throw new Error('Directory issued a certificate to a denied instance');
    }
  }
  await room.trust.update(admin, signer, list, now);
  if (room.trust.sequence !== data.version) throw new Error('Directory and revocation sequence disagree');
  const revocations = room.trust.revocations!;
  const revoked = new Map(revocations.revokedSerials.map(({ serial, expiresAt }) => [encode(serial), expiresAt]));
  const denied = new Set(revocations.deniedInstanceIds.map(encode));
  const { quarantined, revokedAgents: revokedAgentIds } = data;
  const revokedAgents = new Set(revokedAgentIds);
  const orderedRevoked = [...agentIds].filter((id) => revokedAgents.has(id));
  if (revokedAgentIds && (orderedRevoked.length !== revokedAgentIds.length
    || orderedRevoked.some((id, index) => id !== revokedAgentIds[index]))) {
    throw new Error('Invalid directory revoked agent membership or order');
  }
  if (quarantined) {
    if (quarantined.some((id) => denied.has(id))) throw new Error('Directory quarantines a denied instance');
    const ordered = members.map(({ grant }) => grant.instanceId).filter((id) => quarantined.includes(id));
    if (ordered.length !== quarantined.length || ordered.some((id, i) => id !== quarantined[i])) {
      throw new Error('Invalid directory quarantine membership or order');
    }
    room.quarantined = Object.freeze(quarantined);
  }
  const serials = new Set([encode(adminMeta.serial), encode(certificateMetadata(decode(genesis.signer)).serial)]);
  if (data.signer !== genesis.signer) {
    const serial = encode(certificateMetadata(signer).serial);
    if (serials.has(serial)) throw new Error('Repeated certificate serial');
    serials.add(serial);
  }

  const histories = [];
  for (const [i, history] of data.certificates.entries()) {
    const peer = room.peers[i];
    const retired = revokedAgents.has(members[i].grant.agentId);
    const instanceDenied = denied.has(members[i].grant.instanceId);
    if (retired && !instanceDenied) throw new Error('Directory revocation omitted an instance of a revoked agent');
    const retainAfter = issuedAt - (retired ? MAX_HISTORICAL_AGE + 2 * CLOCK_SKEW : CLOCK_SKEW);
    let prior: HistoricalCertificate | undefined;
    const records = new Map<string, HistoricalCertificate>();
    for (const encoded of history) {
      const record = decode(encoded);
      const { validFrom } = certificateMetadata(record);
      const cert = await room.trust.verifyInstanceCertificate({ admin, instance: record }, peer.agentId, peer.instanceId, validFrom);
      const { certHash, serial, expiresAt } = cert;
      if (cert.kind !== 'agent' || cert.coHosted || !equalBytes(cert.publicKey, room.keys[i])) {
        throw new Error('Directory renewal changed the certified instance identity');
      }
      if (validFrom > issuedAt || (prior && (serialOrder(serial, prior.serial) <= 0
        || validFrom < prior.validFrom || expiresAt < prior.expiresAt))) {
        throw new Error('Directory renewal is out of serial or validity order');
      }
      const id = encode(serial);
      if (serials.has(id)) throw new Error('Repeated certificate serial');
      serials.add(id);
      const revokedExpiry = revoked.get(id);
      if ((revokedExpiry !== undefined && revokedExpiry !== expiresAt)
        || (instanceDenied && retainAfter < expiresAt && revokedExpiry === undefined)) {
        throw new Error('Directory revocation omitted a live serial or changed its expiry');
      }
      prior = { record, serial, validFrom, expiresAt };
      records.set(encode(certHash), prior);
    }
    peer.chain = { admin, instance: prior!.record };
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

function requireSignerSeed(seed: Uint8Array, cert: Uint8Array, role = 'Revocation') {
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
    const room = await verifyRoom(manifest, now);
    const directory = signedDirectory(manifest, snapshotGenesis(room, data), adminSeed);
    requireSignature(directory, decode(data.admin));
    return directory;
  } finally {
    adminSeed.fill(0);
    revokerSeed.fill(0);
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
  previous: Directory, authority: Authority, action: 'renew' | 'revoke' | 'revoke-agent' | 'refresh' | 'quarantine' | 'release' | 'enroll',
  target: number | undefined, now: number, enrollment?: Proof,
): Promise<Directory> {
  requireInteger(now);
  previous = copyDirectory(previous);
  authority = { ...authority };
  const body = directoryBody(previous);
  const targeted = action === 'renew' || action === 'revoke' || action === 'revoke-agent' || action === 'quarantine' || action === 'release';
  if (targeted ? target === undefined || !Number.isInteger(target) || target < 0 || target >= body.certificates.length
    : (action !== 'refresh' && action !== 'enroll') || target !== undefined) {
    throw new TypeError('Invalid directory revision action or member');
  }
  if ((action === 'enroll') !== (enrollment !== undefined)) throw new TypeError('Directory enrollment requires a proof');
  if (action === 'renew' || action === 'enroll') requireCertificateCapacity(body.certificates);
  if (action === 'enroll' && body.certificates.length === MAX_DIRECTORY_INSTANCES) throw new Error('Directory instance roster is full');
  const proof = enrollment === undefined ? undefined : requireProof(enrollment);
  if (proof && now >= proof.grant.expiresAt) throw new Error('Enrollment grant has expired');
  const { data: genesis } = readRoomManifest(previous.manifest);
  const priorTime = revocationInterval(decode(body.list)).issuedAt;
  if (now < priorTime) throw new Error('Directory issuance time rollback');
  const masterHash = await fingerprint(genesis.members[0].grant.master);
  const room = await verifyDirectory(previous, masterHash, priorTime);
  if (proof && body.revokedAgents?.includes(proof.grant.agentId)) throw new Error('Cannot enroll an instance of a revoked agent');
  const { deniedInstanceIds, revokedSerials } = room.trust.revocations!;
  // A peer at the earliest accepted list time still applies its own revocation grace period.
  const retainAfter = now - MAX_HISTORICAL_AGE - 2 * CLOCK_SKEW;
  const revoked = new Map(revokedSerials.filter(({ expiresAt }) => retainAfter < expiresAt)
    .map((entry) => [encode(entry.serial), entry]));
  const denied = new Set(deniedInstanceIds.map(encode));
  const quarantined = new Set(body.quarantined);
  const admin = decode(genesis.admin);
  const adminMeta = certificateMetadata(admin);
  const earliest = Math.max(0, now - CLOCK_SKEW, adminMeta.validFrom);
  let signer = decode(body.signer);
  let signerMeta = certificateMetadata(signer);
  const used = new Set([adminMeta.serial, signerMeta.serial, certificateMetadata(decode(genesis.signer)).serial,
    ...body.certificates.flat().map((certificate) => certificateMetadata(decode(certificate)).serial)].map(encode));
  const adminSeed = decode(authority.adminSeed, ML_DSA_SEED_BYTES);
  const revokerSeed = decode(authority.revokerSeed, ML_DSA_SEED_BYTES);
  try {
    const unchanged = () => {
      requireSignerSeed(adminSeed, admin, 'Admin');
      requireSignerSeed(revokerSeed, signer);
      return previous;
    };
    if (proof) {
      const { agentId, instanceId } = proof.grant;
      const serial = crypto.getRandomValues(new Uint8Array(16));
      if (used.has(encode(serial))) throw new Error('Repeated certificate serial');
      const instance = await signInstance(admin, adminSeed, {
        publicKey: decode(proof.publicKey), serial, validFrom: earliest, expiresAt: Math.min(earliest + 30 * DAY, adminMeta.expiresAt),
        agentId: decode(agentId), instanceId: decode(instanceId), kind: 'agent', coHosted: false,
      });
      (body.enrollments ??= []).push({ proof, enrolledAt: now });
      body.certificates.push([encode(instance)]);
      used.add(encode(serial));
    } else if (target !== undefined) {
      const { agentId, instanceId, chain } = room.peers[target];
      const id = encode(instanceId);
      if (action === 'renew') {
        if (denied.has(id)) throw new Error('Cannot renew a denied instance');
        const prior = certificateMetadata(chain.instance);
        const serial = nextSerial(prior.serial, used);
        const validFrom = Math.max(earliest, prior.validFrom);
        const instance = await signInstance(admin, adminSeed, {
          publicKey: room.keys[target], serial, validFrom, expiresAt: Math.min(validFrom + 30 * DAY, adminMeta.expiresAt),
          agentId, instanceId, kind: 'agent', coHosted: false,
        });
        body.certificates[target].push(encode(instance));
        used.add(encode(serial));
      } else if (action === 'revoke') {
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
      if (!denied.has(encode(room.peers[index].instanceId))) continue;
      for (const { serial, expiresAt } of history.values()) {
        if (retainAfter < expiresAt) revoked.set(encode(serial), { serial, expiresAt });
      }
    }
    if (now + DAY > signerMeta.expiresAt && signerMeta.expiresAt < adminMeta.expiresAt) {
      const serial = nextSerial(signerMeta.serial, used);
      const validFrom = Math.max(earliest, signerMeta.validFrom);
      signer = await signRevocationSigner(admin, adminSeed, {
        publicKey: readCertificatePublicKey(signer), serial, validFrom, expiresAt: Math.min(validFrom + 90 * DAY, adminMeta.expiresAt),
      });
      signerMeta = certificateMetadata(signer);
      body.signer = encode(signer);
    }
    const nextUpdate = Math.min(now + DAY, signerMeta.expiresAt);
    if (nextUpdate <= now + CLOCK_SKEW) throw new Error('A current revocation list requires a fresh admin and signer chain');
    body.version++;
    body.list = encode(await signRevocations(signer, revokerSeed, {
      sequence: body.version, issuedAt: now, nextUpdate, deniedInstanceIds: [...denied].map((id) => decode(id)),
      revokedSerials: [...revoked.values()],
    }));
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
  await room.trust.verify(from.chain, from.agentId, from.instanceId, now);
  const eligible: number[] = [];
  const skipped: {
    index: number; reason: 'revoked' | 'expired'; error: RevokedCertificateError | CertificateValidityError;
  }[] = [];
  for (const [index, { chain, agentId, instanceId }] of room.peers.entries()) {
    if (index === sender || (members && !members.includes(index))) continue;
    try {
      await room.trust.verify(chain, agentId, instanceId, now);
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
      await room.trust.verify(chain, agentId, instanceId, now);
    } catch (error) {
      if (index === sender && error instanceof RevokedCertificateError) throw new EnvelopeError(error.message, { cause: error });
      throw error;
    }
    const timeline = snapshot.history[index];
    const verifyAt = async (cert: HistoricalCertificate | undefined, at: number) => {
      if (!cert || at < cert.validFrom || at >= cert.expiresAt) {
        throw new EnvelopeError('Envelope time or certificate hash does not match the room certificate history');
      }
      const historicalChain = { admin: chain.admin, instance: cert.record };
      try {
        await room.trust.verifyHistorical(historicalChain, agentId, instanceId, now, at);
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
