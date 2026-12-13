import { equalBytes } from '@noble/post-quantum/utils.js';
import {
  CERTIFICATE_BYTES, CLOCK_SKEW, certificateMetadata, readCertificatePublicKey, RevokedCertificateError, revocationInterval,
  signInstance, signRevocations, signRevocationSigner,
} from './crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { EnvelopeError } from './crypto/pairwise.ts';
import { decodeField, parseEnvelope, requireInteger, utf8 } from './crypto/pairwise-wire.ts';
import { decode, encode, fields, readRoomManifest, verifyRoom, type Manifest, type Proof, type Room } from './local.ts';

export type Directory = { manifest: Manifest; body: string; signature: string };
export type Authority = { adminSeed: string; revokerSeed: string };

const CONTEXT = 'asm/v1/directory';
const DAY = 86400;
// shortcut: retain all 80 certificates below the relay's 1 MiB limit until signed history can be compacted.
const MAX_CERTIFICATES = 80;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
type Body = { room: string; version: number; signer: string; list: string; certificates: [string[], string[]] };
type HistoricalCertificate = ReturnType<typeof certificateMetadata> & { record: Uint8Array<ArrayBuffer> };
const verified = new WeakMap<Room, { body: string; version: number; history: Map<string, HistoricalCertificate>[] }>();

function copyDirectory(directory: Directory): Directory {
  fields(directory, 'manifest', 'body', 'signature');
  return { ...directory, manifest: { ...directory.manifest } };
}

function directoryBody(directory: Directory): Body {
  fields(directory, 'manifest', 'body', 'signature');
  const bytes = decode(directory.body);
  const { room, version, signer, list, certificates } = fields(JSON.parse(decoder.decode(bytes)),
    'room', 'version', 'signer', 'list', 'certificates');
  decodeField(room, 32);
  decodeField(signer, CERTIFICATE_BYTES);
  decodeField(list);
  requireInteger(version);
  if (version < 1 || !Array.isArray(certificates) || certificates.length !== 2
    || certificates.some((member) => !Array.isArray(member) || member.length < 1)) {
    throw new Error('Invalid directory revision or membership history');
  }
  if (certificates[0].length + certificates[1].length > MAX_CERTIFICATES) {
    throw new Error('Directory certificate history exceeds 80 records');
  }
  for (const history of certificates) for (const record of history) decodeField(record, CERTIFICATE_BYTES);
  const data = { room, version, signer, list, certificates } as Body;
  if (!equalBytes(bytes, utf8.encode(JSON.stringify(data)))) throw new Error('Noncanonical directory');
  return data;
}

export function directoryVersion(directory: Directory): number {
  return directoryBody(directory).version;
}

export function directoryMembers(directory: Directory) {
  return readRoomManifest(directory.manifest).data.members.map(({ grant, publicKey }) => ({ grant, publicKey }));
}

export function directoryCertificate(directory: Directory, target: 0 | 1): string {
  return directoryBody(directory).certificates[target].at(-1)!;
}

export function directoryDeadlines(directory: Directory) {
  const { signer, list } = directoryBody(directory);
  const { data: genesis } = readRoomManifest(directory.manifest);
  const { issuedAt, nextUpdate } = revocationInterval(decode(list));
  return { issuedAt, list: nextUpdate, signer: certificateMetadata(decode(signer)).expiresAt,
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
  for (const [i, history] of previous.certificates.entries()) {
    if (history.some((record, position) => next.certificates[i][position] !== record)) {
      throw new Error('Directory certificate history rollback or conflict');
    }
  }
  const added = next.certificates.flat().length - previous.certificates.flat().length;
  if (added > next.version - previous.version) throw new Error('Too many certificate changes for the directory revision');
}

function snapshotGenesis(room: Room, genesis: ReturnType<typeof readRoomManifest>['data']): Body {
  return {
    room: room.id, version: 1, signer: genesis.signer, list: genesis.list,
    certificates: [[genesis.members[0].instance], [genesis.members[1].instance]],
  };
}

export async function verifyDirectory(
  directory: Directory, masterHash: string, now: number, previous?: Directory, ownProof?: Proof,
): Promise<Room> {
  requireInteger(now);
  directory = copyDirectory(directory);
  previous = previous === undefined ? undefined : copyDirectory(previous);
  ownProof = ownProof === undefined ? undefined : { ...ownProof, grant: { ...ownProof.grant } };
  const data = directoryBody(directory);
  const { data: genesis } = readRoomManifest(directory.manifest);
  if (await fingerprint(genesis.members[0].grant.master) !== masterHash) throw new Error('Directory organization does not match the pinned master');
  const original = decode(genesis.list);
  const room = await verifyRoom(directory.manifest, revocationInterval(original).issuedAt, ownProof);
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
    for (const [i, member] of genesis.members.entries()) {
      if (previouslyDenied.has(member.grant.instanceId) && data.certificates[i].length > prior.certificates[i].length) {
        throw new Error('Directory issued a certificate to a denied instance');
      }
    }
  }
  await room.trust.update(admin, signer, list, now);
  if (room.trust.sequence !== data.version) throw new Error('Directory and revocation sequence disagree');
  const revocations = room.trust.revocations!;
  const revoked = new Map(revocations.revokedSerials.map(({ serial, expiresAt }) => [encode(serial), expiresAt]));
  const denied = new Set(revocations.deniedInstanceIds.map(encode));
  const serials = new Set([encode(certificateMetadata(admin).serial), encode(certificateMetadata(decode(genesis.signer)).serial)]);
  if (data.signer !== genesis.signer) {
    const serial = encode(certificateMetadata(signer).serial);
    if (serials.has(serial)) throw new Error('Repeated certificate serial');
    serials.add(serial);
  }

  const histories = [];
  for (const [i, history] of data.certificates.entries()) {
    const peer = room.peers[i];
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
        || (denied.has(encode(peer.instanceId)) && issuedAt - CLOCK_SKEW < expiresAt && revokedExpiry === undefined)) {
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
  const bytes = utf8.encode(JSON.stringify(body));
  return { manifest, body: encode(bytes), signature: encode(sign(CONTEXT, bytes, seed)) };
}

function requireSignerSeed(seed: Uint8Array, cert: Uint8Array) {
  const key = generateSigningKeyPair(seed);
  key.privateSeed.fill(0);
  if (!equalBytes(readCertificatePublicKey(cert), key.publicKey)) throw new Error('Revocation seed does not match the certified signer');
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
  previous: Directory, authority: Authority, action: 'renew' | 'revoke' | 'refresh', target: 0 | 1 | undefined, now: number,
): Promise<Directory> {
  requireInteger(now);
  previous = copyDirectory(previous);
  authority = { ...authority };
  if ((action === 'refresh' && target !== undefined)
    || ((action === 'renew' || action === 'revoke') && target !== 0 && target !== 1)
    || (action !== 'renew' && action !== 'revoke' && action !== 'refresh')) {
    throw new TypeError('Invalid directory revision action or member');
  }
  const body = directoryBody(previous);
  if (action === 'renew' && body.certificates[0].length + body.certificates[1].length === MAX_CERTIFICATES) {
    throw new Error('Directory certificate history is full');
  }
  const { data: genesis } = readRoomManifest(previous.manifest);
  const priorTime = revocationInterval(decode(body.list)).issuedAt;
  if (now < priorTime) throw new Error('Directory issuance time rollback');
  const masterHash = await fingerprint(genesis.members[0].grant.master);
  const room = await verifyDirectory(previous, masterHash, priorTime);
  const { deniedInstanceIds, revokedSerials } = room.trust.revocations!;
  // A peer at the earliest accepted list time still applies its own revocation grace period.
  const retainAfter = now - 2 * CLOCK_SKEW;
  const revoked = new Map(revokedSerials.filter(({ expiresAt }) => retainAfter < expiresAt)
    .map((entry) => [encode(entry.serial), entry]));
  const denied = new Set(deniedInstanceIds.map(encode));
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
    if (target !== undefined) {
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
      } else {
        denied.add(id);
        for (const record of body.certificates[target]) {
          const { serial, expiresAt } = certificateMetadata(decode(record));
          if (retainAfter < expiresAt) revoked.set(encode(serial), { serial, expiresAt });
        }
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

export async function deliveryRoom(directory: Directory, room: Room, wire: string, now: number): Promise<Room> {
  const snapshot = verified.get(room);
  if (!snapshot || snapshot.body !== directory.body || snapshot.version !== room.trust.sequence) {
    throw new Error('Delivery requires the verified directory snapshot');
  }
  let envelope: ReturnType<typeof parseEnvelope>;
  try {
    envelope = parseEnvelope(wire);
  } catch (error) {
    throw new EnvelopeError('Invalid delivery envelope', { cause: error });
  }
  const sender = room.peers.findIndex(({ instanceId }) => equalBytes(instanceId, envelope.senderInstance));
  if (encode(envelope.room) !== room.id || sender === -1 || !equalBytes(room.peers[sender].agentId, envelope.senderAgent)
    || !equalBytes(room.peers[1 - sender].instanceId, envelope.recipientInstance)) {
    throw new EnvelopeError('Envelope does not match the room peers');
  }
  const recipient = room.peers[1 - sender];
  const sequence = room.trust.sequence;
  await room.trust.verify(recipient.chain, recipient.agentId, recipient.instanceId, now);
  if (room.trust.revocations!.deniedInstanceIds.some((id) => equalBytes(id, envelope.senderInstance))) {
    throw new EnvelopeError('Revoked sender instance');
  }
  const peers = await Promise.all(room.peers.map(async (peer, i) => {
    try {
      const hash = i === sender ? envelope.senderCertHash : envelope.recipientCertHash;
      const historical = snapshot.history[i].get(encode(hash));
      if (!historical || envelope.openedAt < historical.validFrom || envelope.ts < envelope.openedAt || envelope.ts >= historical.expiresAt) {
        throw new EnvelopeError('Envelope time or certificate hash does not match the room certificate history');
      }
      if (i === sender) await room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now);
      const historicalChain = { admin: peer.chain.admin, instance: historical.record };
      await room.trust.verifyHistorical(historicalChain, peer.agentId, peer.instanceId, now, envelope.ts);
      return { ...peer, historicalChain };
    } catch (error) {
      if (error instanceof RevokedCertificateError) throw new EnvelopeError(error.message, { cause: error });
      throw error;
    }
  }));
  if (room.trust.sequence !== sequence) throw new Error('Trust changed during delivery authentication');
  return { ...room, peers };
}
