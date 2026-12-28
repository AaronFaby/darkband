import { equalBytes } from '@noble/post-quantum/utils.js';
import { requireBytes } from './bytes.ts';
import { generateSigningKeyPair, ML_DSA_PUBLIC_KEY_BYTES as KEY_BYTES, ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './mldsa.ts';

export type Chain = { admin: Uint8Array; instance: Uint8Array };

type CertificateFields = { publicKey: Uint8Array; serial: Uint8Array; validFrom: number; expiresAt: number };
type InstanceFields = CertificateFields & {
  agentId: Uint8Array;
  instanceId: Uint8Array;
  kind: 'agent' | 'human';
  coHosted: boolean;
};
export type RevocationFields = {
  sequence: number;
  issuedAt: number;
  nextUpdate: number;
  deniedInstanceIds: readonly Uint8Array[];
  revokedSerials: readonly { serial: Uint8Array; expiresAt: number }[];
};

const VERSION = 1;
const EVENT_LIST = 2;
const PERSISTENT_CERT = 2;
const PERSISTENT_LIST = 3;
// Reserved wire value for no scheduled expiry (9999-12-31T23:59:59Z).
export const NO_EXPIRY = 253402300799;
const ADMIN = 1;
const INSTANCE = 2;
const REVOCATION_SIGNER = 3;
const DAY = 86400;
export const CLOCK_SKEW = 300;
export const MAX_HISTORICAL_AGE = 60 * DAY;
const ID_BYTES = 16;
const CERT_CONTEXT = 'asm/v1/cert';
const LIST_CONTEXT = 'asm/v1/revocation';
const CERT_FIELDS_END = 116;
const CERT_BODY_BYTES = CERT_FIELDS_END + KEY_BYTES;
export const CERTIFICATE_BYTES = CERT_BODY_BYTES + ML_DSA_SIGNATURE_BYTES;
export const COMPACT_INSTANCE_CERTIFICATE_BYTES = CERTIFICATE_BYTES - KEY_BYTES;
const LIST_HEADER_BYTES = 81;
const SERIAL_ENTRY_BYTES = ID_BYTES + 8;
const ZERO_ID = new Uint8Array(ID_BYTES);

function copy(bytes: Uint8Array, name: string, length?: number) {
  requireBytes(bytes, length, name);
  return new Uint8Array(bytes);
}

// Read the key only after verifying the certificate chain.
export function readCertificatePublicKey(record: Uint8Array) {
  return copy(record, 'Certificate', CERTIFICATE_BYTES).subarray(CERT_FIELDS_END, CERT_BODY_BYTES);
}

export function compactInstanceCertificate(record: Uint8Array) {
  requireBytes(record, CERTIFICATE_BYTES, 'Instance certificate');
  const compact = new Uint8Array(COMPACT_INSTANCE_CERTIFICATE_BYTES);
  compact.set(record.subarray(0, CERT_FIELDS_END));
  compact.set(record.subarray(CERT_BODY_BYTES), CERT_FIELDS_END);
  return compact;
}

export function expandInstanceCertificate(compact: Uint8Array, publicKey: Uint8Array) {
  requireBytes(compact, COMPACT_INSTANCE_CERTIFICATE_BYTES, 'Compact instance certificate');
  requireBytes(publicKey, KEY_BYTES, 'Instance certificate public key');
  const record = new Uint8Array(CERTIFICATE_BYTES);
  record.set(compact.subarray(0, CERT_FIELDS_END));
  record.set(publicKey, CERT_FIELDS_END);
  record.set(compact.subarray(CERT_FIELDS_END), CERT_BODY_BYTES);
  return record;
}

async function digest(bytes: Uint8Array<ArrayBuffer>) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

function requireU53(value: number) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('Expected a nonnegative safe integer');
}

function readU53(view: DataView, offset: number) {
  const value = Number(view.getBigUint64(offset));
  requireU53(value);
  return value;
}

function requireInterval(start: number, end: number, maximum: number) {
  requireU53(start);
  requireU53(end);
  if (end <= start || end - start > maximum) throw new RangeError('Invalid validity interval');
}

function idKey(id: Uint8Array) {
  requireBytes(id, ID_BYTES, 'ID or serial');
  return String.fromCharCode(...id);
}

function writeCertificate(role: number, issuer: Uint8Array, fields: CertificateFields) {
  requireBytes(fields.serial, ID_BYTES, 'Certificate serial');
  requireBytes(fields.publicKey, KEY_BYTES, 'Certificate public key');
  const record = new Uint8Array(CERTIFICATE_BYTES);
  const view = new DataView(record.buffer);
  record[0] = fields.expiresAt === NO_EXPIRY ? PERSISTENT_CERT : VERSION;
  record[1] = role;
  record.set(issuer, 34);
  record.set(fields.serial, 50);
  requireInterval(fields.validFrom, fields.expiresAt, Number.MAX_SAFE_INTEGER);
  view.setBigUint64(66, BigInt(fields.validFrom));
  view.setBigUint64(74, BigInt(fields.expiresAt));
  record.set(fields.publicKey, CERT_FIELDS_END);
  return record;
}

function readCertificate(record: Uint8Array<ArrayBuffer>, role: number) {
  if (record[1] !== role) throw new Error('Invalid certificate version or role');
  const view = new DataView(record.buffer);
  const org = record.subarray(2, 34);
  const issuer = record.subarray(34, 50);
  const serial = record.subarray(50, 66);
  const validFrom = readU53(view, 66);
  const expiresAt = readU53(view, 74);
  const agentId = record.subarray(82, 98);
  const instanceId = record.subarray(98, 114);
  const kindCode = record[114];
  const hostedCode = record[115];
  if (role === INSTANCE) {
    if ((kindCode !== 1 && kindCode !== 2) || hostedCode > 1) throw new Error('Invalid instance kind or hosting');
  } else if (!equalBytes(agentId, ZERO_ID) || !equalBytes(instanceId, ZERO_ID) || kindCode || hostedCode) {
    throw new Error('Unexpected identity fields on a non-instance certificate');
  }
  if (role === ADMIN && !equalBytes(issuer, ZERO_ID)) throw new Error('Invalid admin issuer');
  const persistent = expiresAt === NO_EXPIRY;
  if (record[0] !== (persistent ? PERSISTENT_CERT : VERSION)) throw new Error('Invalid certificate version or lifetime');
  const maximum = persistent ? NO_EXPIRY : role === INSTANCE ? 30 * DAY : role === REVOCATION_SIGNER ? 90 * DAY : Number.MAX_SAFE_INTEGER;
  requireInterval(validFrom, expiresAt, maximum);
  const kind = kindCode === 1 ? 'agent' : 'human';
  const publicKey = record.subarray(CERT_FIELDS_END, CERT_BODY_BYTES);
  return { org, issuer, serial, validFrom, expiresAt, agentId, instanceId, kind, coHosted: hostedCode === 1, publicKey } as const;
}

export function certificateMetadata(record: Uint8Array) {
  const bytes = copy(record, 'Certificate', CERTIFICATE_BYTES);
  if (bytes[1] !== ADMIN && bytes[1] !== INSTANCE && bytes[1] !== REVOCATION_SIGNER) {
    throw new Error('Invalid certificate role');
  }
  const { serial, validFrom, expiresAt } = readCertificate(bytes, bytes[1]);
  return { serial, validFrom, expiresAt };
}

// Read the hosting label only from an already verified instance certificate.
export function readInstanceCoHosted(record: Uint8Array): boolean {
  return readCertificate(copy(record, 'Instance certificate', CERTIFICATE_BYTES), INSTANCE).coHosted;
}

// Read the kind from a verified directory binding. Live credential checks happen separately.
export function readInstanceKind(record: Uint8Array): InstanceFields['kind'] {
  return readCertificate(copy(record, 'Instance certificate', CERTIFICATE_BYTES), INSTANCE).kind;
}

function requireChild(child: CertificateFields, admin: CertificateFields) {
  if ((child.expiresAt === NO_EXPIRY) !== (admin.expiresAt === NO_EXPIRY)) throw new Error('Certificate identity policy mismatch');
  if (equalBytes(child.serial, admin.serial) || child.validFrom < admin.validFrom || child.expiresAt > admin.expiresAt) {
    throw new Error('Invalid child certificate serial or lifetime');
  }
}

function signAs(record: Uint8Array, context: string, seed: Uint8Array, issuerPublicKey: Uint8Array) {
  const body = record.subarray(0, record.length - ML_DSA_SIGNATURE_BYTES);
  const signature = sign(context, body, seed);
  if (!verify(context, body, signature, issuerPublicKey)) throw new Error('Signing seed does not match issuer');
  record.set(signature, body.length);
}

export async function signAdmin(masterSeed: Uint8Array, fields: CertificateFields) {
  requireBytes(masterSeed, ML_DSA_SEED_BYTES, 'Master seed');
  const record = writeCertificate(ADMIN, ZERO_ID, fields);
  const master = generateSigningKeyPair(masterSeed);
  try {
    record.set(await digest(master.publicKey), 2);
    record.set(sign(CERT_CONTEXT, record.subarray(0, CERT_BODY_BYTES), master.privateSeed), CERT_BODY_BYTES);
    return record;
  } finally {
    master.privateSeed.fill(0);
  }
}

function signChild(adminRecord: Uint8Array, seed: Uint8Array, role: number, fields: CertificateFields, instance?: InstanceFields) {
  const admin = readCertificate(copy(adminRecord, 'Admin certificate', CERTIFICATE_BYTES), ADMIN);
  const record = writeCertificate(role, admin.serial, fields);
  record.set(admin.org, 2);
  if (instance) {
    requireBytes(instance.agentId, ID_BYTES, 'Agent ID');
    requireBytes(instance.instanceId, ID_BYTES, 'Instance ID');
    if ((instance.kind !== 'agent' && instance.kind !== 'human') || typeof instance.coHosted !== 'boolean') {
      throw new Error('Invalid instance kind or hosting');
    }
    record.set(instance.agentId, 82);
    record.set(instance.instanceId, 98);
    record[114] = instance.kind === 'agent' ? 1 : 2;
    record[115] = Number(instance.coHosted);
  }
  requireChild(readCertificate(record, role), admin);
  signAs(record, CERT_CONTEXT, seed, admin.publicKey);
  return record;
}

export async function signInstance(admin: Uint8Array, adminSeed: Uint8Array, fields: InstanceFields) {
  return signChild(admin, adminSeed, INSTANCE, fields, fields);
}

export async function signRevocationSigner(admin: Uint8Array, adminSeed: Uint8Array, fields: CertificateFields) {
  return signChild(admin, adminSeed, REVOCATION_SIGNER, fields);
}

function requireListInterval(issuedAt: number, nextUpdate: number, signer: CertificateFields, eventDriven: boolean) {
  const persistent = signer.expiresAt === NO_EXPIRY;
  if (persistent && !eventDriven) throw new Error('Persistent identities require event-driven revocation');
  requireInterval(issuedAt, nextUpdate, persistent ? NO_EXPIRY : eventDriven ? 90 * DAY : DAY);
  if (eventDriven && nextUpdate !== signer.expiresAt) throw new Error('Event-driven list must end at signer expiry');
  if (issuedAt < signer.validFrom || nextUpdate > signer.expiresAt) {
    throw new Error('Revocation list outlives signer interval');
  }
}

function listLength(instanceCount: number, serialCount: number) {
  return LIST_HEADER_BYTES + instanceCount * ID_BYTES + serialCount * SERIAL_ENTRY_BYTES + ML_DSA_SIGNATURE_BYTES;
}

export async function signRevocations(signerRecord: Uint8Array, signerSeed: Uint8Array, fields: RevocationFields, eventDriven = false) {
  const signer = readCertificate(copy(signerRecord, 'Revocation signer certificate', CERTIFICATE_BYTES), REVOCATION_SIGNER);
  const { sequence, issuedAt, nextUpdate } = fields;
  requireU53(sequence);
  requireListInterval(issuedAt, nextUpdate, signer, eventDriven);
  const instances = new Map<string, Uint8Array>();
  const serials = new Map<string, { serial: Uint8Array; expiresAt: number }>();
  for (const id of fields.deniedInstanceIds) instances.set(idKey(id), id);
  for (const entry of fields.revokedSerials) {
    requireU53(entry.expiresAt);
    serials.set(idKey(entry.serial), entry);
  }
  if (instances.size !== fields.deniedInstanceIds.length || serials.size !== fields.revokedSerials.length) {
    throw new Error('Duplicate revocation entry');
  }
  const record = new Uint8Array(listLength(instances.size, serials.size));
  const view = new DataView(record.buffer);
  record[0] = signer.expiresAt === NO_EXPIRY ? PERSISTENT_LIST : eventDriven ? EVENT_LIST : VERSION;
  record.set(signer.org, 1);
  record.set(signer.serial, 33);
  view.setBigUint64(49, BigInt(sequence));
  view.setBigUint64(57, BigInt(issuedAt));
  view.setBigUint64(65, BigInt(nextUpdate));
  view.setUint32(73, instances.size);
  view.setUint32(77, serials.size);
  let offset = LIST_HEADER_BYTES;
  for (const key of [...instances.keys()].sort()) {
    record.set(instances.get(key)!, offset);
    offset += ID_BYTES;
  }
  for (const key of [...serials.keys()].sort()) {
    const { serial, expiresAt } = serials.get(key)!;
    record.set(serial, offset);
    view.setBigUint64(offset + ID_BYTES, BigInt(expiresAt));
    offset += SERIAL_ENTRY_BYTES;
  }
  signAs(record, LIST_CONTEXT, signerSeed, signer.publicKey);
  return record;
}

function requireSignature(record: Uint8Array, bodyLength: number, context: string, publicKey: Uint8Array) {
  if (!verify(context, record.subarray(0, bodyLength), record.subarray(bodyLength), publicKey)) {
    throw new Error('Invalid identity signature');
  }
}

function requireFreshList(issuedAt: number, nextUpdate: number, now: number) {
  if (issuedAt - now > CLOCK_SKEW || now >= nextUpdate - CLOCK_SKEW) {
    throw new RevocationListFreshnessError('Revocation list is not current');
  }
}

type Certificate = ReturnType<typeof readCertificate>;

export function revocationInterval(record: Uint8Array) {
  if (record.length < listLength(0, 0) || ![VERSION, EVENT_LIST, PERSISTENT_LIST].includes(record[0])) throw new Error('Invalid revocation list version or length');
  const view = new DataView(record.buffer, record.byteOffset, record.byteLength);
  return { instanceCount: view.getUint32(73), issuedAt: readU53(view, 57), nextUpdate: readU53(view, 65), eventDriven: record[0] !== VERSION, persistent: record[0] === PERSISTENT_LIST };
}

function readRevocations(record: Uint8Array<ArrayBuffer>, admin: Certificate, signer: Certificate) {
  const { issuedAt, nextUpdate, eventDriven, instanceCount } = revocationInterval(record);
  if (!equalBytes(record.subarray(1, 33), signer.org) || !equalBytes(record.subarray(33, 49), signer.serial)) {
    throw new Error('Revocation list does not match its signer');
  }
  const view = new DataView(record.buffer);
  const sequence = readU53(view, 49);
  const serialCount = view.getUint32(77);
  if (record.length !== listLength(instanceCount, serialCount)) throw new Error('Invalid revocation list length');
  requireListInterval(issuedAt, nextUpdate, signer, eventDriven);
  requireSignature(record, record.length - ML_DSA_SIGNATURE_BYTES, LIST_CONTEXT, signer.publicKey);

  const instances = new Set<string>();
  const serials = new Map<string, number>();
  let offset = LIST_HEADER_BYTES;
  let previous = '';
  for (let i = 0; i < instanceCount; i++) {
    const id = idKey(record.subarray(offset, offset + ID_BYTES));
    if (id <= previous) throw new Error('Unsorted or repeated denied instance');
    instances.add(id);
    previous = id;
    offset += ID_BYTES;
  }
  previous = '';
  for (let i = 0; i < serialCount; i++) {
    const serial = idKey(record.subarray(offset, offset + ID_BYTES));
    if (serial <= previous) throw new Error('Unsorted or repeated revoked serial');
    serials.set(serial, readU53(view, offset + ID_BYTES));
    previous = serial;
    offset += SERIAL_ENTRY_BYTES;
  }
  if (serials.has(idKey(admin.serial)) || serials.has(idKey(signer.serial))) throw new Error('Revoked list signer chain');
  return { sequence, issuedAt, nextUpdate, instances, serials, signerValidFrom: signer.validFrom };
}

function requireCurrentCertificate(cert: Certificate, now: number) {
  if (now < cert.validFrom || now >= cert.expiresAt) throw new CertificateValidityError();
}

export class CertificateValidityError extends Error {
  constructor(message = 'Certificate is outside its validity interval') {
    super(message);
  }
}
export class RevokedCertificateError extends Error {}
export class RevocationListFreshnessError extends Error {}

export class Trust {
  readonly #master: Uint8Array<ArrayBuffer>;
  readonly #org: Promise<Uint8Array<ArrayBuffer>>;
  // shortcut: revision history lives in memory until the client has durable local trust storage.
  #current?: ReturnType<typeof readRevocations> & { digest: Uint8Array };

  readonly #policy: boolean | 'persistent';

  /** @param policy Pin `false` for Strict daily, `true` for Strict event-driven, or `'persistent'` for no scheduled expiry. */
  constructor(masterPublicKey: Uint8Array, policy: boolean | 'persistent' = false) {
    this.#policy = policy;
    this.#master = copy(masterPublicKey, 'Pinned master public key', KEY_BYTES);
    this.#org = digest(this.#master);
  }

  get persistent(): boolean {
    return this.#policy === 'persistent';
  }

  get sequence(): number | undefined {
    return this.#current?.sequence;
  }

  get cutoff(): number | undefined {
    if (this.#current) return this.#current.nextUpdate - CLOCK_SKEW;
  }

  get revocations(): RevocationFields | undefined {
    const current = this.#current;
    if (!current) return;
    const { sequence, issuedAt, nextUpdate, instances, serials } = current;
    const bytes = (value: string) => Uint8Array.from(value, (character) => character.charCodeAt(0));
    return {
      sequence, issuedAt, nextUpdate, deniedInstanceIds: [...instances].map(bytes),
      revokedSerials: [...serials].map(([serial, expiresAt]) => ({ serial: bytes(serial), expiresAt })),
    };
  }

  async verifyAdminCertificate(record: Uint8Array, now: number) {
    const { publicKey, serial, validFrom, expiresAt } = await this.#verifyAdmin(copy(record, 'Admin certificate', CERTIFICATE_BYTES), now);
    return { publicKey, serial, validFrom, expiresAt };
  }

  async #verifyAdmin(adminRecord: Uint8Array<ArrayBuffer>, now: number) {
    requireU53(now);
    const admin = readCertificate(adminRecord, ADMIN);
    requireCurrentCertificate(admin, now);
    if (!equalBytes(admin.org, await this.#org)) throw new Error('Admin certificate does not match its organization');
    requireSignature(adminRecord, CERT_BODY_BYTES, CERT_CONTEXT, this.#master);
    return admin;
  }

  async #verifyChain(adminRecord: Uint8Array<ArrayBuffer>, childRecord: Uint8Array<ArrayBuffer>, role: number, now: number) {
    const admin = await this.#verifyAdmin(adminRecord, now);
    if ((admin.expiresAt === NO_EXPIRY) !== this.persistent) throw new Error('Administrator identity policy mismatch');
    const child = readCertificate(childRecord, role);
    requireChild(child, admin);
    requireCurrentCertificate(child, now);
    if (!equalBytes(child.org, admin.org) || !equalBytes(child.issuer, admin.serial)) {
      throw new Error('Certificate chain does not match its organization or issuer');
    }
    requireSignature(childRecord, CERT_BODY_BYTES, CERT_CONTEXT, admin.publicKey);
    return { admin, child };
  }

  async update(adminCert: Uint8Array, signerCert: Uint8Array, list: Uint8Array, now: number) {
    const listRecord = copy(list, 'Revocation list');
    const { issuedAt, nextUpdate, eventDriven, persistent } = revocationInterval(listRecord);
    if ((persistent ? 'persistent' : eventDriven) !== this.#policy) throw new Error('Revocation policy does not match the pinned mode');
    requireFreshList(issuedAt, nextUpdate, now);
    const { admin, child } = await this.#verifyChain(
      copy(adminCert, 'Admin certificate', CERTIFICATE_BYTES),
      copy(signerCert, 'Revocation signer certificate', CERTIFICATE_BYTES), REVOCATION_SIGNER, now,
    );
    const next = readRevocations(listRecord, admin, child);
    const hash = await digest(listRecord);
    const current = this.#current;
    if (current) {
      if (next.sequence < current.sequence || (next.sequence === current.sequence && !equalBytes(hash, current.digest))) {
        throw new Error('Revocation sequence rollback or conflict');
      }
      if (current.serials.has(idKey(admin.serial)) || current.serials.has(idKey(child.serial))) {
        throw new Error('Previously revoked list signer chain');
      }
      for (const id of current.instances) {
        if (!next.instances.has(id)) throw new Error('Revocation list dropped a denied instance');
      }
      for (const [serial, expiresAt] of current.serials) {
        const nextExpiry = next.serials.get(serial);
        if (nextExpiry === undefined ? now - MAX_HISTORICAL_AGE - CLOCK_SKEW < expiresAt : nextExpiry !== expiresAt) {
          throw new Error('Revocation list dropped or changed a revoked serial');
        }
      }
    }
    this.#current = { ...next, digest: hash };
  }

  async verifyInstanceCertificate(chain: Chain, expectedAgentId: Uint8Array, expectedInstanceId: Uint8Array, at: number) {
    const agentId = copy(expectedAgentId, 'Expected agent ID', ID_BYTES);
    const instanceId = copy(expectedInstanceId, 'Expected instance ID', ID_BYTES);
    const instanceRecord = copy(chain.instance, 'Instance certificate', CERTIFICATE_BYTES);
    const { admin, child } = await this.#verifyChain(copy(chain.admin, 'Admin certificate', CERTIFICATE_BYTES), instanceRecord, INSTANCE, at);
    if (!equalBytes(child.agentId, agentId) || !equalBytes(child.instanceId, instanceId)) {
      throw new Error('Certificate does not match expected identity');
    }
    const certHash = await digest(instanceRecord);
    const { publicKey, kind, coHosted, validFrom, expiresAt, serial } = child;
    return { publicKey, certHash, kind, coHosted, validFrom, expiresAt, serial, adminSerial: admin.serial };
  }

  verify(chain: Chain, expectedAgentId: Uint8Array, expectedInstanceId: Uint8Array, now: number) {
    return this.verifyHistorical(chain, expectedAgentId, expectedInstanceId, now, now);
  }

  async verifyHistorical(chain: Chain, expectedAgentId: Uint8Array, expectedInstanceId: Uint8Array, now: number, signedAt: number) {
    requireU53(now);
    const instanceId = copy(expectedInstanceId, 'Expected instance ID', ID_BYTES);
    const { publicKey, certHash, kind, coHosted, validFrom, expiresAt, serial, adminSerial } =
      await this.verifyInstanceCertificate(chain, expectedAgentId, instanceId, signedAt);
    const current = this.#current;
    if (!current || now < current.signerValidFrom) throw new Error('No current revocation list');
    requireFreshList(current.issuedAt, current.nextUpdate, now);
    if (current.instances.has(idKey(instanceId)) || current.serials.has(idKey(adminSerial)) || current.serials.has(idKey(serial))) {
      throw new RevokedCertificateError('Revoked instance or certificate');
    }
    if (now - signedAt > MAX_HISTORICAL_AGE) {
      throw new CertificateValidityError('Certificate time is outside the historical verification window');
    }
    return { publicKey, certHash, kind, coHosted, validFrom, expiresAt };
  }
}
