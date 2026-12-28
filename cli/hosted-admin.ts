import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { CERTIFICATE_BYTES, certificateMetadata, CLOCK_SKEW, NO_EXPIRY, readCertificatePublicKey, RevocationListFreshnessError,
  signAdmin, Trust } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_PUBLIC_KEY_BYTES, ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { decodeField } from '../src/crypto/pairwise-wire.ts';
import { adminRotationSerial, createDirectory, directoryAdmin, directoryCertificate, directoryDeadlines, directoryMembers,
  directoryInstanceCount, directoryRevokedAgents, directoryRoom, directoryVersion,
  MAX_DIRECTORY_AGENTS, MAX_DIRECTORY_INSTANCES, MAX_DIRECTORY_RECORDS,
  requireDirectoryCertificateCapacity, reviseDirectory, sameDirectory, verifyDirectory, type Authority, type Directory } from '../src/directory.ts';
import { invite, PENDING_BATCH_SIZE, type Invite } from '../src/enrollment.ts';
import { decode, encode, fields, issueWithAdmin, relayOrigin, requireAgentName, requireProof, requireRetention, type Proof,
  type Grant, type Retention } from '../src/local.ts';
import { authenticatedHostedRequest, directoryResponseLimit, hostedRequest, RelayResponseError, RelayUnavailableError } from './http.ts';
import { fingerprint, nowSeconds, randomId, requiredMembers, roles } from './provision.ts';
import { adminDirectoryState, clearAdminEnrollmentDraft, connectBoundSigner, directoryKey, enrollmentPublicationKey,
  PendingRotationError, postDirectory, publicationKey, requireNoRotationClaim, rotationClaim, setAdminDirectoryState, setRotationClaim } from './signer.ts';
import { directory, metadata, openExistingState, readDocument, requireManualProvisioning, setMetadata, storeMetadata, transaction, writeDocument } from './state.ts';

interface Admin extends Authority {
  relay: string;
  masterHash: string;
  adminCert: string;
  invites: Invite[];
  fallbackDays?: number;
  retention?: Retention;
  allowCoHosted?: true;
  allowHumans?: true;
  eventDriven?: true;
}

type Revision = { directory: Directory; certificate?: string; target?: number };
type EnrollmentInvite = { invite: Invite; output?: string; denied?: true };
type RotationRequest = { master: string; room: string; previousAdmin: string; publicKey: string };
type PendingRotation = { request: RotationRequest; seed: string };

class StagedListCutoffError extends Error {}

const adminKey = 'hosted:admin';
const enrollmentInvitesKey = 'hosted:sibling-invites';
const pendingRotationKey = 'hosted:admin-rotation';
const day = 86400;

export function roleIndex(role: string | undefined): number {
  const target = roles.findIndex((name) => name === role);
  if (target === -1) throw new Error('Choose author, reviewer, tester or operator');
  return target;
}

function requireRole(admin: Admin, target: number): void {
  if (admin.invites[0]?.owner || !admin.invites[target]) throw new Error(`The ${roles[target]} role is not configured for this room`);
}

function requireAdmin(db: DatabaseSync): Admin {
  const admin = metadata<Admin>(db, adminKey);
  if (!admin) throw new Error('Initialize hosted administrator state with init --remote first');
  return admin;
}

export function ownerSetup(db: DatabaseSync) {
  const { relay, masterHash, invites, allowCoHosted, adminCert } = requireAdmin(db);
  if (!invites[0].owner) throw new Error('Expected a human-first organization');
  const persistent = certificateMetadata(decode(adminCert)).expiresAt === NO_EXPIRY;
  return { relay, masterHash, invitation: invites[0], allowCoHosted: !!allowCoHosted, policy: persistent ? 'persistent' : 'strict' };
}

export function replaceExpiredOwner(db: DatabaseSync, instance: string) {
  return transaction(db, () => {
    const admin = requireAdmin(db);
    const original = admin.invites[0];
    const now = nowSeconds();
    if (!original.owner || original.grant.instanceId !== instance || original.grant.expiresAt > now
      || adminDirectoryState(db, directoryKey)) return false;
    const seed = decode(admin.adminSeed, ML_DSA_SEED_BYTES);
    try {
      const grant = { ...original.grant, instanceId: randomId(), nonce: randomId(), expiresAt: now + 3600 };
      admin.invites = [invite(grant, seed, admin.adminCert, true)];
      setMetadata(db, adminKey, admin);
      return true;
    } finally { seed.fill(0); }
  });
}

export function hostedDeployment(workspace: string, dashboard = false): Pick<Admin, 'relay' | 'masterHash'> {
  const db = openExistingState(workspace);
  try {
    const { relay, masterHash } = requireAdmin(db);
    if (dashboard) wantedDirectory(db);
    return { relay, masterHash };
  } finally {
    db.close();
  }
}

function requireUnused(db: DatabaseSync, manual: boolean): void {
  if (manual) requireManualProvisioning(db);
  if (metadata(db, 'admin') || metadata(db, 'enrollment') || metadata(db, 'hosted:enrollment')) {
    throw new Error('This state directory already serves another Darkband role');
  }
}

export async function initializeHosted(
  db: DatabaseSync, workspace: string, origin: string, output: string | { provider: string; label: string }, members?: number, fallbackDays?: number, retention?: Retention,
  allowCoHosted = false, allowHumans = false, dailyRefresh = false, identityPolicy?: 'strict' | 'persistent', owner?: string, coHosted = false,
): Promise<void> {
  const relay = relayOrigin(origin);
  if (coHosted && (owner === undefined || !allowCoHosted)) throw new Error('--co-hosted requires --owner and --allow-co-hosted');
  if (owner !== undefined) {
    requireAgentName(owner);
    if (members !== undefined) throw new Error('--owner requires omitting --members');
    allowHumans = true;
  }
  if (identityPolicy === 'persistent' && dailyRefresh) throw new Error('--daily-refresh requires strict identities');
  const policy = requireRetention(retention);
  const destination = typeof output === 'string' ? directory(output, true, true) : undefined;
  if (destination === workspace) throw new Error('Choose a grant output directory separate from administrator state');
  const masterPath = join(workspace, 'master.json');
  const setup = transaction<{ admin?: Admin; masterSeed?: string }>(db, () => {
    requireUnused(db, typeof output === 'string');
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
        publicKey: administrator.publicKey, serial: decode(randomId()), validFrom,
        expiresAt: identityPolicy === 'persistent' ? NO_EXPIRY : validFrom + 365 * day,
      });
      const makeGrant = () => ({
        master: encode(master.publicKey), relay, agentId: randomId(), instanceId: randomId(), nonce: randomId(), expiresAt: now + 3600,
      });
      const invites = owner ? [invite({ ...makeGrant(), name: owner, kind: 'human', ...(coHosted ? { coHosted: true } : {}) },
        administrator.privateSeed, encode(adminCert), true)] : Array.from({ length: members ?? 2 }, () => invite(makeGrant(), seed));
      const created: Admin = {
        relay, masterHash, adminCert: encode(adminCert), adminSeed: encode(administrator.privateSeed),
        revokerSeed: encode(revoker.privateSeed), invites,
        ...(fallbackDays === undefined ? {} : { fallbackDays }),
        ...(policy === 'persistent' ? { retention: policy } : {}),
        ...(allowCoHosted ? { allowCoHosted: true } : {}),
        ...(allowHumans ? { allowHumans: true } : {}),
        ...(dailyRefresh ? {} : { eventDriven: true }),
      };
      admin = transaction(db, () => {
        requireUnused(db, typeof output === 'string');
        const saved = metadata<Admin>(db, adminKey);
        if (saved) return saved;
        if (typeof output !== 'string') storeMetadata(db, 'setup:organization', output);
        storeMetadata(db, adminKey, created);
        return created;
      });
    } finally {
      for (const privateSeed of [seed, master.privateSeed, administrator.privateSeed, revoker.privateSeed]) privateSeed.fill(0);
    }
  }
  const first = admin.invites[0].grant;
  if (first.name !== owner || !!first.coHosted !== coHosted) {
    const hint = first.name === undefined ? '' : ` Retry with --owner ${first.name} and the original hosting flags.`;
    throw new Error(`This organization already has a different bootstrap configuration.${hint}`);
  }
  const persistent = certificateMetadata(decode(admin.adminCert)).expiresAt === NO_EXPIRY;
  if (identityPolicy !== undefined && persistent !== (identityPolicy === 'persistent')) {
    throw new Error('This organization already has a different identity policy');
  }
  if (dailyRefresh && admin.eventDriven) throw new Error('This organization already uses event-driven revocation');
  if (admin.relay !== relay) throw new Error('This state directory already has a different relay');
  if (members !== undefined && admin.invites.length !== members) throw new Error('This room already has a different member count');
  if (fallbackDays !== undefined && admin.fallbackDays !== fallbackDays) throw new Error('This room already has a different fallback policy');
  if (retention !== undefined && (admin.retention ?? 'ephemeral') !== policy) throw new Error('This room already has a different retention policy');
  if ((admin.allowCoHosted === true) !== allowCoHosted) throw new Error('This room already has a different hosting policy');
  if ((admin.allowHumans === true) !== allowHumans) throw new Error('This room already has a different human membership policy');
  if (destination) {
    for (const [index, invite] of admin.invites.entries()) {
      writeDocument(join(destination, `${invite.owner ? 'owner' : roles[index]}.json`), invite);
    }
  }
  console.error(`Organization master key SHA-256 ${admin.masterHash}`);
  console.error(persistent
    ? 'Persistent identities. Stolen keys and concealed revocations can expose new messages indefinitely.'
    : admin.eventDriven
    ? 'Event-driven revocation. Upgrade all participants before enrollment. A relay can hide a revocation until credentials expire.'
    : 'Daily revocation lists. Keep the refresh schedule running.');
  console.error(`Keep ${masterPath} offline after initialization`);
}

async function enrollmentProofs(admin: Admin, invites = admin.invites): Promise<(Proof | null)[]> {
  const { proofs } = await authenticatedHostedRequest(admin.relay, 'pending',
    { invites, adminCert: admin.adminCert }, admin.adminSeed, nowSeconds());
  if (!Array.isArray(proofs) || proofs.length !== invites.length) throw new Error('Invalid pending enrollment response');
  return proofs.map((value: unknown, index) => {
    if (value === null) return null;
    const proof = requireProof(value);
    if (JSON.stringify(proof.grant) !== JSON.stringify(invites[index].grant)) {
      throw new Error('Enrollment proof does not match its issued grant');
    }
    return proof;
  });
}

function publicKeyFingerprint(publicKey: string): string {
  return fingerprint(decode(publicKey, ML_DSA_PUBLIC_KEY_BYTES));
}

export async function pending(db: DatabaseSync): Promise<void> {
  const admin = requireAdmin(db);
  const proofs = await enrollmentProofs(admin);
  console.log(JSON.stringify(proofs.map((proof, index) => ({
    ...(admin.invites[index].owner ? { role: 'owner', name: admin.invites[index].grant.name, kind: 'human' } : { role: roles[index] }),
    co_hosted: !!admin.invites[index].grant.coHosted, ...(proof ? {
      agent_id: proof.grant.agentId, instance_id: proof.grant.instanceId,
      fingerprint: publicKeyFingerprint(proof.publicKey),
    } : { status: 'awaiting_enrollment' }),
  }))));
}

export async function deny(db: DatabaseSync, target: number | 'owner'): Promise<void> {
  const admin = requireAdmin(db);
  if (target === 'owner') {
    if (!admin.invites[0].owner) throw new Error('This organization has no owner invitation');
    return denyInvite(admin, admin.invites, 0);
  }
  requireRole(admin, target);
  await denyInvite(admin, admin.invites, target);
}

async function denyInvite(admin: Admin, invites: Invite[], target: number): Promise<void> {
  const result = await authenticatedHostedRequest(admin.relay, 'deny',
    { invites, target, adminCert: admin.adminCert }, admin.adminSeed, nowSeconds());
  if (result.ok !== true) {
    throw new Error('Invalid enrollment denial response');
  }
}

export function directoryAgents(members: ReturnType<typeof directoryMembers>) {
  const agents = new Map<string, { name: string; index: number; kind?: Grant['kind'] }>();
  for (const [index, { grant }] of members.entries()) {
    if (!agents.has(grant.agentId)) agents.set(grant.agentId, { name: grant.name ?? roles[index], index, kind: grant.kind });
  }
  return agents;
}

function enrollmentInvites(db: DatabaseSync): EnrollmentInvite[] {
  return metadata<EnrollmentInvite[]>(db, enrollmentInvitesKey) ?? [];
}

function activeInvitations(saved: EnrollmentInvite[], members: ReturnType<typeof directoryMembers>, revoked: readonly string[], now: number) {
  const enrolled = new Set(members.map(({ grant }) => grant.instanceId));
  return saved.filter(({ invite: { grant }, denied }) => !denied && grant.expiresAt > now
    && !enrolled.has(grant.instanceId) && !revoked.includes(grant.agentId));
}

export function inviteEnrollment(db: DatabaseSync, value: string, output: string, newAgent: boolean, coHosted = false, human = false): void {
  if (newAgent) requireAgentName(value);
  const file = resolve(output);
  directory(dirname(file));
  const signed = createInvitation(db, value, newAgent, coHosted, human, file);
  writeDocument(file, signed);
  if (signed.grant.kind === 'human') console.error('Invited human identity');
  console.log(signed.grant.instanceId);
}

export function createInvitation(db: DatabaseSync, value: string, newAgent: boolean, coHosted: boolean, human: boolean, file?: string, guard?: () => void): Invite {
  const name = newAgent ? requireAgentName(value) : value;
  const role = roles.findIndex((role) => role === name);
  connectBoundSigner(db);
  const record = transaction(db, () => {
    guard?.();
    requireNoRotationClaim(db);
    const admin = requireAdmin(db);
    if (coHosted && !admin.allowCoHosted) throw new Error('This organization does not allow co-hosted instances');
    if (!newAgent && role !== -1) requireRole(admin, role);
    const directory = wantedDirectory(db);
    const members = directoryMembers(directory);
    const agents = directoryAgents(members);
    const [agentId, identity] = [...agents].find(([, agent]) => agent.name === name) ?? [];
    const revoked = directoryRevokedAgents(directory);
    if (!newAgent && agentId === undefined) throw new Error('Choose a configured organization role or named agent');
    const kind = newAgent ? (human ? 'human' : undefined) : identity?.kind;
    if (kind === 'human' && !admin.allowHumans) throw new Error('This organization does not allow human identities');
    if (agentId !== undefined && revoked.includes(agentId)) {
      throw new Error(`The agent ${name} has been revoked`);
    }
    const saved = enrollmentInvites(db);
    const existing = file && saved.find((entry) => entry.output === file);
    const now = nowSeconds();
    if (existing) {
      const grant = existing.invite.grant;
      if (newAgent ? grant.name !== name : grant.name !== undefined || grant.agentId !== agentId) {
        throw new Error('That path belongs to another enrollment invitation');
      }
      if ((grant.coHosted === true) !== coHosted) throw new Error('That enrollment invitation has a different hosting label');
      if (grant.kind !== kind) throw new Error('That enrollment invitation has a different identity kind');
      const approved = members.some(({ grant: member }) => member.instanceId === grant.instanceId);
      if (!approved && (existing.denied || grant.expiresAt <= now)) {
        throw new Error('That enrollment invitation was denied or expired. Choose a new output path');
      }
      return existing;
    }
    const pendingInvites = activeInvitations(saved, members, revoked, now);
    requireDirectoryCertificateCapacity(publishableDirectory(db), pendingInvites.length + 1, now);
    if (newAgent) {
      const pendingAgents = pendingInvites.filter(({ invite }) => invite.grant.name !== undefined);
      if (agentId !== undefined || pendingAgents.some(({ invite }) => invite.grant.name === name)) {
        throw new Error(`The agent name ${name} already has an enrollment or pending invitation`);
      }
      if (agents.size - revoked.length + pendingAgents.length >= MAX_DIRECTORY_AGENTS) {
        throw new Error(`The directory already contains ${MAX_DIRECTORY_AGENTS} agents including pending invitations`);
      }
    }
    if (members.length + pendingInvites.length >= MAX_DIRECTORY_RECORDS) {
      throw new Error('The directory enrollment history is full including pending invitations');
    }
    if (directoryInstanceCount(directory) + pendingInvites.length >= MAX_DIRECTORY_INSTANCES) {
      throw new Error(`The directory already contains ${MAX_DIRECTORY_INSTANCES} instances including pending invitations`);
    }
    if (file && existsSync(file)) throw new Error('Choose a new path for the enrollment invitation');
    const { master, relay } = admin.invites[0].grant;
    const seed = decode(admin.adminSeed, ML_DSA_SEED_BYTES);
    try {
      const signed = invite({ master, relay, agentId: agentId ?? randomId(), instanceId: randomId(), nonce: randomId(),
        expiresAt: now + 3600, ...(newAgent ? { name } : {}), ...(coHosted ? { coHosted: true } : {}), ...(kind ? { kind } : {}) },
        seed, admin.adminCert, false, !newAgent && kind === 'human' ? name : undefined);
      const created = { invite: signed, output: file };
      setMetadata(db, enrollmentInvitesKey, [...saved, created]);
      return created;
    } finally {
      seed.fill(0);
    }
  });
  return record.invite;
}

function inactiveInvitation(error: unknown) {
  return error instanceof RelayResponseError && (error.code === 'enrollment_expired' || error.code === 'agent_revoked');
}

async function* pendingProofs(admin: Admin, entries: EnrollmentInvite[], dashboard?: { blocked: boolean; active: () => boolean }) {
  let singleUntil = 0;
  let unavailable = dashboard?.blocked;
  for (let i = 0; i < entries.length;) {
    if (dashboard && !dashboard.active()) throw new Error('Dashboard expired');
    const batch = entries.slice(i, i + (i < singleUntil ? 1 : PENDING_BATCH_SIZE)).map(entry => entry.invite);
    let proofs: (Proof | null)[] | undefined;
    if (!unavailable) {
      try {
        proofs = await enrollmentProofs(admin, batch);
      } catch (error) {
        // Older relays accept one delegated invitation at a time.
        if (batch.length > 1 && error instanceof RelayResponseError && error.status === 400 && error.code === 'invalid_invites') {
          singleUntil = entries.length;
          continue;
        }
        if (inactiveInvitation(error)) {
          if (batch.length > 1) singleUntil = i + batch.length;
          else i++;
          continue;
        }
        if (!dashboard || !(error instanceof RelayUnavailableError)) throw error;
        unavailable = true;
      }
    }
    for (const [index, invite] of batch.entries()) yield { grant: invite.grant, proof: proofs?.[index] };
    i += batch.length;
  }
}

export async function pendingEnrollments(db: DatabaseSync, newAgent: boolean, agentsOnly = false) {
  const admin = requireAdmin(db);
  const directory = wantedDirectory(db);
  const members = directoryMembers(directory);
  const agents = directoryAgents(members);
  const revoked = directoryRevokedAgents(directory);
  const entries = [];
  const pending = activeInvitations(enrollmentInvites(db), members, revoked, nowSeconds())
    .filter(({ invite: { grant } }) => newAgent === (grant.name !== undefined) && (!agentsOnly || grant.kind !== 'human'));
  for await (const { grant, proof } of pendingProofs(admin, pending)) {
    const { agentId, instanceId, expiresAt, name, coHosted, kind } = grant;
    entries.push({
      ...(newAgent ? { name } : { role: agents.get(agentId)!.name }),
      agent_id: agentId, instance_id: instanceId, co_hosted: coHosted === true,
      ...(kind ? { kind } : {}),
      ...(proof ? { fingerprint: publicKeyFingerprint(proof.publicKey) } : { status: 'awaiting_enrollment' }),
    });
  }
  return entries;
}

function requireEnrollmentInvite(db: DatabaseSync, instance: string, newAgent: boolean): Invite {
  const record = enrollmentInvites(db).find(({ invite }) => invite.grant.instanceId === instance
    && newAgent === (invite.grant.name !== undefined));
  if (!record) throw new Error(newAgent ? 'Unknown agent invitation' : 'Unknown instance invitation');
  return record.invite;
}

export async function denyEnrollment(db: DatabaseSync, instance: string, newAgent: boolean): Promise<void> {
  const admin = requireAdmin(db);
  const invite = requireEnrollmentInvite(db, instance, newAgent);
  await denyInvite(admin, [invite], 0);
  transaction(db, () => {
    setMetadata(db, enrollmentInvitesKey, enrollmentInvites(db).map((record) =>
      record.invite.grant.instanceId === instance ? { ...record, denied: true } : record));
  });
}

function wantedDirectory(db: DatabaseSync): Directory {
  const current = adminDirectoryState<Directory>(db, directoryKey);
  if (!current) throw new Error('Approve hosted enrollment first');
  return current;
}

function publishableDirectory(db: DatabaseSync): Directory {
  const directory = wantedDirectory(db);
  if (adminDirectoryState(db, enrollmentPublicationKey) || (adminDirectoryState<number>(db, publicationKey) ?? 0) !== directoryVersion(directory)) {
    throw new Error('Run publish to resolve the staged directory first');
  }
  return directory;
}

function rotationBase(db: DatabaseSync, admin: Admin): Directory {
  const current = publishableDirectory(db);
  if (directoryAdmin(current) !== admin.adminCert) throw new Error('Directory does not match the administrator certificate');
  if (activeInvitations(enrollmentInvites(db), directoryMembers(current), directoryRevokedAgents(current), nowSeconds()).length) {
    throw new Error('Approve, deny or let outstanding enrollment invitations expire before rotating the administrator');
  }
  return current;
}

function rotationFingerprint(request: RotationRequest): string {
  return fingerprint(Buffer.from(JSON.stringify(request)));
}

export async function prepareAdminRotation(db: DatabaseSync, output: string): Promise<void> {
  directory(dirname(output));
  connectBoundSigner(db);
  const { masterHash } = requireAdmin(db);
  const initial = wantedDirectory(db);
  const room = await verifyDirectory(initial, masterHash, directoryDeadlines(initial).issuedAt);
  const { request } = transaction(db, () => {
    const admin = requireAdmin(db);
    const current = rotationBase(db, admin);
    if (directoryRoom(current) !== room.id) throw new Error('Directory changed organizations during administrator rotation preparation');
    const pending = metadata<PendingRotation>(db, pendingRotationKey);
    if (pending) return pending;
    if (existsSync(output)) throw new Error('Choose a new path for the administrator rotation request');
    const keys = generateSigningKeyPair();
    try {
      const created = {
        request: {
          master: admin.invites[0].grant.master, room: room.id, previousAdmin: admin.adminCert,
          publicKey: encode(keys.publicKey),
        },
        seed: encode(keys.privateSeed),
      };
      storeMetadata(db, pendingRotationKey, created);
      return created;
    } finally {
      keys.privateSeed.fill(0);
    }
  });
  writeDocument(output, request);
  console.error(`Next administrator key SHA-256 ${publicKeyFingerprint(request.publicKey)}`);
  console.error(`Administrator rotation request SHA-256 ${rotationFingerprint(request)}`);
}

function readRotationCertificate(path: string) {
  const { previousAdmin, adminCert } = fields(readDocument<unknown>(path), 'previousAdmin', 'adminCert');
  return { previousAdmin: encode(decodeField(previousAdmin, CERTIFICATE_BYTES)), adminCert: encode(decodeField(adminCert, CERTIFICATE_BYTES)) };
}

async function verifyRotationCertificate(request: RotationRequest, certificate: ReturnType<typeof readRotationCertificate>, now: number) {
  const trust = new Trust(decode(request.master, ML_DSA_PUBLIC_KEY_BYTES));
  const { serial, publicKey, validFrom, expiresAt } = await trust.verifyAdminCertificate(decode(certificate.adminCert), now);
  const expectedSerial = await adminRotationSerial(request.room, request.previousAdmin, request.publicKey);
  const persistent = certificateMetadata(decode(request.previousAdmin)).expiresAt === NO_EXPIRY;
  if (certificate.previousAdmin !== request.previousAdmin || encode(publicKey) !== request.publicKey
    || encode(serial) !== encode(expectedSerial) || expiresAt !== (persistent ? NO_EXPIRY : validFrom + 365 * day)) {
    throw new Error('Certificate does not match the administrator rotation request');
  }
}

export async function signAdminRotation(source: string, masterPath: string, confirmed: string, output: string): Promise<void> {
  const { master, room, previousAdmin, publicKey } = fields(readDocument<unknown>(source), 'master', 'room', 'previousAdmin', 'publicKey');
  const masterKey = decodeField(master, ML_DSA_PUBLIC_KEY_BYTES);
  const priorRecord = decodeField(previousAdmin, CERTIFICATE_BYTES);
  const nextKey = decodeField(publicKey, ML_DSA_PUBLIC_KEY_BYTES);
  const request = {
    master: encode(masterKey), room: encode(decodeField(room, 32)), previousAdmin: encode(priorRecord), publicKey: encode(nextKey),
  };
  if (rotationFingerprint(request) !== confirmed) throw new Error('Confirmed administrator rotation request fingerprint does not match');
  const { masterSeed } = fields(readDocument<unknown>(masterPath), 'masterSeed');
  const seed = decodeField(masterSeed, ML_DSA_SEED_BYTES);
  try {
    const keys = generateSigningKeyPair(seed);
    keys.privateSeed.fill(0);
    if (encode(keys.publicKey) !== request.master) throw new Error('Offline master does not match the administrator rotation request');
    const trust = new Trust(masterKey);
    const prior = await trust.verifyAdminCertificate(priorRecord, certificateMetadata(priorRecord).validFrom);
    if (encode(prior.publicKey) === request.publicKey) throw new Error('Administrator rotation requires a new signing key');
    const now = nowSeconds();
    if (existsSync(output)) {
      await verifyRotationCertificate(request, readRotationCertificate(output), now);
      return;
    }
    const validFrom = Math.max(0, now - CLOCK_SKEW);
    const serial = await adminRotationSerial(request.room, request.previousAdmin, request.publicKey);
    const expiresAt = prior.expiresAt === NO_EXPIRY ? NO_EXPIRY : validFrom + 365 * day;
    const adminCert = encode(await signAdmin(seed, { publicKey: nextKey, serial, validFrom, expiresAt }));
    try {
      writeDocument(output, { previousAdmin: request.previousAdmin, adminCert });
    } catch (error) {
      if (!existsSync(output)) throw error;
      await verifyRotationCertificate(request, readRotationCertificate(output), now);
    }
  } finally {
    seed.fill(0);
  }
}

async function recoverRotationBase(admin: Admin, previous: Directory, next: Admin): Promise<Directory> {
  const response = await authenticatedHostedRequest(admin.relay, 'rotation-base', { adminCert: next.adminCert }, next.adminSeed, nowSeconds());
  const directory = fields(response, 'directory').directory as Directory;
  const { issuedAt } = directoryDeadlines(directory);
  if (directoryVersion(directory) <= directoryVersion(previous) || directoryAdmin(directory) !== admin.adminCert) {
    throw new Error('Invalid administrator rotation base');
  }
  // Expired lists can still establish history. Future lists must be usable now.
  const room = await verifyDirectory(directory, admin.masterHash, Math.min(issuedAt, nowSeconds()), previous);
  if (room.id !== directoryRoom(previous) || room.relay !== admin.relay) throw new Error('Invalid administrator rotation room');
  return directory;
}

export async function installAdminRotation(db: DatabaseSync, source: string): Promise<void> {
  const certificate = readRotationCertificate(source);
  connectBoundSigner(db);
  for (;;) {
    const { admin, previous, pending } = transaction(db, () => {
      const admin = requireAdmin(db);
      if (admin.adminCert === certificate.adminCert) return { admin, previous: wantedDirectory(db) };
      return { admin, previous: rotationBase(db, admin), pending: metadata<PendingRotation>(db, pendingRotationKey) };
    });
    if (admin.adminCert === certificate.adminCert) {
      const record = decode(certificate.adminCert);
      const { serial } = certificateMetadata(record);
      const expectedSerial = await adminRotationSerial(directoryRoom(previous), certificate.previousAdmin, encode(readCertificatePublicKey(record)));
      if (directoryAdmin(previous) !== admin.adminCert || encode(serial) !== encode(expectedSerial)) {
        throw new Error('Certificate does not match the installed administrator rotation');
      }
      break;
    }
    if (!pending || pending.request.previousAdmin !== admin.adminCert || pending.request.room !== directoryRoom(previous)) {
      throw new Error('No matching pending administrator rotation. Run admin prepare first');
    }
    const now = nowSeconds();
    await verifyRotationCertificate(pending.request, certificate, now);
    const next = { ...admin, adminSeed: pending.seed, adminCert: certificate.adminCert };
    const issuedAt = Math.max(now, directoryDeadlines(previous).issuedAt);
    if (issuedAt - now > CLOCK_SKEW) throw new Error('Directory issuance time rollback');
    const revised = await reviseDirectory(previous, next, 'rotate-admin', undefined, issuedAt);
    if (issuedAt > now) await verifyDirectory(revised, admin.masterHash, now, previous);
    const unchanged = () => requireAdmin(db).adminCert === admin.adminCert && sameDirectory(wantedDirectory(db), previous)
      && metadata<PendingRotation>(db, pendingRotationKey)?.seed === pending.seed;
    const attempt = randomId();
    const claiming = transaction(db, () => {
      if (!unchanged()) return false;
      rotationBase(db, admin);
      // A lost response can leave the relay fenced, so keep this marker until the credential switch commits.
      setRotationClaim(db, attempt);
      return true;
    });
    if (!claiming) continue;
    try {
      const result = await hostedRequest(admin.relay, 'claim-rotation', { directory: revised });
      if (result.ok !== true || result.version !== directoryVersion(revised)) {
        throw new Error('Invalid administrator rotation claim response');
      }
    } catch (error) {
      if (requireAdmin(db).adminCert === certificate.adminCert) continue;
      if (error instanceof RelayResponseError && error.status === 409) {
        const base = error.code === 'directory_rollback'
          ? await recoverRotationBase(admin, previous, next).catch(() => undefined)
          : undefined;
        const adopted = transaction(db, () => {
          if (rotationClaim(db) !== attempt || !unchanged()) return false;
          if (base) {
            setAdminDirectoryState(db, directoryKey, base);
            setAdminDirectoryState(db, publicationKey, directoryVersion(base));
          }
          setRotationClaim(db);
          return base !== undefined;
        });
        let guidance = 'Check the relay directory history before retrying admin install';
        if (adopted) guidance = 'Retry admin install with the same certificate';
        else if (error.code === 'rotation_pending') {
          guidance = 'The relay reserved a different administrator key. Check the pending rotation';
        }
        throw new Error(`${error.message}. ${guidance}`, { cause: error });
      }
      throw error;
    }
    const staged = transaction(db, () => {
      if (!unchanged()) return false;
      setAdminDirectoryState(db, directoryKey, revised);
      setMetadata(db, adminKey, next);
      db.prepare('DELETE FROM metadata WHERE name = ?').run(pendingRotationKey);
      setRotationClaim(db);
      return true;
    });
    if (staged) break;
  }
  try {
    await publishHosted(db);
  } catch (error) {
    if (!(error instanceof StagedListCutoffError)) throw error;
    await revise(db, 'refresh');
    await publishHosted(db);
  }
}

async function organizationRoster(db: DatabaseSync, directory = publishableDirectory(db)) {
  const admin = requireAdmin(db);
  const now = nowSeconds();
  const room = await verifyDirectory(directory, admin.masterHash, directoryDeadlines(directory).issuedAt);
  const denied = new Set(room.trust.revocations?.deniedInstanceIds.map(encode));
  const members = directoryMembers(directory);
  const agents = directoryAgents(members);
  let due = 0;
  const instances = members.map(({ grant, publicKey }, index) => {
    const { expiresAt } = certificateMetadata(room.peers[index].chain.instance);
    const status = denied.has(grant.instanceId) ? 'revoked' : expiresAt <= now ? 'expired' : 'active';
    if (status === 'active' && expiresAt <= now + 4 * 86400) due++;
    return {
      role: agents.get(grant.agentId)!.name, co_hosted: grant.coHosted === true,
      agent_id: grant.agentId, instance_id: grant.instanceId, fingerprint: publicKeyFingerprint(publicKey),
      ...(grant.kind ? { kind: grant.kind } : {}),
      status,
      quarantined: room.quarantined?.includes(grant.instanceId) ?? false,
    };
  });
  return { directory, agents, instances, due, now, room };
}

async function warnMaintenance(db: DatabaseSync) {
  const { directory, instances, due, now } = await organizationRoster(db, wantedDirectory(db));
  if (directoryDeadlines(directory).admin <= now + 30 * 86400) {
    console.error('Administrator certificate expires within 30 days. Rotate the administrator key.');
  }
  const expired = instances.filter(({ status }) => status === 'expired').length;
  if (due) console.error(`${due} instance(s) expire within four days. Review darkband instance list before renewing.`);
  if (expired) console.error(`${expired} expired instance(s) skipped by renew --due. Review darkband instance list and renew individually if authorized.`);
}

export async function listInstances(db: DatabaseSync, json: boolean): Promise<void> {
  const { instances: entries } = await organizationRoster(db);
  if (json) console.log(JSON.stringify(entries));
  else for (const { role, instance_id, status, quarantined, co_hosted, kind } of entries) {
    console.log(`${role} ${instance_id} ${status}${quarantined ? ' quarantined' : ''} ${co_hosted ? 'co-hosted' : 'independent'}${kind ? ` ${kind}` : ''}`);
  }
}

export async function listAgents(db: DatabaseSync, json: boolean): Promise<void> {
  const { directory, agents, instances } = await organizationRoster(db);
  const revoked = directoryRevokedAgents(directory);
  const entries = [...agents].map(([agent_id, { name, kind }]) => {
    const siblings = instances.filter((instance) => instance.agent_id === agent_id);
    const active_instances = siblings.filter(({ status }) => status === 'active').length;
    return {
      name, agent_id, status: revoked.includes(agent_id) ? 'revoked' : active_instances ? 'active' : 'inactive',
      ...(kind ? { kind } : {}),
      instance_count: siblings.length, active_instances,
    };
  });
  if (json) console.log(JSON.stringify(entries));
  else for (const { name, agent_id, status, active_instances, instance_count, kind } of entries) {
    console.log(`${name} ${agent_id} ${status} ${active_instances}/${instance_count} active instances${kind ? ` ${kind}` : ''}`);
  }
}

async function publishDirectory(admin: Admin, directory: Directory): Promise<void> {
  await postDirectory(admin.relay, directory);
}

async function publishEnrollment(db: DatabaseSync, admin: Admin, expected?: Directory): Promise<RelayResponseError | undefined> {
  const draft = adminDirectoryState<Directory>(db, enrollmentPublicationKey);
  if (!draft) return;
  if (expected && !sameDirectory(draft, expected)) throw new Error('Staged enrollment changed');
  let rejected: RelayResponseError | undefined;
  try {
    // Replaying the exact draft can recover a committed approval after the invite expires.
    await publishDirectory(admin, draft);
  } catch (error) {
    if (adminDirectoryState<Directory>(db, enrollmentPublicationKey)?.signature !== draft.signature) return;
    if (!(error instanceof RelayResponseError)
      || !(error.status === 403 && ['enrollment_expired', 'enrollment_denied', 'stale_directory', 'agent_revoked', 'unknown_agent'].includes(String(error.code))
        || error.status === 409 && ['missing_enrollment_proof', 'agent_name_conflict', 'directory_agent_limit',
          'directory_instance_limit', 'directory_history_limit'].includes(String(error.code)))) throw error;
    rejected = error;
  }
  transaction(db, () => {
    if (adminDirectoryState<Directory>(db, enrollmentPublicationKey)?.signature !== draft.signature) return;
    if (!rejected) {
      setAdminDirectoryState(db, directoryKey, draft);
      setAdminDirectoryState(db, publicationKey, directoryVersion(draft));
    }
    clearAdminEnrollmentDraft(db);
  });
  return rejected;
}

export async function approveEnrollment(db: DatabaseSync, instance: string, confirmed: string, newAgent: boolean, active?: () => boolean, scope: 'agents' | 'dashboard' = 'agents'): Promise<void> {
  if (!/^[a-f0-9]{64}$/.test(confirmed)) throw new Error('Expected the reported lowercase SHA-256 fingerprint');
  const invite = requireEnrollmentInvite(db, instance, newAgent);
  function checkSession() {
    if (!active) return;
    const record = enrollmentInvites(db).find(({ invite }) => invite.grant.instanceId === instance);
    if (!active() || !record || record.denied || invite.grant.expiresAt <= nowSeconds() || (scope === 'agents' && invite.grant.kind === 'human')) {
      throw new Error('Approval session or pending agent enrollment is no longer active');
    }
  }
  for (;;) {
    if (scope === 'dashboard') checkSession();
    else await publishHosted(db);
    const { admin, previous } = transaction(db, () => {
      requireNoRotationClaim(db);
      return { admin: requireAdmin(db), previous: wantedDirectory(db) };
    });
    if (directoryRevokedAgents(previous).includes(invite.grant.agentId)) throw new Error('This agent has been revoked');
    const known = directoryMembers(previous).find(({ grant }) => grant.instanceId === instance);
    if (known) {
      if (publicKeyFingerprint(known.publicKey) !== confirmed) throw new Error('Confirmed instance fingerprint does not match');
      console.error(`Approved ${known.grant.coHosted ? 'co-hosted' : 'independent'} ${known.grant.kind === 'human' ? 'human ' : ''}instance ${instance}`);
      return;
    }
    if (admin.adminCert !== directoryAdmin(previous)) throw new Error('Directory does not match the administrator certificate');
    if (invite.adminCert !== admin.adminCert) throw new Error('This enrollment invitation belongs to a retired administrator');
    checkSession();
    const [proof] = await enrollmentProofs(admin, [invite]);
    checkSession();
    if (!proof) throw new Error('This instance has no pending enrollment proof');
    if (publicKeyFingerprint(proof.publicKey) !== confirmed) throw new Error('Confirmed instance fingerprint does not match');
    const draft = await reviseDirectory(previous, admin, 'enroll', undefined, nowSeconds(), proof);
    const staged = transaction(db, () => {
      requireNoRotationClaim(db);
      const version = directoryVersion(previous);
      if (adminDirectoryState(db, enrollmentPublicationKey) || !sameDirectory(wantedDirectory(db), previous)
        || adminDirectoryState<number>(db, publicationKey) !== version) return false;
      checkSession();
      setAdminDirectoryState(db, enrollmentPublicationKey, draft);
      return true;
    });
    if (!staged) continue;
    const rejected = await publishEnrollment(db, admin, scope === 'dashboard' ? draft : undefined);
    if (rejected) throw rejected;
    if (scope === 'dashboard') {
      const approved = directoryMembers(publishableDirectory(db)).find(({ grant }) => grant.instanceId === instance);
      if (!approved || publicKeyFingerprint(approved.publicKey) !== confirmed) throw new Error('Approval not confirmed');
      return;
    }
  }
}

async function publishStaged(db: DatabaseSync): Promise<RelayResponseError | undefined> {
  requireNoRotationClaim(db);
  const admin = requireAdmin(db);
  for (;;) {
    const directory = wantedDirectory(db);
    const version = directoryVersion(directory);
    if ((adminDirectoryState<number>(db, publicationKey) ?? 0) >= version) break;
    const now = nowSeconds();
    try {
      await verifyDirectory(directory, admin.masterHash, now);
      await publishDirectory(admin, directory);
    } catch (error) {
      if (directoryVersion(wantedDirectory(db)) > version) continue;
      if ((adminDirectoryState<number>(db, publicationKey) ?? 0) >= version) break;
      if ((error instanceof RevocationListFreshnessError && now >= directoryDeadlines(directory).list - CLOCK_SKEW)
        || (error instanceof RelayResponseError && error.status === 403 && error.code === 'stale_directory')) {
        throw new StagedListCutoffError('The staged revocation list reached its cutoff. Run refresh to sign and publish the latest state', { cause: error });
      }
      throw error;
    }
    transaction(db, () => {
      if ((adminDirectoryState<number>(db, publicationKey) ?? 0) < version) setAdminDirectoryState(db, publicationKey, version);
    });
  }
  return publishEnrollment(db, admin);
}

export async function publishHosted(db: DatabaseSync): Promise<void> {
  const rejected = await publishStaged(db);
  if (rejected) throw rejected;
}

export async function approveHosted(db: DatabaseSync, confirmed: (string | undefined)[], owner?: string,
  active: () => boolean = () => true): Promise<void> {
  const admin = requireAdmin(db);
  if (admin.invites[0].owner ? !owner : owner !== undefined) throw new Error('Use --owner only for a human-first organization');
  const expected = owner ? [owner] : requiredMembers(confirmed, admin.invites.length);
  const check = (members: { publicKey: string }[]) => {
    for (const [index, member] of members.slice(0, admin.invites.length).entries()) {
      if (publicKeyFingerprint(member.publicKey) !== expected[index]) throw new Error(`Confirmed ${owner ? 'owner' : roles[index]} fingerprint does not match`);
    }
  };
  const current = adminDirectoryState<Directory>(db, directoryKey);
  if (current) {
    check(directoryMembers(current));
  } else {
    const proofs = await enrollmentProofs(admin);
    if (proofs.some((proof) => proof === null)) throw new Error(owner ? 'The owner must submit an enrollment proof first' : 'All configured agents must submit enrollment proofs first');
    const approved = proofs as Proof[];
    check(approved);
    if (admin.eventDriven) {
      const health = await fetch(admin.relay + '/health', { redirect: 'error', signal: AbortSignal.timeout(10000) });
      await health.body?.cancel();
      if (certificateMetadata(decode(admin.adminCert)).expiresAt === NO_EXPIRY
        && (!health.ok || health.headers.get('X-Darkband-Persistent-Identities') !== '1')) {
        throw new Error('Upgrade the relay for persistent identities before approving enrollment');
      }
      if (!health.ok || health.headers.get('X-Darkband-Event-Revocation') !== '1') {
        throw new Error('Upgrade the relay for event-driven revocation before approving enrollment');
      }
    }
    const adminSeed = decode(admin.adminSeed, ML_DSA_SEED_BYTES);
    const revokerSeed = decode(admin.revokerSeed, ML_DSA_SEED_BYTES);
    try {
      const now = nowSeconds();
      const manifest = await issueWithAdmin(decode(admin.adminCert), adminSeed, revokerSeed,
        admin.invites.map(({ grant }) => grant), approved, now, admin.fallbackDays, admin.retention,
        admin.allowCoHosted === true, admin.allowHumans === true, admin.eventDriven === true);
      const issued = await createDirectory(manifest, admin, now);
      transaction(db, () => {
        if (!active() || requireAdmin(db).invites[0].grant.nonce !== admin.invites[0].grant.nonce) {
          throw new Error('Initial approval is no longer active');
        }
        const concurrent = adminDirectoryState<Directory>(db, directoryKey);
        if (concurrent) check(directoryMembers(concurrent));
        else storeMetadata(db, directoryKey, issued);
      });
    } finally {
      adminSeed.fill(0);
      revokerSeed.fill(0);
    }
  }
  await publishHosted(db);
  console.error(owner ? 'Approved human owner' : 'Approved independently hosted initial instances');
}

function directoryTarget(db: DatabaseSync, value: string): number {
  const role = roles.findIndex((name) => name === value);
  if (role !== -1) {
    requireRole(requireAdmin(db), role);
    return role;
  }
  const target = directoryMembers(wantedDirectory(db)).findIndex(({ grant }) => grant.instanceId === value || grant.name === value);
  if (target === -1) throw new Error('Choose a configured organization role, named agent or instance ID');
  return target;
}

async function revise(db: DatabaseSync, action: Exclude<Parameters<typeof reviseDirectory>[2], 'enroll' | 'rotate-admin'>,
  target?: number, output?: string, guard?: () => void): Promise<Revision> {
  const id = output ? `hosted:renewal:${output}` : action === 'revoke' ? `hosted:revoked:${target}`
    : action === 'revoke-agent' ? `hosted:revoked-agent:${target}` : undefined;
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
    if (guard) guard();
    else await publishEnrollment(db, requireAdmin(db));
    const { saved, admin, previous } = transaction(db, () => {
      guard?.();
      requireNoRotationClaim(db);
      return { saved: readRevision(), admin: requireAdmin(db), previous: wantedDirectory(db) };
    });
    if (saved) return saved;
    if (admin.adminCert !== directoryAdmin(previous)) throw new Error('Directory does not match the administrator certificate');
    const now = nowSeconds();
    const renewing = action === 'renew' || action === 'renew-due';
    const members = renewing ? directoryMembers(previous) : [];
    const revoked = renewing ? directoryRevokedAgents(previous) : [];
    const reserved = () => activeInvitations(enrollmentInvites(db), members, revoked, now).length;
    const reservations = renewing ? reserved() : undefined;
    let directory: Directory;
    try {
      directory = await reviseDirectory(previous, admin, action, target, now, undefined, reservations);
    } catch (error) {
      if (!sameDirectory(wantedDirectory(db), previous)) continue;
      throw error;
    }
    const changed = !sameDirectory(directory, previous);
    if (changed && directoryVersion(directory) <= directoryVersion(previous)) {
      throw new Error('Changed directory requires a newer revision');
    }
    const revision: Revision = action === 'renew' && target !== undefined
      ? { directory, target, certificate: directoryCertificate(directory, target) } : { directory };
    const committed = transaction(db, () => {
      guard?.();
      requireNoRotationClaim(db);
      const concurrent = readRevision();
      if (concurrent) return concurrent;
      if (adminDirectoryState(db, enrollmentPublicationKey) || !sameDirectory(wantedDirectory(db), previous)
        || (renewing && reserved() !== reservations)) return undefined;
      if (changed) setAdminDirectoryState(db, directoryKey, revision.directory);
      if (id) storeMetadata(db, id, revision);
      return revision;
    });
    if (committed) return committed;
  }
}

export async function renewHosted(db: DatabaseSync, instance: string, output: string): Promise<void> {
  const admin = requireAdmin(db);
  await publishEnrollment(db, admin);
  const target = directoryTarget(db, instance);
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
      if (directoryVersion(wantedDirectory(db)) !== version || (adminDirectoryState<number>(db, publicationKey) ?? 0) < version) return false;
      const saved = metadata<Directory>(db, id + ':document') ?? current;
      setMetadata(db, id + ':document', saved);
      writeDocument(file, { instance_id: encode(member.instanceId), certificate: issued.certificate, directory: saved },
        directoryResponseLimit);
      return true;
    });
    if (written) return;
  }
}

export async function renewDueHosted(db: DatabaseSync, follow: boolean): Promise<void> {
  for (;;) {
    try {
      try {
        await publishStaged(db);
      } catch (error) {
        if (!(error instanceof StagedListCutoffError)) throw error;
        // Renew the list while preserving every change in the unconfirmed directory.
        await revise(db, 'refresh');
        await publishStaged(db);
      }
      await revise(db, 'renew-due');
      await publishStaged(db);
    } catch (error) {
      if (!follow || !(error instanceof RelayUnavailableError || error instanceof StagedListCutoffError
        || error instanceof PendingRotationError)) throw error;
      await sleep(5000);
      continue;
    }
    await warnMaintenance(db);
    if (!follow || directoryDeadlines(wantedDirectory(db)).persistent) return;
    await sleep(12 * 3600 * 1000);
  }
}

export async function revokeHosted(db: DatabaseSync, instance: string): Promise<void> {
  await publishEnrollment(db, requireAdmin(db));
  const target = directoryTarget(db, instance);
  await revise(db, 'revoke', target);
  await publishHosted(db);
}

export async function revokeAgent(db: DatabaseSync, name: string): Promise<void> {
  await publishEnrollment(db, requireAdmin(db));
  const agents = directoryAgents(directoryMembers(wantedDirectory(db)));
  const agent = [...agents.values()].find((agent) => agent.name === name);
  if (!agent) throw new Error('Choose a configured organization role or named agent');
  await revise(db, 'revoke-agent', agent.index);
  await publishHosted(db);
}

export async function setSenderQuarantine(db: DatabaseSync, instance: string, action: 'quarantine' | 'release'): Promise<void> {
  await publishEnrollment(db, requireAdmin(db));
  const target = directoryTarget(db, instance);
  await revise(db, action, target);
  await publishHosted(db);
}

export async function refreshHosted(db: DatabaseSync, follow: boolean): Promise<void> {
  const { eventDriven, list, persistent } = directoryDeadlines(wantedDirectory(db));
  if (persistent) throw new Error('Persistent identities do not require list refresh');
  if (eventDriven && (follow || nowSeconds() < list - CLOCK_SKEW)) {
    throw new Error('No scheduled refresh is needed for event-driven revocation. Use publish to retry a pending change.');
  }
  for (;;) {
    try {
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
    } catch (error) {
      if (!follow || !(error instanceof PendingRotationError)) throw error;
      await sleep(5000);
      continue;
    }
    await warnMaintenance(db);
    if (!follow) return;
    await sleep(12 * 3600 * 1000);
  }
}

// Keep proofs and signed invitations on the CLI side of the dashboard.
export function pendingInvitesForDirectory(saved: EnrollmentInvite[], directory: Directory) {
  const adminCert = directoryAdmin(directory);
  return activeInvitations(saved, directoryMembers(directory), directoryRevokedAgents(directory), nowSeconds())
    .filter(({ invite }) => invite.adminCert === adminCert);
}

function dashboardInvites(db: DatabaseSync, directory: Directory) {
  return pendingInvitesForDirectory(enrollmentInvites(db), directory);
}

function dashboardBlock(db: DatabaseSync, directory: Directory) {
  if (rotationClaim(db) || directoryAdmin(directory) !== requireAdmin(db).adminCert) {
    return 'Complete administrator rotation with darkband admin install before making changes.';
  }
  const deadlines = directoryDeadlines(directory);
  const now = nowSeconds();
  if (deadlines.admin <= now || deadlines.signer <= now) {
    return 'A signing credential has expired. Check administrator and signer status with the CLI.';
  }
  if (!deadlines.eventDriven && deadlines.list <= now + CLOCK_SKEW) {
    return 'Refresh the signed revocation list with darkband refresh before making changes.';
  }
  if (adminDirectoryState(db, enrollmentPublicationKey) || adminDirectoryState(db, publicationKey) !== directoryVersion(directory)) {
    return 'Publication pending. Run darkband publish with this administrator state directory and refresh.';
  }
  return null;
}

// Local annotations stay outside the signed directory and portable backups.
const deviceNamesKey = 'dashboard:device-names';

function deviceNames(db: DatabaseSync) {
  return metadata<Record<string, string>>(db, deviceNamesKey) ?? {};
}

export function saveDeviceName(db: DatabaseSync, instance: string, name: string, previous: string | undefined, guard: () => void) {
  return transaction(db, () => {
    guard();
    const names = deviceNames(db);
    if (names[instance] !== previous) return false;
    if (name) names[instance] = name;
    else delete names[instance];
    setMetadata(db, deviceNamesKey, names);
    return true;
  });
}

export async function dashboardRoster(db: DatabaseSync, active: () => boolean) {
  const admin = requireAdmin(db);
  const { directory, instances, room, agents, due } = await organizationRoster(db, wantedDirectory(db));
  const deadlines = directoryDeadlines(directory);
  const revoked = directoryRevokedAgents(directory);
  const blocked = dashboardBlock(db, directory);
  const fingerprints = new Map<string, string>();
  const invitations = [];
  for await (const { grant, proof } of pendingProofs(admin, dashboardInvites(db, directory), { blocked: !!blocked, active })) {
    const ready = proof === undefined ? null : !!proof;
    if (proof) fingerprints.set(grant.instanceId, publicKeyFingerprint(proof.publicKey));
    invitations.push({
      name: grant.name ?? agents.get(grant.agentId)!.name, instance: grant.instanceId,
      kind: grant.kind ?? 'agent', additional: grant.name === undefined, coHosted: !!grant.coHosted,
      expiresAt: grant.expiresAt, ready,
    });
  }
  const names = deviceNames(db);
  return { directory, fingerprints, view: {
    relay: admin.relay, masterHash: admin.masterHash, revision: directoryVersion(directory),
    allowCoHosted: !!admin.allowCoHosted, allowHumans: !!admin.allowHumans, humanFirst: !!admin.invites[0]?.owner,
    policy: deadlines.persistent ? 'persistent' : 'strict', eventDriven: deadlines.eventDriven,
    adminExpiresAt: deadlines.admin, signerExpiresAt: deadlines.signer, listExpiresAt: deadlines.list, due,
    maxIdentities: MAX_DIRECTORY_AGENTS, maxInstances: MAX_DIRECTORY_INSTANCES, maxRecords: MAX_DIRECTORY_RECORDS,
    instances: instances.map((entry, index) => ({ ...entry, kind: entry.kind ?? 'agent',
      deviceName: names[entry.instance_id],
      expiresAt: certificateMetadata(room.peers[index].chain.instance).expiresAt,
      identityRevoked: revoked.includes(entry.agent_id) })),
    invitations, blocked,
  } };
}

// Capture only portable administrator state, including a bound signer's latest publication.
export function backupRecords(db: DatabaseSync, directory: Directory, guard: () => void) {
  return transaction(db, () => {
    guard();
    if (metadata(db, pendingRotationKey)) return;
    const { relay, masterHash, adminSeed, revokerSeed, adminCert, invites, fallbackDays, retention,
      allowCoHosted, allowHumans, eventDriven } = requireAdmin(db);
    const setup = metadata<{ label: string; provider: string; backedUp?: boolean; verified?: boolean }>(db, 'setup:organization');
    return {
      [adminKey]: { relay, masterHash, adminSeed, revokerSeed, adminCert, invites, fallbackDays, retention,
        allowCoHosted, allowHumans, eventDriven },
      [directoryKey]: directory,
      [publicationKey]: adminDirectoryState<number>(db, publicationKey),
      [enrollmentInvitesKey]: dashboardInvites(db, directory).map(({ invite, denied }) => ({ invite, denied })),
      'setup:organization': setup && { label: setup.label, provider: setup.provider, backedUp: setup.backedUp, verified: setup.verified },
    };
  });
}

export function currentDashboard(db: DatabaseSync, reviewed: Directory) {
  return sameDirectory(wantedDirectory(db), reviewed) && !dashboardBlock(db, reviewed);
}

export function dashboardInvite(db: DatabaseSync, reviewed: Directory, instance: string) {
  return dashboardInvites(db, reviewed).find(({ invite }) => invite.grant.instanceId === instance)?.invite;
}

export async function changeDashboardAccess(db: DatabaseSync, action: 'revoke' | 'revoke-agent' | 'quarantine' | 'release',
  target: number, guard: () => void) {
  const admin = requireAdmin(db);
  const { directory } = await revise(db, action, target, undefined, guard);
  // Complete only the revision committed by this operation, never other pending CLI work.
  await verifyDirectory(directory, admin.masterHash, nowSeconds());
  await publishDirectory(admin, directory);
  transaction(db, () => {
    if (!sameDirectory(wantedDirectory(db), directory)) throw new Error('Directory changed during publication');
    setAdminDirectoryState(db, publicationKey, directoryVersion(directory));
  });
}
