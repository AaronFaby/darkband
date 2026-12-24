import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { CLOCK_SKEW } from '../src/crypto/identity.ts';
import type { Pair } from '../src/crypto/pairwise.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { signPrekey, type PrekeyKind } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import type { Invite } from '../src/enrollment.ts';
import type { Directory } from '../src/directory.ts';
import { authenticate, decode, encode, fields, relayOrigin, roomPair, type Manifest, type Room } from '../src/local.ts';
import { memberSince, membershipId, verifyMembership, verifyNewSigners, type RoomLog } from '../src/membership.ts';
import { loadRoom, nowSeconds, pinRoom, type Enrollment, type PinnedRoom } from './provision.ts';
import { metadata, pruneSecrets, SESSION_AGE, setMetadata, transaction } from './state.ts';
import { currentHostedRoom, enrollHosted, finishHostedEnrollment } from './hosted-agent.ts';
import { RelayResponseError, RelayUnavailableError, request } from './http.ts';

export { RelayResponseError, RelayUnavailableError } from './http.ts';

type Operation = 'presence' | 'files' | 'publish' | 'claim' | 'send' | 'status' | 'pull' | 'ack' | 'session-ack' | 'session-reset' | 'rooms' | 'membership' | 'webhook';
type RecordFields = Record<string, unknown>;
export type PreparedRoom = {
  room: Room; manifest: Manifest; enrollment: Enrollment; own: number;
  directory?: Directory; assertCurrent?: () => void; refreshedAt: number;
};
export type HostedRoot = PreparedRoom & { directory: Directory; assertCurrent: () => void };
export type ProjectRoom = { room: Room; log: RoomLog; seq: number };
type RoomListing = Map<string, ProjectRoom | Error>;
export type RoomCache = { root?: Promise<HostedRoot>; rooms?: Promise<RoomListing> };
export class ProjectUnavailableError extends Error {
  constructor(message = 'Project room is unavailable to this member', options?: ErrorOptions) { super(message, options); }
}
export type Prekey = { key_id: string; record: string; seed: Uint8Array };
export type RoomEvents = { readonly connected: boolean; wait(timeout: number, pinnedRoomsChanged: () => boolean): Promise<void>; close(): void };
const poolSize = 100;
const day = 86400;

function requireFresh(room: Room, now = nowSeconds()): void {
  if (now >= room.cutoff) throw new Error('The signed revocation list is at its freshness cutoff');
}

export function requireOperational(context: PreparedRoom): void {
  if (context.assertCurrent) context.assertCurrent();
  else requireFresh(context.room);
}

function prepare(room: Room, manifest: Manifest, enrollment: Enrollment,
  details?: Pick<PreparedRoom, 'directory' | 'assertCurrent'>): PreparedRoom {
  const own = room.peers.findIndex((peer) => encode(peer.instanceId) === enrollment.proof.grant.instanceId);
  if (own === -1) throw new Error('Enrollment does not identify a member of this room');
  return { room, manifest, enrollment, own, refreshedAt: nowSeconds(), ...details };
}

export async function resolveHostedRoot(db: DatabaseSync, enrollment: Extract<Enrollment, { hosted: true }>): Promise<HostedRoot> {
  const context = await currentHostedRoom(db, enrollment);
  return { ...prepare(context.room, context.directory.manifest, enrollment, context),
    directory: context.directory, assertCurrent: context.assertCurrent };
}

const projectKey = (id: string) => `hosted:room-log:${id}`;

export async function rememberProject(db: DatabaseSync, root: HostedRoot, { room, log }: ProjectRoom): Promise<void> {
  const key = projectKey(room.id);
  for (;;) {
    const previous = metadata<RoomLog>(db, key);
    requireProjectPrefix(previous, log);
    if (previous?.length === log.length) return;
    await verifyNewSigners(root.room, log, previous?.length ?? 0, nowSeconds());
    if (transaction(db, () => {
      requireOperational(root);
      if (metadata<RoomLog>(db, key)?.length !== previous?.length) return false;
      storeProjectLog(db, root.own, room, log);
      return true;
    })) return;
  }
}

function requireProjectPrefix(previous: RoomLog | undefined, log: RoomLog): void {
  if (previous && (previous.length > log.length || previous.some(({ body, signature }, index) =>
    body !== log[index].body || signature !== log[index].signature))) {
    throw new Error('Room membership rollback or fork');
  }
}

function storeProjectLog(db: DatabaseSync, own: number, room: Room, log: RoomLog): void {
  const key = projectKey(room.id);
  const previous = metadata<RoomLog>(db, key);
  requireProjectPrefix(previous, log);
  if (previous?.length === log.length) return;
  const joined = memberSince(room, own);
  if (previous && (joined === undefined || joined > previous.length)) {
    db.prepare('UPDATE rooms SET cursor = 0 WHERE id = ?').run(room.id);
    db.prepare('DELETE FROM pending_output WHERE room_id = ?').run(room.id);
    db.prepare('DELETE FROM history WHERE room_id = ?').run(room.id);
    db.prepare('DELETE FROM history_omissions WHERE room_id = ?').run(room.id);
    db.prepare('DELETE FROM session_acks WHERE room_id = ?').run(room.id);
  }
  setMetadata(db, key, log);
}

export async function discoverHostedRooms(root: HostedRoot): Promise<RoomListing> {
  const { rooms } = fields(await post(root, 'rooms', {}), 'rooms');
  if (!Array.isArray(rooms)) throw new Error('Invalid relay room listing');
  const projects: RoomListing = new Map();
  for (const entry of rooms) {
    let id: string | undefined;
    try {
      const { log, seq } = fields(entry, 'log', 'seq');
      if (!Array.isArray(log)) throw new Error('Invalid relay room listing');
      id = await membershipId(log);
      if ((seq !== 0 && !positiveSequence(seq)) || projects.has(id)) throw new Error('Invalid relay room listing');
      const room = await verifyMembership(root.room, log);
      if (!room.membership?.members.includes(root.own)) throw new Error('Invalid relay room membership');
      projects.set(id, { room, log, seq });
    } catch (error) {
      projects.set(id ?? '', new ProjectUnavailableError('Invalid signed project room listing', { cause: error }));
    }
  }
  requireOperational(root);
  return projects;
}

export function listedProject(projects: RoomListing, id: string): ProjectRoom {
  const project = projects.get(id);
  if (!project) throw new ProjectUnavailableError();
  if (project instanceof Error) throw project;
  return project;
}

export function pinHostedProject(db: DatabaseSync, root: HostedRoot, project: ProjectRoom, alias: string): PreparedRoom {
  const context = prepareProject(db, root, project);
  pinRoom(db, project.room, root.manifest, alias, () => {
    requireOperational(root);
    storeProjectLog(db, root.own, project.room, project.log);
  });
  return context;
}

export function prepareProject(db: DatabaseSync, root: HostedRoot, project: ProjectRoom): PreparedRoom {
  if (!project.room.membership?.members.includes(root.own)) throw new ProjectUnavailableError();
  return { ...root, room: project.room, assertCurrent: () => {
    root.assertCurrent();
    if (metadata<RoomLog>(db, projectKey(project.room.id))?.length !== project.log.length) {
      throw new RelayUnavailableError(new RelayResponseError('membership', 409, 'membership_changed'));
    }
  } };
}

export async function resolveRoom(db: DatabaseSync, row: PinnedRoom, enrollment: Enrollment, cache: RoomCache = {}): Promise<PreparedRoom> {
  const manifest = JSON.parse(row.manifest) as Manifest;
  if (enrollment.hosted) {
    const root = await (cache.root ??= resolveHostedRoot(db, enrollment));
    if (root.manifest.body !== manifest.body || root.manifest.signature !== manifest.signature) {
      throw new Error('Pinned hosted room manifest mismatch');
    }
    if (root.room.id === row.id) return root;
    const projects = await (cache.rooms ??= discoverHostedRooms(root));
    const project = listedProject(projects, row.id);
    try {
      await rememberProject(db, root, project);
    } catch (error) {
      if (error instanceof RelayUnavailableError) throw error;
      throw new ProjectUnavailableError('Unable to verify room membership update. Ask a room administrator for a current invitation', { cause: error });
    }
    return prepareProject(db, root, project);
  }
  const room = await loadRoom(manifest, enrollment, nowSeconds());
  if (room.id !== row.id) throw new Error('Pinned room ID mismatch');
  return prepare(room, manifest, enrollment);
}

export function pairFor(context: PreparedRoom, sender: number, recipient: number, record: Uint8Array,
  epoch?: number): Pair {
  return roomPair(context.room, sender, recipient, record, epoch);
}

export async function signRoomRequest(context: PreparedRoom, path: string, body: string, at = nowSeconds()) {
  requireOperational(context);
  const { enrollment } = context;
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  let auth: Awaited<ReturnType<typeof authenticate>>;
  try {
    auth = await authenticate(path, body, enrollment.proof.grant.instanceId, seed, at);
  } finally {
    seed.fill(0);
  }
  requireOperational(context);
  return auth;
}

export async function post(context: PreparedRoom, operation: Operation, input: object, at?: number): Promise<RecordFields | undefined> {
  const { room } = context;
  const path = `/v1/${room.id}/${operation}`;
  const body = JSON.stringify(input);
  const auth = await signRoomRequest(context, path, body, at);
  try {
    const output = await request(relayOrigin(room.relay), path, { auth, body });
    requireOperational(context);
    return output;
  } catch (error) {
    if (error instanceof RelayResponseError) {
      if (operation === 'claim' && error.status === 409 && error.code === 'pending') return undefined;
      if (context.directory && (error.code === 'directory_changed' || error.code === 'stale_directory')) {
        throw new RelayUnavailableError(error);
      }
    }
    throw error;
  }
}

export async function subscribeRoom(context: PreparedRoom): Promise<RoomEvents | undefined> {
  const path = `/v1/${context.room.membership?.root ?? context.room.id}/events`;
  const auth = await signRoomRequest(context, path, '');
  const url = new URL(path, relayOrigin(context.room.relay));
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  const protocol = 'darkband.v1';
  const socket = new WebSocket(url, [protocol, Buffer.from(JSON.stringify(auth)).toString('base64url')]);
  let closed = false;
  let dirty = false;
  let notify: (() => void) | undefined;
  let heartbeat: ReturnType<typeof setInterval> | undefined;
  let waitingForPong = false;
  const wake = () => {
    dirty = true;
    notify?.();
  };
  const close = () => {
    if (closed) return;
    closed = true;
    clearInterval(heartbeat);
    socket.close();
    wake();
  };
  socket.addEventListener('message', ({ data }) => {
    if (data === 'wake') wake();
    if (data === 'pong') waitingForPong = false;
  });
  socket.addEventListener('close', close);
  socket.addEventListener('error', close);
  const opened = await new Promise<boolean>((resolve) => {
    const finish = (success: boolean) => {
      clearTimeout(timer);
      resolve(success);
    };
    const timer = setTimeout(() => finish(false), 1500);
    socket.addEventListener('open', () => finish(socket.protocol === protocol), { once: true });
    socket.addEventListener('close', () => finish(false), { once: true });
    socket.addEventListener('error', () => finish(false), { once: true });
  });
  if (!opened || closed) {
    close();
    return;
  }
  heartbeat = setInterval(() => {
    if (socket.readyState !== WebSocket.OPEN || waitingForPong) close();
    else {
      waitingForPong = true;
      socket.send('ping');
    }
  }, 30000);
  return {
    get connected() { return !closed && socket.readyState === WebSocket.OPEN; },
    async wait(timeout: number, pinnedRoomsChanged: () => boolean) {
      if (!closed && !dirty) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        let localPoll: ReturnType<typeof setInterval> | undefined;
        try {
          await new Promise<void>((resolve, reject) => {
            timer = setTimeout(resolve, timeout);
            notify = resolve;
            localPoll = setInterval(() => {
              try {
                if (pinnedRoomsChanged()) resolve();
              } catch (error) { reject(error); }
            }, 1000);
          });
        } finally {
          clearTimeout(timer);
          clearInterval(localPoll);
        }
      }
      notify = undefined;
      dirty = false;
    },
    close,
  };
}

export async function expectOK(context: PreparedRoom, operation: 'publish' | 'ack' | 'session-ack' | 'session-reset', input: object): Promise<void> {
  if ((await post(context, operation, input))?.ok !== true) throw new Error(`Invalid relay ${operation} response`);
}

async function generatePrekey(kind: PrekeyKind, validFrom: number, expiresAt: number, seed: Uint8Array): Promise<Prekey> {
  const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
  try {
    const record = await signPrekey(publicKey, kind, validFrom, expiresAt, seed);
    const keyId = encode(createHash('sha256').update(publicKey).digest());
    return { key_id: keyId, record: encode(record), seed: secretKey };
  } catch (error) {
    secretKey.fill(0);
    throw error;
  }
}

function markPublished(db: DatabaseSync, context: PreparedRoom, records: Pick<Prekey, 'key_id'>[], withdraw: string[]): void {
  transaction(db, () => {
    requireOperational(context);
    const mark = db.prepare('UPDATE prekeys SET published = 1 WHERE room_id = ? AND key_id = ? AND retired = ? AND published = 0');
    for (const { key_id } of records) mark.run(context.room.id, key_id, 0);
    for (const keyId of withdraw) mark.run(context.room.id, keyId, 1);
  });
}

async function publishPrekeys(db: DatabaseSync, context: PreparedRoom,
  records: Pick<Prekey, 'key_id' | 'record'>[], withdraw: string[] = []): Promise<number> {
  const response = await post(context, 'publish', {
    manifest: context.manifest, records: records.map(({ record }) => record), ...(withdraw.length > 0 ? { withdraw } : {}),
  });
  const available = response?.available;
  if (response?.ok !== true || typeof available !== 'number' ||
    !Number.isSafeInteger(available) || available < 0 || available > poolSize) {
    throw new Error('Invalid relay publish response');
  }
  markPublished(db, context, records, withdraw);
  return available;
}

export async function refillFallback(db: DatabaseSync, context: PreparedRoom): Promise<void> {
  const { room, enrollment } = context;
  if (room.strict) return;
  const slots = db.prepare(`SELECT fallback_from AS validFrom, expires_at AS expiresAt, MIN(retired) AS retired
    FROM prekeys WHERE room_id = ? AND fallback_from IS NOT NULL AND expires_at > ?
    GROUP BY fallback_from, expires_at ORDER BY fallback_from`);
  const pending = db.prepare(`SELECT key_id, record, retired, expires_at, fallback_from FROM prekeys
    WHERE room_id = ? AND fallback_from IS NOT NULL AND expires_at > ? AND published = 0 ORDER BY key_id`);
  const previousExpiry = db.prepare('SELECT MAX(expires_at) AS expiry FROM prekeys WHERE room_id = ? AND fallback_from IS NOT NULL');
  for (;;) {
    const now = nowSeconds();
    const current = slots.all(room.id, now) as { validFrom: number; expiresAt: number; retired: number }[];
    const missing = current.filter(({ retired }) => retired === 1);
    let validFrom = current.at(-1)?.expiresAt ?? Math.max(0, now - CLOCK_SKEW, Number(previousExpiry.get(room.id)?.expiry ?? 0));
    for (let i = current.length; i < room.fallbackDays; i++) {
      const expiresAt = Math.min(validFrom + day, context.directory ? Infinity : room.cutoff);
      if (expiresAt <= validFrom) break;
      missing.push({ validFrom, expiresAt, retired: 0 });
      validFrom = expiresAt;
    }
    if (missing.length === 0 && pending.get(room.id, now) === undefined) return;
    const candidates: (Prekey & { validFrom: number; expiresAt: number })[] = [];
    const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
    let batch;
    try {
      for (const { validFrom, expiresAt } of missing) {
        candidates.push({ ...await generatePrekey('fallback', validFrom, expiresAt, seed), validFrom, expiresAt });
      }
      batch = transaction(db, () => {
        requireOperational(context);
        const currentTime = nowSeconds();
        // A concurrent refill or use invalidates the proposed schedule.
        if (JSON.stringify(slots.all(room.id, currentTime)) !== JSON.stringify(current)) return;
        const insert = db.prepare(`INSERT INTO prekeys (room_id, key_id, record, seed, expires_at, fallback_from)
          VALUES (?, ?, ?, ?, ?, ?)`);
        for (const key of candidates) insert.run(room.id, key.key_id, key.record, key.seed, key.expiresAt, key.validFrom);
        return pending.all(room.id, currentTime) as (Pick<Prekey, 'key_id' | 'record'> & {
          retired: number; expires_at: number; fallback_from: number;
        })[];
      });
    } finally {
      seed.fill(0);
      for (const candidate of candidates) candidate.seed.fill(0);
    }
    if (!batch) continue;
    const records = batch.filter(({ retired }) => retired === 0);
    const withdrawals = batch.filter(({ retired }) => retired === 1);
    if (batch.length > 0) {
      const withdraw = withdrawals.map(({ key_id }) => key_id);
      try {
        await publishPrekeys(db, context, records, withdraw);
      } catch (error) {
        if (!(error instanceof RelayResponseError && error.status === 400 && error.code === 'expired_prekey')) throw error;
        const currentTime = nowSeconds();
        if (records.some(({ expires_at }) => expires_at <= currentTime)) continue;
        // A faster relay may already have let an expiring window lapse.
        const expiring = new Set(records.filter(({ expires_at }) => expires_at <= currentTime + CLOCK_SKEW)
          .map(({ fallback_from }) => fallback_from));
        if (expiring.size === 0) throw error;
        const currentRecords = records.filter(({ fallback_from }) => !expiring.has(fallback_from));
        const currentWithdrawals = withdrawals.filter(({ fallback_from }) => !expiring.has(fallback_from));
        if (currentRecords.length > 0 || currentWithdrawals.length > 0) {
          await publishPrekeys(db, context, currentRecords, currentWithdrawals.map(({ key_id }) => key_id));
        }
        // Settle the skipped window while retaining its secrets for queued setups.
        markPublished(db, context, records, withdraw);
      }
    }
    return;
  }
}

async function refillOneTime(db: DatabaseSync, context: PreparedRoom, now: number): Promise<void> {
  const { room, enrollment } = context;
  const revisionName = `prekeys-revision:${room.id}`;
  const revision = () => db.prepare('SELECT value FROM metadata WHERE name = ?').get(revisionName)?.value;
  const pending = () => db.prepare(
    `SELECT key_id, record FROM prekeys WHERE room_id = ? AND fallback_from IS NULL AND expires_at > ?
      AND published = 0 ORDER BY key_id LIMIT ?`,
  ).all(room.id, nowSeconds(), poolSize) as Pick<Prekey, 'key_id' | 'record'>[];

  const snapshot = transaction(db, () => ({ revision: revision(), records: pending() }));
  const available = await publishPrekeys(db, context, snapshot.records);
  if (available >= 20) return;
  const missing = poolSize - available;

  const candidates: Prekey[] = [];
  const validFrom = Math.max(0, now - CLOCK_SKEW);
  const expiresAt = context.directory ? validFrom + SESSION_AGE : room.cutoff;
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  try {
    for (let i = 0; i < missing; i++) {
      candidates.push(await generatePrekey('one-time', validFrom, expiresAt, seed));
    }
    const records = transaction(db, () => {
      requireOperational(context);
      // Another refiller may have staged a batch while the availability request was in flight.
      if (revision() !== snapshot.revision) return pending();
      const slots = Math.max(0, missing - pending().length);
      if (slots > 0) {
        const insert = db.prepare('INSERT INTO prekeys (room_id, key_id, record, seed, expires_at) VALUES (?, ?, ?, ?, ?)');
        for (const key of candidates.slice(0, slots)) insert.run(room.id, key.key_id, key.record, key.seed, expiresAt);
        db.prepare('INSERT INTO metadata (name,value) VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value')
          .run(revisionName, JSON.stringify(candidates[0].key_id));
      }
      return pending();
    });
    if (records.length > 0) await publishPrekeys(db, context, records);
  } finally {
    seed.fill(0);
    for (const candidate of candidates) candidate.seed.fill(0);
  }
}

export async function refill(db: DatabaseSync, context: PreparedRoom): Promise<void> {
  const now = nowSeconds();
  pruneSecrets(db, now);
  requireOperational(context);
  await refillOneTime(db, context, now);
  await refillFallback(db, context);
}

export async function joinHosted(db: DatabaseSync, invitation: Invite, alias: string) {
  const completed = await enrollHosted(db, invitation, alias);
  await publishRoom(db, completed.room, completed.directory.manifest, completed.enrollment, completed);
  finishHostedEnrollment(db, completed.enrollment, completed.assertCurrent);
}

export async function publishRoom(db: DatabaseSync, room: Room, manifest: Manifest, enrollment: Enrollment,
  details?: Pick<PreparedRoom, 'directory' | 'assertCurrent'>): Promise<void> {
  await refill(db, prepare(room, manifest, enrollment, details));
}

export function positiveSequence(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

export function transferProgress(direction: string, completed: number, total: number) {
  if (process.stderr.isTTY) process.stderr.write(direction + ' ' + Math.floor(100 * completed / total) + '%' + (completed === total ? '\n' : '\r'));
}
