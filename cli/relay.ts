import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { CLOCK_SKEW } from '../src/crypto/identity.ts';
import type { Pair } from '../src/crypto/pairwise.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import type { Directory } from '../src/directory.ts';
import { authenticate, decode, encode, relayOrigin, type Manifest, type Room } from '../src/local.ts';
import { loadRoom, nowSeconds, type Enrollment, type PinnedRoom } from './provision.ts';
import { transaction } from './state.ts';
import { currentHostedRoom } from './hosted-agent.ts';
import { RelayResponseError, RelayUnavailableError, request } from './http.ts';

export { RelayResponseError, RelayUnavailableError } from './http.ts';

type Operation = 'publish' | 'claim' | 'send' | 'pull' | 'ack';
type RecordFields = Record<string, unknown>;
export type PreparedRoom = {
  room: Room; manifest: Manifest; enrollment: Enrollment; own: number;
  directory?: Directory; assertCurrent?: () => void; refreshedAt: number;
};
export type Prekey = { key_id: string; record: string; seed: Uint8Array };
export type RoomEvents = { readonly connected: boolean; wait(timeout: number): Promise<void>; close(): void };
const poolSize = 8;
const maximumAge = 30 * 86400;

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

export async function resolveRoom(db: DatabaseSync, row: PinnedRoom, enrollment: Enrollment): Promise<PreparedRoom> {
  const manifest = JSON.parse(row.manifest) as Manifest;
  if (enrollment.hosted) {
    const context = await currentHostedRoom(db, enrollment);
    if (context.room.id !== row.id || context.directory.manifest.body !== manifest.body
      || context.directory.manifest.signature !== manifest.signature) throw new Error('Pinned hosted room manifest mismatch');
    return prepare(context.room, manifest, enrollment, context);
  }
  const room = await loadRoom(manifest, enrollment, nowSeconds());
  if (room.id !== row.id) throw new Error('Pinned room ID mismatch');
  return prepare(room, manifest, enrollment);
}

export function pairFor(context: PreparedRoom, sender: number, recipient: number, record: Uint8Array): Pair {
  const { room } = context;
  return {
    room: decode(room.id, 32), epoch: 1, strict: true,
    sender: room.peers[sender], recipient: room.peers[recipient], prekey: record,
  };
}

export async function signRoomRequest(context: PreparedRoom, path: string, body: string) {
  requireOperational(context);
  const { enrollment } = context;
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  let auth: Awaited<ReturnType<typeof authenticate>>;
  try {
    auth = await authenticate(path, body, enrollment.proof.grant.instanceId, seed, nowSeconds());
  } finally {
    seed.fill(0);
  }
  requireOperational(context);
  return auth;
}

export async function post(context: PreparedRoom, operation: Operation, input: object): Promise<RecordFields | undefined> {
  const { room } = context;
  const path = `/v1/${room.id}/${operation}`;
  const body = JSON.stringify(input);
  const auth = await signRoomRequest(context, path, body);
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
  const path = `/v1/${context.room.id}/events`;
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
    async wait(timeout: number) {
      if (!closed && !dirty) {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, timeout);
          notify = () => {
            clearTimeout(timer);
            resolve();
          };
        });
      }
      notify = undefined;
      dirty = false;
    },
    close,
  };
}

export async function expectOK(context: PreparedRoom, operation: 'publish' | 'ack', input: object): Promise<void> {
  if ((await post(context, operation, input))?.ok !== true) throw new Error(`Invalid relay ${operation} response`);
}

export async function refill(db: DatabaseSync, context: PreparedRoom): Promise<void> {
  const { room, manifest, enrollment } = context;
  const now = nowSeconds();
  requireOperational(context);
  const revisionName = `prekeys-revision:${room.id}`;
  const revision = () => db.prepare('SELECT value FROM metadata WHERE name = ?').get(revisionName)?.value;
  const pending = () => db.prepare(
    'SELECT key_id, record FROM prekeys WHERE room_id = ? AND expires_at > ? AND published = 0 ORDER BY key_id LIMIT ?',
  ).all(room.id, nowSeconds(), poolSize) as Pick<Prekey, 'key_id' | 'record'>[];
  async function publish(records: ReturnType<typeof pending>): Promise<number> {
    const response = await post(context, 'publish', { manifest, records: records.map(({ record }) => record) });
    const available = response?.available;
    if (response?.ok !== true || typeof available !== 'number' ||
      !Number.isSafeInteger(available) || available < 0 || available > 100) {
      throw new Error('Invalid relay publish response');
    }
    transaction(db, () => {
      requireOperational(context);
      const mark = db.prepare('UPDATE prekeys SET published = 1 WHERE room_id = ? AND key_id = ? AND record = ?');
      for (const { key_id, record } of records) mark.run(room.id, key_id, record);
    });
    return available;
  }

  const snapshot = transaction(db, () => {
    db.prepare('DELETE FROM prekeys WHERE room_id = ? AND expires_at <= ?').run(room.id, now - maximumAge);
    return { revision: revision(), records: pending() };
  });
  const available = await publish(snapshot.records);
  const missing = Math.max(0, poolSize - available);
  if (missing === 0) return;

  const candidates: Prekey[] = [];
  const validFrom = Math.max(0, now - CLOCK_SKEW);
  const expiresAt = context.directory ? validFrom + maximumAge : room.cutoff;
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  try {
    for (let i = 0; i < missing; i++) {
      const prekey = generateKeyPair(XWING_SUITE);
      try {
        const record = await signPrekey(prekey.publicKey, 'one-time', validFrom, expiresAt, seed);
        const keyId = encode(createHash('sha256').update(prekey.publicKey).digest());
        candidates.push({ key_id: keyId, record: encode(record), seed: prekey.secretKey });
      } catch (error) {
        prekey.secretKey.fill(0);
        throw error;
      }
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
    if (records.length > 0) await publish(records);
  } finally {
    seed.fill(0);
    for (const candidate of candidates) candidate.seed.fill(0);
  }
}

export async function publishRoom(db: DatabaseSync, room: Room, manifest: Manifest, enrollment: Enrollment,
  details?: Pick<PreparedRoom, 'directory' | 'assertCurrent'>): Promise<void> {
  await refill(db, prepare(room, manifest, enrollment, details));
}

export function positiveSequence(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}
