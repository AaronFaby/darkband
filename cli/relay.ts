import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { Pair } from '../src/crypto/pairwise.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { authenticate, decode, encode, relayOrigin, type Manifest, type Room } from '../src/local.ts';
import { loadRoom, nowSeconds, type Enrollment, type PinnedRoom } from './provision.ts';
import { transaction } from './state.ts';

type Operation = 'publish' | 'claim' | 'send' | 'pull' | 'ack';
type RecordFields = Record<string, unknown>;
export type PreparedRoom = { room: Room; manifest: Manifest; enrollment: Enrollment; own: number };
export type Prekey = { key_id: string; record: string; seed: Uint8Array };
const poolSize = 8;
const maximumAge = 30 * 86400;

export class RelayUnavailableError extends Error {
  constructor(cause: unknown) {
    super(cause instanceof Error ? cause.message : 'Relay transport failed', { cause });
  }
}

export class RelayResponseError extends Error {
  readonly status: number;
  readonly code: unknown;

  constructor(operation: Operation, status: number, code: unknown) {
    super(`Relay ${operation} failed (HTTP ${status})`);
    this.status = status;
    this.code = code;
  }
}

export function requireFresh(room: Room, now = nowSeconds()): void {
  if (now >= room.cutoff) throw new Error('The signed revocation list is at its freshness cutoff');
}

function prepare(room: Room, manifest: Manifest, enrollment: Enrollment): PreparedRoom {
  const own = room.peers.findIndex((peer) => encode(peer.instanceId) === enrollment.proof.grant.instanceId);
  if (own !== 0 && own !== 1) throw new Error('Enrollment does not identify a member of this room');
  return { room, manifest, enrollment, own };
}

export async function resolveRoom(row: PinnedRoom, enrollment: Enrollment): Promise<PreparedRoom> {
  const manifest = JSON.parse(row.manifest) as Manifest;
  const room = await loadRoom(manifest, enrollment, nowSeconds());
  if (room.id !== row.id) throw new Error('Pinned room ID mismatch');
  return prepare(room, manifest, enrollment);
}

export function pairFor(context: PreparedRoom, sender: number, record: Uint8Array): Pair {
  const { room } = context;
  return {
    room: decode(room.id, 32), epoch: 1, strict: true,
    sender: room.peers[sender], recipient: room.peers[1 - sender], prekey: record,
  };
}

async function responseJSON(response: Response): Promise<RecordFields> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('Relay response is missing its body');
  let length = 0;
  const chunks: Uint8Array[] = [];
  try {
    for (;;) {
      const next = await reader.read().catch((error: unknown) => { throw new RelayUnavailableError(error); });
      if (next.done) break;
      length += next.value.length;
      if (length > 1024 * 1024) throw new Error('Relay response exceeds the size limit');
      chunks.push(next.value);
    }
    const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
    if (typeof decoded !== 'object' || decoded === null || Array.isArray(decoded)) throw new Error('Invalid relay response');
    return decoded as RecordFields;
  } catch (error) {
    await reader.cancel().catch(() => {});
    if (error instanceof RelayUnavailableError) throw error;
    throw new Error('Invalid or oversized relay response');
  } finally {
    reader.releaseLock();
  }
}

export async function post(context: PreparedRoom, operation: Operation, input: object): Promise<RecordFields | undefined> {
  const { room, enrollment } = context;
  requireFresh(room);
  const path = `/v1/${room.id}/${operation}`;
  const body = JSON.stringify(input);
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  let auth: Awaited<ReturnType<typeof authenticate>>;
  try {
    auth = await authenticate(path, body, enrollment.proof.grant.instanceId, seed, nowSeconds());
  } finally {
    seed.fill(0);
  }
  requireFresh(room);
  const url = `${relayOrigin(room.relay)}${path}`;
  const response = await fetch(url, {
    method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ auth, body }), signal: AbortSignal.timeout(10000),
  }).catch((error: unknown) => { throw new RelayUnavailableError(error); });
  if (response.status >= 500 || response.status === 408 || response.status === 429) {
    await response.body?.cancel().catch(() => {});
    throw new RelayUnavailableError(new RelayResponseError(operation, response.status, undefined));
  }
  const output = await responseJSON(response);
  if (!response.ok) {
    if (operation === 'claim' && response.status === 409 && output.error === 'pending') return undefined;
    throw new RelayResponseError(operation, response.status, output.error);
  }
  return output;
}

export async function expectOK(context: PreparedRoom, operation: 'publish' | 'ack', input: object): Promise<void> {
  if ((await post(context, operation, input))?.ok !== true) throw new Error(`Invalid relay ${operation} response`);
}

export async function refill(db: DatabaseSync, context: PreparedRoom): Promise<void> {
  const { room, manifest, enrollment } = context;
  const now = nowSeconds();
  requireFresh(room, now);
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
  const expiresAt = room.cutoff;
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  try {
    for (let i = 0; i < missing; i++) {
      const prekey = generateKeyPair(XWING_SUITE);
      try {
        const record = await signPrekey(prekey.publicKey, 'one-time', now, expiresAt, seed);
        const keyId = encode(createHash('sha256').update(prekey.publicKey).digest());
        candidates.push({ key_id: keyId, record: encode(record), seed: prekey.secretKey });
      } catch (error) {
        prekey.secretKey.fill(0);
        throw error;
      }
    }
    requireFresh(room);
    const records = transaction(db, () => {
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

export async function publishRoom(db: DatabaseSync, room: Room, manifest: Manifest, enrollment: Enrollment): Promise<void> {
  await refill(db, prepare(room, manifest, enrollment));
}

export function positiveSequence(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}
