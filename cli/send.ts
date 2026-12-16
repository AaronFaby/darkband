import { createHash } from 'node:crypto';
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { basename } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { stdin } from 'node:process';
import { encodePlaintext, MAX_RECIPIENTS, MAX_SESSION_MESSAGES, MAX_WIRE_BYTES, parseEnvelopes, parseJsonBody,
  type Attachment, type Payload } from '../src/crypto/pairwise-wire.ts';
import { CLOCK_SKEW } from '../src/crypto/identity.ts';
import { sealSessions, type SendState } from '../src/crypto/pairwise.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { NoEligibleRecipientsError, recipientEligibility } from '../src/directory.ts';
import { decode, encode, fields } from '../src/local.ts';
import { MAX_SESSION_OFFERS, verifyControl } from '../src/session-control.ts';
import { HostedDirectoryChangedError } from './hosted-agent.ts';
import { nowSeconds, randomId, type Enrollment, type PinnedRoom } from './provision.ts';
import { pairFor, positiveSequence, post, RelayResponseError, RelayUnavailableError, requireOperational, resolveRoom,
  type PreparedRoom } from './relay.ts';
import { pruneSecrets, SESSION_AGE, transaction } from './state.ts';

interface SendRecord {
  request_id: string;
  room_id: string;
  digest: string;
  message_id: string;
  expires_at: number;
  wire: string | null;
  receipt: string | null;
  recipients: string | null;
}

type Recipient = { instance_id: string; status: 'queued' }
  | { instance_id: string; status: 'skipped'; reason: 'revoked' | 'expired' | 'no_prekey' };
type Receipt = { request_id: string; msg_id: string; seq: number; status: 'accepted';
  recipients: Recipient[] };
type PendingSend = { status: 'pending'; request_id: string; msg_id: string };
type SendInput = { payload: Payload; digest: string };
type DeliveryStatus = 'queued' | 'pulled' | 'acknowledged';
type SavedSession = { state: SendState; acknowledged: boolean; opening: boolean };
type SessionRow = { recipient_id: string; session_id: string | null; state: string; acknowledged: number; send_expires_at: number | null };
type SessionOffer = { instance: string; session_id: string; next: number | null; acknowledged?: true };

class ClaimedRecipientsChangedError extends Error {}
export class SendInputError extends Error {}

export const MAX_MESSAGE_TTL = 30 * 86400;
const DEFAULT_MESSAGE_TTL = 7 * 86400;

function claimChanged(error: unknown): boolean {
  return error instanceof RelayResponseError && error.status === 409
    && (error.code === 'recipients_changed' || error.code === 'session_changed' || error.code === 'membership_changed');
}

function directoryChanged(error: unknown): boolean {
  return error instanceof HostedDirectoryChangedError
    || (error instanceof RelayUnavailableError && error.cause instanceof RelayResponseError
      && error.cause.status === 409 && (error.cause.code === 'directory_changed' || error.cause.code === 'membership_changed'));
}

function readAttachment(path: string, bytes: Buffer, limit: number): number | undefined {
  try {
    if (!lstatSync(path).isFile()) return;
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const info = fstatSync(fd);
      if (!info.isFile()) return;
      if (info.size > limit) return info.size;
      let length = 0;
      while (length <= limit) {
        const read = readSync(fd, bytes, length, limit + 1 - length, null);
        if (read === 0) break;
        length += read;
      }
      return length;
    } finally {
      closeSync(fd);
    }
  } catch {
    // Filesystem errors may include the original path.
    return;
  }
}

function readAttachments(paths: readonly string[]): NonNullable<Payload['attachments']> {
  if (paths.length === 0) return [];
  const bytes = Buffer.alloc(Math.floor(MAX_WIRE_BYTES * 3 / 4) + 1);
  const attachments = [];
  let remaining = MAX_WIRE_BYTES;
  try {
    for (const path of paths) {
      const name = basename(path);
      remaining -= Buffer.byteLength(JSON.stringify({ name, data: '' })) + 1;
      if (remaining < 0) throw new RangeError('Attachments exceed the wire size limit');
      const limit = Math.floor(remaining * 3 / 4);
      const length = readAttachment(path, bytes, limit);
      if (length === undefined) throw new Error('Attachment must be a readable regular file');
      if (length > limit) throw new RangeError('Attachments exceed the wire size limit');
      const data = bytes.toString('base64url', 0, length);
      bytes.fill(0, 0, length);
      remaining -= data.length;
      attachments.push({ name, data });
    }
    return attachments;
  } finally {
    bytes.fill(0);
  }
}

function prepareInput(type: Payload['type'], input: Buffer, loadAttachments: () => readonly Attachment[]): SendInput {
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input);
  const payload: Payload = type === 'application/json' ? { type, body: parseJsonBody(text) } : { type, body: text };
  const attachments = loadAttachments();
  if (attachments.length > 0) payload.attachments = attachments;
  encodePlaintext(payload).fill(0);
  let digest = createHash('sha256').update(`${type}\0`).update(input).digest('hex');
  if (payload.attachments) {
    digest = createHash('sha256').update('darkband-send-inline-attachments\0').update(digest)
      .update(JSON.stringify(payload.attachments)).digest('hex');
  }
  return { payload, digest };
}

async function readInput(type: Payload['type'], paths: readonly string[]): Promise<SendInput> {
  const chunks: Buffer[] = [];
  let length = 0;
  try {
    for await (const part of stdin) {
      const chunk = Buffer.isBuffer(part) ? part : Buffer.from(part);
      chunks.push(chunk);
      length += chunk.length;
      if (length > MAX_WIRE_BYTES) throw new Error('Input exceeds the size limit');
    }
    const input = Buffer.concat(chunks);
    try {
      return prepareInput(type, input, () => readAttachments(paths));
    } finally {
      input.fill(0);
    }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

function savedSend(db: DatabaseSync, room: string, id: string): SendRecord | undefined {
  return db.prepare('SELECT * FROM sends WHERE room_id = ? AND request_id = ?').get(room, id) as unknown as SendRecord | undefined;
}

function pinnedRoom(db: DatabaseSync, alias: string): PinnedRoom {
  const row = db.prepare('SELECT * FROM rooms WHERE alias = ?').get(alias) as unknown as PinnedRoom | undefined;
  if (!row) throw new Error('No room is pinned under that alias');
  return row;
}

function requireRequestId(id: string): void {
  if (id.length > 128 || !/^[A-Za-z0-9._-]+$/.test(id)) throw new Error('Invalid request ID');
}

const wireDigest = (wire: string) => createHash('sha256').update(wire).digest('base64url');
const expiredSend = () => new Error('Send expired');

function currentSend(db: DatabaseSync, record: SendRecord): SendRecord {
  const current = savedSend(db, record.room_id, record.request_id);
  if (current?.message_id !== record.message_id || current.expires_at <= nowSeconds()) throw expiredSend();
  return current;
}

async function postSend(context: PreparedRoom, operation: 'claim' | 'send', input: object, record: SendRecord, at?: number) {
  const expiry = record.expires_at;
  if (expiry <= nowSeconds()) throw expiredSend();
  try {
    const response = await post(context, operation, input, at);
    if (operation === 'claim' && expiry <= nowSeconds()) throw expiredSend();
    return response;
  } catch (error) {
    if (error instanceof RelayResponseError) {
      if (error.code === 'expired_message' || expiry <= nowSeconds()) throw expiredSend();
      if (error.status === 403 && error.code === 'sender_quarantined') {
        throw new Error(`Sending is quarantined. Retry with --retry=${record.request_id} and the original input after release`, { cause: error });
      }
      if (error.code === 'invalid_message_expiry' || error.code === 'invalid_envelope_time_or_setup') {
        throw new Error(`${error.message}. Check the message expiry and system clock`, { cause: error });
      }
      if (error.status === 409 && error.code === 'expired_claim') {
        const kind = context.room.strict ? 'one-time prekey' : 'prekey';
        throw new Error(`The ${kind} claim expired. Send again with a new request ID`, { cause: error });
      }
    }
    throw error;
  }
}

function outgoing(db: DatabaseSync, room: string) {
  return db.prepare(`SELECT recipient_id, NULL AS session_id, state, acknowledged, NULL AS send_expires_at
    FROM outgoing_sessions WHERE room_id = ?
    UNION ALL SELECT recipient_id, session_id, state, acknowledged, send_expires_at FROM outgoing_openings WHERE room_id = ?
    ORDER BY recipient_id, session_id`).all(room, room) as unknown as SessionRow[];
}

async function stageWire(db: DatabaseSync, context: PreparedRoom, record: SendRecord, payload: Payload,
  replacing: string | null): Promise<string | undefined> {
  const { room, own } = context;
  for (let attempt = 0; attempt < 8; attempt++) {
    const saved = currentSend(db, record);
    if (saved.wire !== replacing || saved.receipt !== null) return saved.wire ?? undefined;
    const now = nowSeconds();
    const { eligible, skipped } = await recipientEligibility(room, own, now);
    if (!eligible.length) {
      if ((room.membership?.members.length ?? room.peers.length) === 2 && skipped.length) throw skipped[0].error;
      throw new NoEligibleRecipientsError();
    }
    encodePlaintext(payload, eligible.length).fill(0);
    const before = outgoing(db, room.id);
    const instances = eligible.map((index) => encode(room.peers[index].instanceId));
    const sessions = new Map(before.flatMap(({ recipient_id, session_id, state, acknowledged }) => {
      const value = JSON.parse(state) as SendState;
      return value.epoch === (room.membership?.epoch ?? 1) && instances.includes(recipient_id)
        && value.openedAt <= now && now - value.openedAt < SESSION_AGE
        ? [[value.sessionId, { state: value, acknowledged: acknowledged === 1, opening: session_id !== null }] as const] : [];
    }));
    const offers = new Map<string, SessionOffer>([...sessions].map(([id, { state, acknowledged }]) => [id, {
      instance: state.recipientInstance, session_id: state.sessionId, next: state.next,
      ...(acknowledged ? { acknowledged: true } : {}),
    }]));
    const claim = async (sessions: SessionOffer[]) => {
      const at = nowSeconds();
      const result = await postSend(context, 'claim', {
        id: record.message_id, exp: record.expires_at, reconcile: true, sessions,
        ...(room.membership && { epoch: room.membership.epoch }),
      }, record, at);
      return { at, result };
    };
    let offered = offers.size <= MAX_SESSION_OFFERS ? [...offers.values()] : [];
    let { at: claimAt, result: claimed } = await claim(offered);
    // The first reconciliation reveals the active IDs. The next can confirm a saved index is spent.
    for (let round = 0; round < 2 && claimed && Object.hasOwn(claimed, 'unavailable'); round++) {
      const active = activeClaims(claimed.active, instances);
      const unavailable = activeClaims(claimed.unavailable, instances);
      if (!unavailable.size || [...unavailable].some(([instance, id]) => active.get(instance) !== id)) {
        throw new Error('Invalid unavailable sessions');
      }
      if (JSON.stringify(outgoing(db, room.id)) !== JSON.stringify(before)) break;
      offered = [...active].flatMap<SessionOffer>(([instance, session_id]) => {
        const stored = offers.get(session_id);
        if (stored && stored.instance !== instance) throw new Error('Invalid active session');
        const previous = offered.find((offer) => offer.session_id === session_id);
        if (previous?.next === null || (unavailable.has(instance) && (!stored || previous))) {
          return [{ instance, session_id, next: null }];
        }
        return stored ? [stored] : [];
      });
      ({ at: claimAt, result: claimed } = await claim(offered));
    }
    if (claimed === undefined) return;
    if (Object.hasOwn(claimed, 'unavailable')) continue;
    const active = activeClaims(claimed.active, instances);
    const { targets, unavailable } = claimedTargets(context, eligible, claimed.records, sessions, active, record.expires_at);
    const dispositions = room.peers.flatMap<Recipient>((peer, index) => {
      if (index === own || (room.membership && !room.membership.members.includes(index))) return [];
      const instance_id = encode(peer.instanceId);
      const reason = skipped.find((entry) => entry.index === index)?.reason ?? (unavailable.has(index) ? 'no_prekey' : undefined);
      return [reason ? { instance_id, status: 'skipped', reason } : { instance_id, status: 'queued' }];
    });
    const seed = decode(context.enrollment.seed, ML_DSA_SEED_BYTES);
    let proposed: Awaited<ReturnType<typeof sealSessions>>;
    try {
      proposed = await sealSessions(room.trust, targets, seed, payload, claimAt, record.expires_at, decode(record.message_id, 16));
    } finally {
      seed.fill(0);
    }
    const acknowledged = new Set(targets.filter(({ acknowledged }) => acknowledged).map(({ state }) => state?.sessionId));
    const staged = transaction(db, () => {
      requireOperational(context);
      const current = currentSend(db, record);
      if (current.wire !== replacing || current.receipt !== null) return current.wire;
      if (JSON.stringify(outgoing(db, room.id)) !== JSON.stringify(before)) return undefined;
      const advance = db.prepare('UPDATE outgoing_sessions SET state = ?, acknowledged = ? WHERE room_id = ? AND recipient_id = ?');
      const advanceOpening = db.prepare(`UPDATE outgoing_openings SET state = ?, acknowledged = ?
        WHERE room_id = ? AND recipient_id = ? AND session_id = ?`);
      const saveOpening = db.prepare('INSERT INTO outgoing_openings VALUES (?, ?, ?, ?, ?, ?, 0)');
      for (const value of proposed.states) {
        const { recipientInstance, sessionId, openedAt } = value;
        const saved = sessions.get(sessionId);
        const state = JSON.stringify(value);
        const ack = Number(acknowledged.has(sessionId));
        if (!saved) saveOpening.run(room.id, recipientInstance, sessionId, state, openedAt, record.expires_at);
        else if (saved.opening) advanceOpening.run(state, ack, room.id, recipientInstance, sessionId);
        else advance.run(state, ack, room.id, recipientInstance);
      }
      const discard = db.prepare('DELETE FROM outgoing_openings WHERE room_id = ? AND recipient_id = ? AND session_id = ?');
      for (const { recipient_id, session_id, send_expires_at } of before) {
        // Keep unresolved openings while a delayed send could still commit at the relay.
        if (session_id !== null && send_expires_at !== null && send_expires_at <= now - CLOCK_SKEW
          && instances.includes(recipient_id) && active.get(recipient_id) !== session_id) {
          discard.run(room.id, recipient_id, session_id);
        }
      }
      db.prepare('UPDATE sends SET wire = ?, recipients = ? WHERE room_id = ? AND request_id = ?')
        .run(proposed.wire, JSON.stringify(dispositions), record.room_id, record.request_id);
      return proposed.wire;
    });
    if (staged !== undefined) return staged ?? undefined;
  }
  throw new Error(`Send state changed repeatedly. Retry with --retry=${record.request_id}`);
}

function activeClaims(value: unknown, instances: string[]): Map<string, string> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid active sessions');
  return new Map(Object.entries(value).map(([instance, id]) => {
    if (typeof id !== 'string') throw new Error('Invalid active session');
    decode(id, 32);
    if (!instances.includes(instance)) {
      decode(instance, 16);
      throw new ClaimedRecipientsChangedError('Active sessions reference a different recipient set');
    }
    return [instance, id];
  }));
}

function claimedTargets(context: PreparedRoom, recipients: number[], value: unknown,
  sessions: ReadonlyMap<string, SavedSession>, active: ReadonlyMap<string, string>, expiresAt: number) {
  if (!Array.isArray(value) || value.length === 0 || value.length > MAX_RECIPIENTS) {
    throw new Error('Invalid claimed prekey recipients');
  }
  const members = context.room.peers.map(({ instanceId }) => encode(instanceId));
  let previous = -1;
  const indices = value.map((claim) => {
    const instance = claim?.instance;
    decode(instance, 16);
    const index = members.indexOf(instance);
    if (index === -1) throw new ClaimedRecipientsChangedError('Claim references an unknown instance');
    if (index <= previous || index === context.own) {
      throw new Error('Invalid claimed prekey recipient');
    }
    previous = index;
    return index;
  });
  if (indices.length !== recipients.length || indices.some((index, position) => index !== recipients[position])) {
    throw new ClaimedRecipientsChangedError('Invalid claimed prekey recipients');
  }
  const unavailable = new Set<number>();
  const targets = value.flatMap<Parameters<typeof sealSessions>[1][number]>((claim, position) => {
    const index = recipients[position];
    if ('record' in claim) {
      const { record } = fields(claim, 'instance', 'record');
      if (typeof record !== 'string') throw new Error('Invalid claimed prekey recipient');
      return [{ pair: pairFor(context, context.own, index, decode(record, 4575)), acknowledged: false }];
    }
    if ('pending' in claim) {
      if (fields(claim, 'instance', 'pending').pending !== true) throw new Error('Invalid claimed prekey recipient');
      unavailable.add(index);
      return [];
    }
    const { instance, session_id, ack } = fields(claim, 'instance', 'session_id', ...('ack' in claim ? ['ack'] : []));
    const saved = typeof session_id === 'string' ? sessions.get(session_id) : undefined;
    if (!saved || saved.state.recipientInstance !== instance || active.get(members[index]) !== session_id
      || saved.state.next >= MAX_SESSION_MESSAGES) throw new Error('Invalid claimed session');
    const acknowledged = saved.acknowledged || (verifyControl('ack', ack, context.room.keys[index], nowSeconds())
      && ack.room === context.room.id && ack.sender === members[context.own] && ack.recipient === instance
      && ack.session_id === session_id && ack.iat >= saved.state.openedAt - CLOCK_SKEW);
    if (!acknowledged && expiresAt - saved.state.prekeyExpiry > SESSION_AGE) {
      throw new RelayResponseError('claim', 409, 'session_changed');
    }
    return [{ pair: pairFor(context, context.own, index, decode(saved.state.record, 4575)), state: saved.state, acknowledged }];
  });
  if (targets.length === 0) throw new Error('Invalid claimed prekey recipients');
  return { targets, unavailable };
}

function confirmSessions(db: DatabaseSync, room: string, entries: ReturnType<typeof parseEnvelopes>, seq: number) {
  // A delayed receipt must not replace a newer confirmed session.
  const promote = db.prepare(`INSERT INTO outgoing_sessions (room_id, recipient_id, state, opened_at, acknowledged, accepted_seq)
    SELECT room_id, recipient_id, state, opened_at, acknowledged, ? FROM outgoing_openings
    WHERE room_id = ? AND recipient_id = ? AND session_id = ?
    ON CONFLICT(room_id, recipient_id) DO UPDATE SET state = excluded.state, opened_at = excluded.opened_at,
      acknowledged = excluded.acknowledged, accepted_seq = excluded.accepted_seq
    WHERE excluded.accepted_seq > outgoing_sessions.accepted_seq`);
  const discard = db.prepare('DELETE FROM outgoing_openings WHERE room_id = ? AND recipient_id = ? AND session_id = ?');
  for (const { recipientInstance, sessionId } of entries) {
    const recipient = encode(recipientInstance);
    const session = encode(sessionId);
    promote.run(seq, room, recipient, session);
    discard.run(room, recipient, session);
  }
}

async function submit(context: PreparedRoom, record: SendRecord, wire: string) {
  const { room, own } = context;
  const { eligible } = await recipientEligibility(room, own, nowSeconds());
  const instances = new Set(eligible.map((index) => encode(room.peers[index].instanceId)));
  const addressed = parseEnvelopes(wire);
  if (addressed.every(({ recipientInstance }) => instances.has(encode(recipientInstance)))) {
    return postSend(context, 'send', { wire }, record);
  }
  // Recover an earlier acceptance without uploading a wrap for a now-ineligible recipient.
  const previous = await postSend(context, 'send', { id: record.message_id, digest: wireDigest(wire) }, record);
  if (previous && Object.keys(previous).length === 0) throw new RelayResponseError('send', 409, 'recipients_changed');
  return previous;
}

export async function sendMessage(db: DatabaseSync, enrollment: Enrollment, alias: string, requestId: string | undefined,
  retry: string | undefined, json: boolean, type: Payload['type'] = 'text/plain', paths: readonly string[] = [],
  ttl?: number): Promise<boolean> {
  const { result, strict } = await dispatchMessage(db, enrollment, alias, requestId, retry, () => readInput(type, paths), ttl,
    (id) => console.error(`Request ID ${id}`));
  if (result.status === 'pending') {
    console.error(`Waiting for a ${strict ? 'one-time prekey' : 'prekey'}. Retry with --retry=${result.request_id}`);
    if (json) console.log(JSON.stringify(result));
    return false;
  }
  console.log(json ? JSON.stringify(result) : `Accepted ${result.msg_id} at sequence ${result.seq}`);
  return true;
}

export async function sendPayload(db: DatabaseSync, enrollment: Enrollment, alias: string, requestId: string,
  retry: boolean, type: Payload['type'], text: string, attachments: readonly Attachment[], ttl?: number) {
  const { result } = await dispatchMessage(db, enrollment, alias, retry ? undefined : requestId, retry ? requestId : undefined, () => {
    if (!text.isWellFormed() || Buffer.byteLength(text) > MAX_WIRE_BYTES) throw new SendInputError('Invalid or oversized input');
    const buffer = Buffer.from(text, 'utf8');
    try {
      return prepareInput(type, buffer, () => attachments);
    } catch (error) {
      throw new SendInputError('Check the message format and attachment names, encoding, and total size', { cause: error });
    } finally {
      buffer.fill(0);
    }
  }, ttl);
  return result;
}

async function dispatchMessage(db: DatabaseSync, enrollment: Enrollment, alias: string, requestId: string | undefined,
  retry: string | undefined, read: () => SendInput | Promise<SendInput>, ttl?: number,
  announce?: (id: string) => void): Promise<{ result: Receipt | PendingSend; strict?: boolean }> {
  if (ttl !== undefined) {
    if (retry !== undefined) throw new Error('--ttl is only for new sends. Retries keep the original expiry');
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > MAX_MESSAGE_TTL) {
      throw new Error(`--ttl requires an integer from 1 through ${MAX_MESSAGE_TTL}`);
    }
  }
  pruneSecrets(db, nowSeconds());
  const row = pinnedRoom(db, alias);
  const id = retry ?? requestId ?? randomId();
  requireRequestId(id);
  const input = await read();
  const record = transaction(db, (): SendRecord | undefined => {
    const now = nowSeconds();
    db.prepare('DELETE FROM sends WHERE expires_at <= ?').run(now);
    const existing = savedSend(db, row.id, id);
    if (retry !== undefined) {
      if (!existing) return;
      if (existing.digest !== input.digest) {
        throw new Error('Retry room, input type or stdin content changed, or attachments differ');
      }
      return existing;
    }
    if (existing) throw new Error('Request ID already exists. Use --retry with the original input');
    const created = {
      request_id: id, room_id: row.id, digest: input.digest, message_id: randomId(),
      expires_at: now + (ttl ?? DEFAULT_MESSAGE_TTL), wire: null, receipt: null, recipients: null,
    };
    db.prepare('INSERT INTO sends (request_id,room_id,digest,message_id,expires_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, row.id, input.digest, created.message_id, created.expires_at);
    return created;
  });
  if (!record) throw new Error('Retry request ID is missing or expired');
  if (requestId === undefined && retry === undefined) announce?.(id);
  if (record.receipt) return { result: JSON.parse(record.receipt) as Receipt };
  let context = await resolveRoom(db, row, enrollment);
  let wire = record.wire ?? undefined;
  let replacing: string | null = null;
  let accepted;
  for (let attempt = 0; attempt < 8; attempt++) {
    if (wire === undefined || replacing !== null) {
      try {
        wire = await stageWire(db, context, record, input.payload, replacing);
      } catch (error) {
        if (!(error instanceof ClaimedRecipientsChangedError || claimChanged(error) || directoryChanged(error)) || attempt === 7) throw error;
        if (context.directory) context = await resolveRoom(db, row, enrollment);
        continue;
      }
      if (wire === undefined) return {
        result: { status: 'pending', request_id: record.request_id, msg_id: record.message_id }, strict: context.room.strict,
      };
      replacing = null;
    }
    try {
      accepted = await submit(context, record, wire);
      break;
    } catch (error) {
      if (attempt === 7) throw error;
      if (directoryChanged(error)) {
        context = await resolveRoom(db, row, enrollment);
      } else if (claimChanged(error)
        || (error instanceof RelayResponseError && error.status === 400 && error.code === 'stale_envelope_timestamp')) {
        if (context.directory) context = await resolveRoom(db, row, enrollment);
        replacing = wire;
      } else if (error instanceof RelayResponseError && error.status === 409 && error.code === 'message_conflict') {
        // A concurrent retry may have already committed the replacement wire.
        const current = currentSend(db, record);
        if (current.wire === null || current.wire === wire) throw error;
        wire = current.wire;
      } else {
        throw error;
      }
    }
  }
  if (wire === undefined || accepted?.msg_id !== record.message_id || !positiveSequence(accepted.seq)) throw new Error('Invalid relay receipt');
  const acceptedWire = wire;
  const sequence = accepted.seq;
  const receipt = transaction(db, (): Receipt => {
    requireOperational(context);
    const current = savedSend(db, row.id, id);
    if (current?.message_id !== record.message_id || acceptedWire !== current.wire) throw new Error('Saved send changed');
    const envelopes = parseEnvelopes(acceptedWire);
    const receipt: Receipt = {
      request_id: id, msg_id: record.message_id, seq: sequence, status: 'accepted',
      recipients: current.recipients ? JSON.parse(current.recipients) as Recipient[]
        : envelopes.map(({ recipientInstance }) => ({ instance_id: encode(recipientInstance), status: 'queued' })),
    };
    const encoded = JSON.stringify(receipt);
    if (current.receipt !== null && current.receipt !== encoded) throw new Error('Conflicting relay receipt');
    confirmSessions(db, row.id, envelopes, sequence);
    db.prepare('UPDATE sends SET receipt = ? WHERE room_id = ? AND request_id = ?').run(encoded, row.id, id);
    return receipt;
  });
  return { result: receipt };
}

function deliveryStatuses(response: unknown, receipt: Receipt, expiry: number, addressed: string[]): Map<string, DeliveryStatus> {
  try {
    const { seq, msg_id, expires_at, recipients } = fields(response, 'seq', 'msg_id', 'expires_at', 'recipients');
    if (seq !== receipt.seq || msg_id !== receipt.msg_id || expires_at !== expiry
      || !Array.isArray(recipients) || recipients.length !== addressed.length) throw new TypeError();
    return new Map(recipients.map((entry, index) => {
      const { instance_id, status } = fields(entry, 'instance_id', 'status');
      if (instance_id !== addressed[index] || (status !== 'queued' && status !== 'pulled' && status !== 'acknowledged')) {
        throw new TypeError();
      }
      return [instance_id, status];
    }));
  } catch {
    throw new Error('Invalid relay status response');
  }
}

export async function sendStatus(db: DatabaseSync, enrollment: Enrollment, alias: string, id: string, json: boolean): Promise<void> {
  const status = await messageStatus(db, enrollment, alias, id);
  if (json) console.log(JSON.stringify(status));
  else {
    console.log(`${status.msg_id} at sequence ${status.seq}, expires ${new Date(status.expires_at * 1000).toISOString()}`);
    for (const entry of status.recipients) {
      console.log(`${entry.instance_id} ${entry.status}${'reason' in entry ? ` (${entry.reason})` : ''}`);
    }
  }
}

export async function messageStatus(db: DatabaseSync, enrollment: Enrollment, alias: string, id: string) {
  requireRequestId(id);
  pruneSecrets(db, nowSeconds());
  const row = pinnedRoom(db, alias);
  const record = savedSend(db, row.id, id);
  if (!record) throw new Error('Send request ID is missing or expired for this room');
  if (record.expires_at <= nowSeconds()) throw expiredSend();
  if (!record.receipt) throw new Error(`Send has no saved acceptance. Retry with --retry=${id} and the original input`);
  if (!record.wire) throw new Error('Accepted send is missing its saved envelope');
  const receipt = JSON.parse(record.receipt) as Receipt;
  const entries = parseEnvelopes(record.wire);
  const addressed = entries.map(({ recipientInstance }) => encode(recipientInstance));
  const queued = receipt.recipients.filter(({ status }) => status === 'queued');
  if (receipt.status !== 'accepted' || receipt.request_id !== id || receipt.msg_id !== record.message_id || !positiveSequence(receipt.seq)
    || entries[0].exp !== record.expires_at || encode(entries[0].msgId) !== record.message_id || encode(entries[0].room) !== row.id
    || queued.length !== addressed.length || queued.some(({ instance_id }, index) => instance_id !== addressed[index])) {
    throw new Error('Invalid saved send receipt or envelope');
  }
  const context = await resolveRoom(db, row, enrollment);
  const response = await post(context, 'status', { id: record.message_id, digest: wireDigest(record.wire) });
  const current = currentSend(db, record);
  if (current.wire !== record.wire || current.receipt !== record.receipt || current.expires_at !== record.expires_at
    || current.room_id !== row.id) throw new Error('Saved send changed');
  const statuses = deliveryStatuses(response, receipt, record.expires_at, addressed);
  const recipients = receipt.recipients.map((entry) => entry.status === 'skipped' ? entry : {
    instance_id: entry.instance_id, status: statuses.get(entry.instance_id)!,
  });
  const { msg_id, seq } = receipt;
  return { request_id: id, msg_id, seq, expires_at: record.expires_at, recipients };
}
