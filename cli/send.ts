import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { stdin } from 'node:process';
import { encodePlaintext, MAX_SESSION_MESSAGES, MAX_WIRE_BYTES, parseEnvelopes, parseJsonBody, type Payload } from '../src/crypto/pairwise-wire.ts';
import { CLOCK_SKEW } from '../src/crypto/identity.ts';
import { sealSessions, type SendState } from '../src/crypto/pairwise.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { NoEligibleRecipientsError, recipientEligibility } from '../src/directory.ts';
import { decode, encode, fields } from '../src/local.ts';
import { verifyControl } from '../src/session-control.ts';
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

class ClaimedRecipientsChangedError extends Error {}

function claimChanged(error: unknown): boolean {
  return error instanceof RelayResponseError && error.status === 409
    && (error.code === 'recipients_changed' || error.code === 'session_changed');
}

function directoryChanged(error: unknown): boolean {
  return error instanceof RelayUnavailableError && error.cause instanceof RelayResponseError
    && error.cause.status === 409 && error.cause.code === 'directory_changed';
}

async function readInput(type: Payload['type']): Promise<{ payload: Payload; digest: string }> {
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
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(input);
      const payload: Payload = type === 'application/json' ? { type, body: parseJsonBody(text) } : { type, body: text };
      encodePlaintext(payload).fill(0);
      const digest = createHash('sha256').update(`${type}\0`).update(input).digest('hex');
      return { payload, digest };
    } finally {
      input.fill(0);
    }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

function savedSend(db: DatabaseSync, id: string): SendRecord | undefined {
  return db.prepare('SELECT * FROM sends WHERE request_id = ?').get(id) as unknown as SendRecord | undefined;
}

function currentSend(db: DatabaseSync, record: SendRecord): SendRecord {
  const current = savedSend(db, record.request_id);
  if (current?.message_id !== record.message_id || current.expires_at <= nowSeconds()) throw new Error('Send expired');
  return current;
}

async function postSend(context: PreparedRoom, operation: 'claim' | 'send', input: object) {
  try {
    return await post(context, operation, input);
  } catch (error) {
    if (error instanceof RelayResponseError && error.status === 409 && error.code === 'expired_claim') {
      throw new Error('The one-time prekey claim expired. Send again with a new request ID', { cause: error });
    }
    throw error;
  }
}

function outgoing(db: DatabaseSync, room: string) {
  return db.prepare('SELECT recipient_id, state, acknowledged FROM outgoing_sessions WHERE room_id = ? ORDER BY recipient_id')
    .all(room) as unknown as { recipient_id: string; state: string; acknowledged: number }[];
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
      if (room.peers.length === 2) throw skipped[0].error;
      throw new NoEligibleRecipientsError();
    }
    encodePlaintext(payload, eligible.length).fill(0);
    const before = outgoing(db, room.id);
    const sessions = new Map(before.flatMap(({ recipient_id, state, acknowledged }) => {
      const value = JSON.parse(state) as SendState;
      return value.next < MAX_SESSION_MESSAGES && value.openedAt <= now && now - value.openedAt < SESSION_AGE
        && (acknowledged || record.expires_at <= value.prekeyExpiry + SESSION_AGE)
        ? [[recipient_id, { state: value, acknowledged: acknowledged === 1 }] as const] : [];
    }));
    const claimed = await postSend(context, 'claim', {
      id: record.message_id, exp: record.expires_at,
      sessions: eligible.flatMap((index) => {
        const instance = encode(room.peers[index].instanceId);
        const saved = sessions.get(instance);
        return saved ? [{ instance, session_id: saved.state.sessionId, next: saved.state.next }] : [];
      }),
    });
    if (claimed === undefined) return;
    const { targets, unavailable } = claimedTargets(context, eligible, claimed.records, sessions);
    const dispositions = room.peers.flatMap<Recipient>((peer, index) => {
      if (index === own) return [];
      const instance_id = encode(peer.instanceId);
      const reason = skipped.find((entry) => entry.index === index)?.reason ?? (unavailable.has(index) ? 'no_prekey' : undefined);
      return [reason ? { instance_id, status: 'skipped', reason } : { instance_id, status: 'queued' }];
    });
    const seed = decode(context.enrollment.seed, ML_DSA_SEED_BYTES);
    let proposed: Awaited<ReturnType<typeof sealSessions>>;
    try {
      proposed = await sealSessions(room.trust, targets, seed, payload, nowSeconds(), record.expires_at, decode(record.message_id, 16));
    } finally {
      seed.fill(0);
    }
    const acknowledged = new Set(targets.filter((target) => target.acknowledged)
      .map(({ pair }) => encode(pair.recipient.instanceId)));
    const staged = transaction(db, () => {
      requireOperational(context);
      const current = currentSend(db, record);
      if (current.wire !== replacing || current.receipt !== null) return current.wire;
      if (JSON.stringify(outgoing(db, room.id)) !== JSON.stringify(before)) return undefined;
      const save = db.prepare(`INSERT INTO outgoing_sessions VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(room_id, recipient_id) DO UPDATE SET
          state = excluded.state, opened_at = excluded.opened_at, acknowledged = excluded.acknowledged`);
      for (const value of proposed.states) {
        save.run(room.id, value.recipientInstance, JSON.stringify(value), value.openedAt, Number(acknowledged.has(value.recipientInstance)));
      }
      db.prepare('UPDATE sends SET wire = ?, recipients = ? WHERE request_id = ?')
        .run(proposed.wire, JSON.stringify(dispositions), record.request_id);
      return proposed.wire;
    });
    if (staged !== undefined) return staged ?? undefined;
  }
  throw new Error('Send state changed repeatedly. Retry with --retry ' + record.request_id);
}

function claimedTargets(context: PreparedRoom, recipients: number[], value: unknown,
  sessions: ReadonlyMap<string, { state: SendState; acknowledged: boolean }>) {
  if (!Array.isArray(value) || value.length === 0 || value.length >= context.room.peers.length) {
    throw new Error('Invalid claimed prekey recipients');
  }
  const members = context.room.peers.map(({ instanceId }) => encode(instanceId));
  let previous = -1;
  const indices = value.map((claim) => {
    const index = members.indexOf(claim?.instance);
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
  const targets = value.flatMap((claim, position) => {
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
    const saved = sessions.get(members[index]);
    if (!saved || session_id !== saved.state.sessionId) throw new RelayResponseError('claim', 409, 'session_changed');
    const acknowledged = saved.acknowledged || (verifyControl('ack', ack, context.room.keys[index], nowSeconds())
      && ack.room === context.room.id && ack.sender === members[context.own] && ack.recipient === instance
      && ack.session_id === session_id && ack.iat >= saved.state.openedAt - CLOCK_SKEW);
    return [{ pair: pairFor(context, context.own, index, decode(saved.state.record, 4575)), state: saved.state, acknowledged }];
  });
  if (targets.length === 0) throw new Error('Invalid claimed prekey recipients');
  return { targets, unavailable };
}

async function submit(context: PreparedRoom, record: SendRecord, wire: string) {
  const { room, own } = context;
  const { eligible } = await recipientEligibility(room, own, nowSeconds());
  const instances = new Set(eligible.map((index) => encode(room.peers[index].instanceId)));
  const addressed = parseEnvelopes(wire);
  if (addressed.every(({ recipientInstance }) => instances.has(encode(recipientInstance)))) {
    return postSend(context, 'send', { wire });
  }
  // Recover an earlier acceptance without uploading a wrap for a now-ineligible recipient.
  const digest = createHash('sha256').update(wire).digest('base64url');
  const previous = await postSend(context, 'send', { id: record.message_id, digest });
  if (previous && Object.keys(previous).length === 0) throw new RelayResponseError('send', 409, 'recipients_changed');
  return previous;
}

function writePending(record: SendRecord, json: boolean): false {
  console.error(`Waiting for a one-time prekey. Retry with --retry ${record.request_id}`);
  if (json) console.log(JSON.stringify({ status: 'pending', request_id: record.request_id, msg_id: record.message_id }));
  return false;
}

function writeReceipt(receipt: Receipt, json: boolean): void {
  console.log(json ? JSON.stringify(receipt) : `Accepted ${receipt.msg_id} at sequence ${receipt.seq}`);
}

export async function sendMessage(db: DatabaseSync, enrollment: Enrollment, alias: string, requestId: string | undefined,
  retry: string | undefined, json: boolean, type: Payload['type'] = 'text/plain'): Promise<boolean> {
  pruneSecrets(db, nowSeconds());
  const row = db.prepare('SELECT * FROM rooms WHERE alias = ?').get(alias) as unknown as PinnedRoom | undefined;
  if (!row) throw new Error('No room is pinned under that alias');
  const id = retry ?? requestId ?? randomId();
  if (id.length > 128 || !/^[A-Za-z0-9._-]+$/.test(id)) throw new Error('Invalid request ID');
  const input = await readInput(type);
  const record = transaction(db, (): SendRecord | undefined => {
    const now = nowSeconds();
    db.prepare('DELETE FROM sends WHERE expires_at <= ?').run(now);
    const existing = savedSend(db, id);
    if (retry !== undefined) {
      if (!existing) return;
      if (existing.room_id !== row.id || existing.digest !== input.digest) throw new Error('Retry room, input type or stdin content changed');
      return existing;
    }
    if (existing) throw new Error('Request ID already exists. Use --retry with the original input');
    const created = {
      request_id: id, room_id: row.id, digest: input.digest, message_id: randomId(),
      expires_at: now + 1800, wire: null, receipt: null, recipients: null,
    };
    db.prepare('INSERT INTO sends (request_id,room_id,digest,message_id,expires_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, row.id, input.digest, created.message_id, created.expires_at);
    return created;
  });
  if (!record) throw new Error('Retry request ID is missing or expired');
  if (requestId === undefined && retry === undefined) console.error(`Request ID ${id}`);
  if (record.receipt) {
    writeReceipt(JSON.parse(record.receipt) as Receipt, json);
    return true;
  }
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
      if (wire === undefined) return writePending(record, json);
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
    const current = savedSend(db, id);
    if (current?.message_id !== record.message_id || acceptedWire !== current.wire) throw new Error('Saved send changed');
    const receipt: Receipt = {
      request_id: id, msg_id: record.message_id, seq: sequence, status: 'accepted',
      recipients: current.recipients ? JSON.parse(current.recipients) as Recipient[]
        : parseEnvelopes(acceptedWire).map(({ recipientInstance }) => ({ instance_id: encode(recipientInstance), status: 'queued' })),
    };
    const encoded = JSON.stringify(receipt);
    if (current.receipt !== null && current.receipt !== encoded) throw new Error('Conflicting relay receipt');
    db.prepare('UPDATE sends SET receipt = ? WHERE request_id = ?').run(encoded, id);
    return receipt;
  });
  writeReceipt(receipt, json);
  return true;
}
