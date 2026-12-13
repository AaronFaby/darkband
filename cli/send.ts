import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { stdin } from 'node:process';
import { encodePlaintext, MAX_WIRE_BYTES, parseEnvelopes, parseJsonBody, type Payload } from '../src/crypto/pairwise-wire.ts';
import { sealRoom, Sender } from '../src/crypto/pairwise.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { NoEligibleRecipientsError, recipientEligibility } from '../src/directory.ts';
import { decode, encode, fields } from '../src/local.ts';
import { nowSeconds, randomId, type Enrollment, type PinnedRoom } from './provision.ts';
import { pairFor, positiveSequence, post, RelayResponseError, RelayUnavailableError, requireOperational, resolveRoom,
  type PreparedRoom } from './relay.ts';
import { transaction } from './state.ts';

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
  | { instance_id: string; status: 'skipped'; reason: 'revoked' | 'expired' };
type Receipt = { request_id: string; msg_id: string; seq: number; status: 'accepted';
  recipients: Recipient[] };

class ClaimedRecipientsChangedError extends Error {}

function recipientsChanged(error: unknown): boolean {
  return error instanceof RelayResponseError && error.status === 409 && error.code === 'recipients_changed';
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

async function stageWire(db: DatabaseSync, context: PreparedRoom, record: SendRecord, payload: Payload,
  replacing: string | null): Promise<string | undefined> {
  const saved = currentSend(db, record);
  if (saved.wire !== replacing || saved.receipt !== null) return saved.wire ?? undefined;
  const { room, own } = context;
  const { eligible, skipped } = await recipientEligibility(room, own, nowSeconds());
  const paired = room.peers.length === 2;
  if (!eligible.length) {
    if (paired) throw skipped[0].error;
    throw new NoEligibleRecipientsError();
  }
  encodePlaintext(payload, eligible.length).fill(0);
  const response = await postSend(context, 'claim', { id: record.message_id });
  if (response === undefined) return;
  const claimed = paired ? [{ instance: encode(room.peers[eligible[0]].instanceId), record: response.record }] : response.records;
  const pairs = claimedPairs(context, eligible, claimed);
  const dispositions = room.peers.flatMap<Recipient>((peer, index) => {
    if (index === own) return [];
    const instance_id = encode(peer.instanceId);
    const omitted = skipped.find((entry) => entry.index === index);
    return [omitted ? { instance_id, status: 'skipped', reason: omitted.reason } : { instance_id, status: 'queued' }];
  });
  const seed = decode(context.enrollment.seed, ML_DSA_SEED_BYTES);
  let proposed: string;
  try {
    const messageId = decode(record.message_id, 16);
    const now = nowSeconds();
    proposed = paired ? await new Sender(context.room.trust, pairs[0], seed).seal(payload, now, record.expires_at, messageId)
      : await sealRoom(context.room.trust, pairs, seed, payload, now, record.expires_at, messageId);
  } finally {
    seed.fill(0);
  }
  return transaction(db, () => {
    requireOperational(context);
    const current = currentSend(db, record);
    if (current.wire !== replacing || current.receipt !== null) return current.wire ?? undefined;
    db.prepare('UPDATE sends SET wire = ?, recipients = ? WHERE request_id = ?')
      .run(proposed, JSON.stringify(dispositions), record.request_id);
    return proposed;
  });
}

function claimedPairs(context: PreparedRoom, recipients: number[], value: unknown) {
  if (!Array.isArray(value) || value.length === 0 || value.length >= context.room.peers.length) {
    throw new Error('Invalid claimed prekey recipients');
  }
  const members = context.room.peers.map(({ instanceId }) => encode(instanceId));
  let previous = -1;
  const claims = value.map((claim) => {
    const { instance, record } = fields(claim, 'instance', 'record');
    const index = members.indexOf(typeof instance === 'string' ? instance : '');
    if (index <= previous || index === context.own || typeof record !== 'string') {
      throw new Error('Invalid claimed prekey recipient');
    }
    previous = index;
    return { index, record: decode(record, 4575) };
  });
  if (claims.length !== recipients.length || claims.some(({ index }, position) => index !== recipients[position])) {
    throw new ClaimedRecipientsChangedError('Invalid claimed prekey recipients');
  }
  return claims.map(({ index, record }) => pairFor(context, context.own, index, record));
}

async function submit(context: PreparedRoom, record: SendRecord, wire: string) {
  const { room, own } = context;
  const { eligible } = await recipientEligibility(room, own, nowSeconds());
  const instances = new Set(eligible.map((index) => encode(room.peers[index].instanceId)));
  const addressed = parseEnvelopes(wire);
  if (addressed.length === instances.size && addressed.every(({ recipientInstance }) => instances.has(encode(recipientInstance)))) {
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
  let wire = record.wire ?? await stageWire(db, context, record, input.payload, null).catch(async (error: unknown) => {
    if (!context.directory || !(error instanceof ClaimedRecipientsChangedError
      || recipientsChanged(error) || directoryChanged(error))) throw error;
    context = await resolveRoom(db, row, enrollment);
    return stageWire(db, context, record, input.payload, null);
  });
  if (wire === undefined) return writePending(record, json);
  let accepted;
  try {
    const initialWire = wire;
    accepted = await submit(context, record, initialWire).catch(async (error: unknown) => {
      if (!directoryChanged(error)) throw error;
      context = await resolveRoom(db, row, enrollment);
      return submit(context, record, initialWire);
    });
  } catch (error) {
    if (!(error instanceof RelayResponseError)) throw error;
    if ((error.status === 400 && error.code === 'stale_envelope_timestamp') || recipientsChanged(error)) {
      if (context.directory) context = await resolveRoom(db, row, enrollment);
      wire = await stageWire(db, context, record, input.payload, wire);
    } else if (error.status === 409 && error.code === 'message_conflict') {
      // A concurrent retry may have already committed the replacement wire.
      const current = currentSend(db, record);
      if (current.wire === null || current.wire === wire) throw error;
      wire = current.wire;
    } else {
      throw error;
    }
    if (wire === undefined) return writePending(record, json);
    accepted = await submit(context, record, wire);
  }
  if (accepted?.msg_id !== record.message_id || !positiveSequence(accepted.seq)) throw new Error('Invalid relay receipt');
  const sequence = accepted.seq;
  const receipt = transaction(db, (): Receipt => {
    requireOperational(context);
    const current = savedSend(db, id);
    if (current?.message_id !== record.message_id || wire !== current.wire) throw new Error('Saved send changed');
    const receipt: Receipt = {
      request_id: id, msg_id: record.message_id, seq: sequence, status: 'accepted',
      recipients: current.recipients ? JSON.parse(current.recipients) as Recipient[]
        : parseEnvelopes(wire).map(({ recipientInstance }) => ({ instance_id: encode(recipientInstance), status: 'queued' })),
    };
    const encoded = JSON.stringify(receipt);
    if (current.receipt !== null && current.receipt !== encoded) throw new Error('Conflicting relay receipt');
    db.prepare('UPDATE sends SET receipt = ? WHERE request_id = ?').run(encoded, id);
    return receipt;
  });
  writeReceipt(receipt, json);
  return true;
}
