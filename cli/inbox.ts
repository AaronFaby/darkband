import type { DatabaseSync } from 'node:sqlite';
import { stdout } from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { envelopeSignatureInput, parseEnvelope } from '../src/crypto/pairwise-wire.ts';
import { EnvelopeError, FutureEnvelopeError, PayloadError, Receiver } from '../src/crypto/pairwise.ts';
import { verify } from '../src/crypto/mldsa.ts';
import { verifyPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { decode, encode } from '../src/local.ts';
import { nowSeconds, type Enrollment, type PinnedRoom } from './provision.ts';
import { expectOK, pairFor, positiveSequence, post, refill, RelayUnavailableError, requireFresh, resolveRoom, type Prekey, type PreparedRoom } from './relay.ts';
import { lockInbox, transaction } from './state.ts';

type Delivery = { seq: number; wire: string } | { seq: number; expired: true };
type PendingOutput = { seq: number; line: string };
type Consumed = { keyId: string; senderId: string; messageId: string; expiresAt: number };

async function pull(context: PreparedRoom, after: number): Promise<Delivery | undefined> {
  const next = await post(context, 'pull', { after });
  if (next && Object.keys(next).length === 0) return undefined;
  if (!next || Object.keys(next).length !== 2 || !positiveSequence(next.seq) || next.seq <= after) {
    throw new Error('Invalid relay delivery sequence');
  }
  if (next.expired === true && next.wire === undefined) return { seq: next.seq, expired: true };
  if (typeof next.wire !== 'string' || next.expired !== undefined) throw new Error('Invalid relay delivery');
  return { seq: next.seq, wire: next.wire };
}

function currentCursor(db: DatabaseSync, roomId: string): number {
  const room = db.prepare('SELECT cursor FROM rooms WHERE id = ?').get(roomId);
  if (typeof room?.cursor !== 'number') throw new Error('Pinned room has no cursor');
  return room.cursor;
}

function advance(db: DatabaseSync, roomId: string, after: number, seq: number): void {
  const changed = db.prepare('UPDATE rooms SET cursor = ? WHERE id = ? AND cursor = ?').run(seq, roomId, after);
  if (changed.changes !== 1) throw new Error('Inbox cursor changed');
}

async function flush(db: DatabaseSync, context: PreparedRoom, replayAck: boolean): Promise<void> {
  const roomId = context.room.id;
  const pending = db.prepare('SELECT seq, line FROM pending_output WHERE room_id = ?').get(roomId) as unknown as PendingOutput | undefined;
  const cursor = currentCursor(db, roomId);
  if (pending) {
    if (pending.seq <= cursor) throw new Error('Pending output is behind the inbox cursor');
    requireFresh(context.room);
    await new Promise<void>((resolve, reject) => {
      stdout.write(pending.line + '\n', (error) => error ? reject(error) : resolve());
    });
    transaction(db, () => {
      advance(db, roomId, cursor, pending.seq);
      db.prepare('DELETE FROM pending_output WHERE room_id = ?').run(roomId);
    });
  }
  const ack = pending?.seq ?? cursor;
  if ((pending || replayAck) && ack > 0) await expectOK(context, 'ack', { seq: ack });
}

function consume(db: DatabaseSync, roomId: string, key: Consumed): void {
  db.prepare('DELETE FROM seen WHERE expires_at <= ?').run(nowSeconds());
  const removed = db.prepare('DELETE FROM prekeys WHERE room_id = ? AND key_id = ?').run(roomId, key.keyId);
  if (removed.changes !== 1) throw new Error('Inbox prekey changed');
  db.prepare('INSERT INTO seen VALUES (?, ?, ?, ?)').run(roomId, key.senderId, key.messageId, key.expiresAt);
}

async function skipConfirmed(db: DatabaseSync, context: PreparedRoom, after: number, delivery: { seq: number; wire: string },
  consumed?: Consumed, silent = false): Promise<void> {
  const confirmed = await pull(context, after);
  if (confirmed?.seq !== delivery.seq || !('wire' in confirmed) || confirmed.wire !== delivery.wire) {
    throw new Error('Unable to confirm the rejected relay sequence');
  }
  const roomId = context.room.id;
  requireFresh(context.room);
  transaction(db, () => {
    if (consumed) consume(db, roomId, consumed);
    advance(db, roomId, after, delivery.seq);
  });
  if (!silent) console.error('Skipped invalid message at sequence ' + delivery.seq);
  await expectOK(context, 'ack', { seq: delivery.seq });
}

function stage(db: DatabaseSync, roomId: string, after: number, next: PendingOutput, key?: Consumed): void {
  transaction(db, () => {
    if (currentCursor(db, roomId) !== after) throw new Error('Inbox cursor changed');
    if (key) consume(db, roomId, key);
    db.prepare('INSERT INTO pending_output VALUES (?, ?, ?)').run(roomId, next.seq, next.line);
  });
}

async function recordDelivery(db: DatabaseSync, context: PreparedRoom, after: number, delivery: Delivery): Promise<void> {
  const { room } = context;
  if ('expired' in delivery) {
    requireFresh(room);
    const line = JSON.stringify({ record_type: 'expired_gap', room_id: room.id, from_seq: delivery.seq, to_seq: delivery.seq });
    stage(db, room.id, after, { seq: delivery.seq, line });
    return;
  }
  const now = nowSeconds();
  const peers = await Promise.all(room.peers.map((peer) => room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now)));
  let parsed: ReturnType<typeof parseEnvelope>;
  try {
    parsed = parseEnvelope(delivery.wire);
  } catch (error) {
    if (!(error instanceof SyntaxError || error instanceof TypeError || error instanceof RangeError)) throw error;
    await skipConfirmed(db, context, after, delivery);
    return;
  }
  const senderIndex = room.peers.findIndex((peer) => encode(peer.instanceId) === encode(parsed.senderInstance)
    && encode(peer.agentId) === encode(parsed.senderAgent));
  if (senderIndex < 0 || encode(parsed.room) !== room.id || parsed.epoch !== 1 || parsed.n !== 0 || parsed.ts !== parsed.openedAt
    || encode(parsed.senderCertHash) !== encode(peers[senderIndex].certHash)
    || !verify('asm/v1/envelope', envelopeSignatureInput(parsed.headerBytes, parsed.ciphertext), parsed.signature,
      peers[senderIndex].publicKey)) {
    await skipConfirmed(db, context, after, delivery);
    return;
  }

  if (encode(parsed.recipientInstance) !== context.enrollment.proof.grant.instanceId) {
    await skipConfirmed(db, context, after, delivery, undefined, true);
    return;
  }
  const senderId = encode(parsed.senderInstance);
  const keyId = encode(parsed.prekeyId);
  const messageId = encode(parsed.msgId);
  const seen = db.prepare('SELECT 1 FROM seen WHERE room_id = ? AND sender_id = ? AND message_id = ?')
    .get(room.id, senderId, messageId);
  if (seen || senderIndex !== 1 - context.own) {
    await skipConfirmed(db, context, after, delivery);
    return;
  }
  const prekey = db.prepare('SELECT key_id,record,seed FROM prekeys WHERE room_id = ? AND key_id = ?')
    .get(room.id, keyId) as unknown as Prekey | undefined;
  if (!prekey) {
    await skipConfirmed(db, context, after, delivery);
    return;
  }
  const key = { keyId, senderId, messageId, expiresAt: parsed.exp };
  let receiver: Receiver;
  try {
    const record = decode(prekey.record, 4575);
    const validFrom = Number(new DataView(record.buffer).getBigUint64(2));
    const verified = await verifyPrekey(record, room.keys[context.own], validFrom);
    const local = generateKeyPair(XWING_SUITE, prekey.seed);
    local.secretKey.fill(0);
    if (encode(verified.keyId) !== keyId || encode(verified.publicKey) !== encode(local.publicKey)) {
      throw new Error('Stored prekey does not match its signed record');
    }
    receiver = new Receiver(room.trust, pairFor(context, senderIndex, record), prekey.seed);
  } finally {
    prekey.seed.fill(0);
  }
  let body: string;
  try {
    body = await receiver.open(delivery.wire, now);
  } catch (error) {
    if (!(error instanceof EnvelopeError)) throw error;
    await skipConfirmed(db, context, after, delivery, error instanceof PayloadError ? key : undefined);
    return;
  }
  requireFresh(room);
  const certified = peers[senderIndex];
  const line = JSON.stringify({
    record_type: 'message', room_id: room.id, seq: delivery.seq, msg_id: messageId,
    sender_agent: encode(parsed.senderAgent), sender_instance: senderId,
    sender_kind: certified.kind, co_hosted: certified.coHosted, type: 'text/plain', body,
  });
  stage(db, room.id, after, { seq: delivery.seq, line }, key);
}

export async function inbox(db: DatabaseSync, workspace: string, enrollment: Enrollment, follow: boolean): Promise<void> {
  const lock = lockInbox(workspace);
  try {
    const listRooms = db.prepare('SELECT * FROM rooms ORDER BY id');
    const resumed = new Set<string>();
    for (;;) {
      const rooms = listRooms.all() as unknown as PinnedRoom[];
      if (!follow && rooms.length === 0) throw new Error('Accept a room before reading the inbox');
      for (const room of rooms) {
        try {
          const context = await resolveRoom(room, enrollment);
          await flush(db, context, !resumed.has(room.id));
          resumed.add(room.id);
          for (;;) {
            const after = currentCursor(db, room.id);
            const next = await pull(context, after);
            if (next === undefined) break;
            await recordDelivery(db, context, after, next);
            if (currentCursor(db, room.id) === after) await flush(db, context, false);
          }
          await refill(db, context);
        } catch (error) {
          if (!follow || !(error instanceof RelayUnavailableError || error instanceof FutureEnvelopeError)) throw error;
          if (error instanceof RelayUnavailableError) resumed.delete(room.id);
        }
      }
      if (!follow) break;
      await sleep(1000);
    }
  } finally {
    lock.close();
  }
}
