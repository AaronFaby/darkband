import type { DatabaseSync } from 'node:sqlite';
import { stdout } from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { envelopeSignatureInput, parseEnvelopes, type Payload } from '../src/crypto/pairwise-wire.ts';
import { EnvelopeError, FutureEnvelopeError, PayloadError, Receiver } from '../src/crypto/pairwise.ts';
import { certificateMetadata, CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../src/crypto/identity.ts';
import { verify } from '../src/crypto/mldsa.ts';
import { verifyPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { deliveryRoom } from '../src/directory.ts';
import { decode, encode } from '../src/local.ts';
import { nowSeconds, type Enrollment, type PinnedRoom } from './provision.ts';
import { expectOK, pairFor, positiveSequence, post, refill, RelayUnavailableError, requireOperational, resolveRoom,
  subscribeRoom, type Prekey, type PreparedRoom, type RoomEvents } from './relay.ts';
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

async function refreshRoom(db: DatabaseSync, row: PinnedRoom, context: PreparedRoom): Promise<PreparedRoom | undefined> {
  const refreshed = await resolveRoom(db, row, context.enrollment);
  if (refreshed.directory?.body !== context.directory?.body) return refreshed;
}

async function flush(db: DatabaseSync, context: PreparedRoom, row: PinnedRoom, replayAck: boolean): Promise<PreparedRoom> {
  requireOperational(context);
  const roomId = context.room.id;
  let pending = db.prepare('SELECT seq, line FROM pending_output WHERE room_id = ?').get(roomId) as unknown as PendingOutput | undefined;
  const cursor = currentCursor(db, roomId);
  if (pending && context.directory) {
    const record = JSON.parse(pending.line) as { record_type: string; sender_instance?: string };
    if (record.record_type === 'message') {
      for (let canRefresh = true; ; canRefresh = false) {
        const sender = context.room.peers.find((peer, index) =>
          index !== context.own && record.sender_instance === encode(peer.instanceId));
        if (!sender) throw new Error('Pending sender does not match the hosted room');
        const now = nowSeconds();
        requireOperational(context);
        try {
          const { expiresAt } = certificateMetadata(sender.chain.instance);
          // Check revocation even when the cached certificate has already expired.
          await context.room.trust.verifyHistorical(sender.chain, sender.agentId, sender.instanceId, now, Math.min(now, expiresAt - 1));
          if (now >= expiresAt) throw new CertificateValidityError();
        } catch (error) {
          if (error instanceof CertificateValidityError) {
            const refreshed = canRefresh ? await refreshRoom(db, row, context) : undefined;
            if (!refreshed) throw new RelayUnavailableError(error);
            context = refreshed;
            continue;
          }
          if (!(error instanceof RevokedCertificateError)) throw error;
          transaction(db, () => {
            requireOperational(context);
            db.prepare('DELETE FROM pending_output WHERE room_id = ? AND seq = ?').run(roomId, pending!.seq);
          });
          pending = undefined;
        }
        break;
      }
    }
  }
  if (pending) {
    if (pending.seq <= cursor) throw new Error('Pending output is behind the inbox cursor');
    requireOperational(context);
    await new Promise<void>((resolve, reject) => {
      stdout.write(pending.line + '\n', (error) => error ? reject(error) : resolve());
    });
    transaction(db, () => {
      requireOperational(context);
      advance(db, roomId, cursor, pending.seq);
      db.prepare('DELETE FROM pending_output WHERE room_id = ?').run(roomId);
    });
  }
  const ack = pending?.seq ?? cursor;
  if ((pending || replayAck) && ack > 0) await expectOK(context, 'ack', { seq: ack });
  return context;
}

function consume(db: DatabaseSync, roomId: string, key: Consumed): void {
  db.prepare('DELETE FROM seen WHERE expires_at <= ?').run(nowSeconds());
  const removed = db.prepare('DELETE FROM prekeys WHERE room_id = ? AND key_id = ?').run(roomId, key.keyId);
  if (removed.changes !== 1) throw new Error('Inbox prekey changed');
  db.prepare('INSERT INTO seen VALUES (?, ?, ?, ?)').run(roomId, key.senderId, key.messageId, key.expiresAt);
}

async function skipConfirmed(db: DatabaseSync, context: PreparedRoom, after: number, delivery: { seq: number; wire: string },
  consumed?: Consumed, diagnostic: 'invalid' | 'unaddressed' | 'silent' = 'invalid'): Promise<void> {
  const confirmed = await pull(context, after);
  if (confirmed?.seq !== delivery.seq || !('wire' in confirmed) || confirmed.wire !== delivery.wire) {
    throw new Error('Unable to confirm the rejected relay sequence');
  }
  const roomId = context.room.id;
  transaction(db, () => {
    requireOperational(context);
    if (consumed) consume(db, roomId, consumed);
    advance(db, roomId, after, delivery.seq);
  });
  if (diagnostic === 'invalid') console.error('Skipped invalid message at sequence ' + delivery.seq);
  if (diagnostic === 'unaddressed') console.error('Relay delivered an unaddressed message at sequence ' + delivery.seq);
  await expectOK(context, 'ack', { seq: delivery.seq });
}

function stage(db: DatabaseSync, context: PreparedRoom, after: number, next: PendingOutput, key?: Consumed): void {
  const roomId = context.room.id;
  transaction(db, () => {
    requireOperational(context);
    if (currentCursor(db, roomId) !== after) throw new Error('Inbox cursor changed');
    if (key) consume(db, roomId, key);
    db.prepare('INSERT INTO pending_output VALUES (?, ?, ?)').run(roomId, next.seq, next.line);
  });
}

async function recordDelivery(db: DatabaseSync, context: PreparedRoom, after: number, delivery: Delivery, row: PinnedRoom): Promise<PreparedRoom | undefined> {
  const { room } = context;
  if ('expired' in delivery) {
    const line = JSON.stringify({ record_type: 'expired_gap', room_id: room.id, from_seq: delivery.seq, to_seq: delivery.seq });
    stage(db, context, after, { seq: delivery.seq, line });
    return;
  }
  const now = nowSeconds();
  const peers = context.directory ? undefined
    : await Promise.all(room.peers.map((peer) => room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now)));
  let envelopes: ReturnType<typeof parseEnvelopes>;
  try {
    envelopes = parseEnvelopes(delivery.wire);
  } catch (error) {
    if (!(error instanceof SyntaxError || error instanceof TypeError || error instanceof RangeError)) throw error;
    await skipConfirmed(db, context, after, delivery);
    return;
  }
  const [header] = envelopes;
  const senderIndex = room.peers.findIndex((peer) => encode(peer.instanceId) === encode(header.senderInstance)
    && encode(peer.agentId) === encode(header.senderAgent));
  if (senderIndex < 0 || encode(header.room) !== room.id || header.epoch !== 1 || header.n !== 0 || header.ts !== header.openedAt
    || (peers && encode(header.senderCertHash) !== encode(peers[senderIndex].certHash))
    || !verify('asm/v1/envelope', envelopeSignatureInput(header.headerBytes, header.ciphertext), header.signature,
      room.keys[senderIndex])) {
    await skipConfirmed(db, context, after, delivery);
    return;
  }

  const parsed = envelopes.find(({ recipientInstance }) => encode(recipientInstance) === context.enrollment.proof.grant.instanceId);
  if (!parsed) {
    await skipConfirmed(db, context, after, delivery, undefined, senderIndex === context.own ? 'silent' : 'unaddressed');
    return;
  }
  const senderId = encode(parsed.senderInstance);
  const keyId = encode(parsed.prekeyId);
  const messageId = encode(parsed.msgId);
  const seen = db.prepare('SELECT 1 FROM seen WHERE room_id = ? AND sender_id = ? AND message_id = ?')
    .get(room.id, senderId, messageId);
  if (seen || senderIndex === context.own) {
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
    let verifiedRoom = room;
    if (context.directory) {
      try {
        verifiedRoom = await deliveryRoom(context.directory, room, delivery.wire, now, context.own);
      } catch (error) {
        if (!(error instanceof EnvelopeError || error instanceof CertificateValidityError)) throw error;
        requireOperational(context);
        const refreshed = await refreshRoom(db, row, context);
        if (refreshed) return refreshed;
        if (error instanceof CertificateValidityError) throw new RelayUnavailableError(error);
        await skipConfirmed(db, context, after, delivery);
        return;
      }
    }
    const record = decode(prekey.record, 4575);
    const validFrom = Number(new DataView(record.buffer).getBigUint64(2));
    const verified = await verifyPrekey(record, room.keys[context.own], validFrom);
    const local = generateKeyPair(XWING_SUITE, prekey.seed);
    local.secretKey.fill(0);
    if (encode(verified.keyId) !== keyId || encode(verified.publicKey) !== encode(local.publicKey)) {
      throw new Error('Stored prekey does not match its signed record');
    }
    receiver = new Receiver(room.trust, pairFor({ ...context, room: verifiedRoom }, senderIndex, context.own, record), prekey.seed);
  } finally {
    prekey.seed.fill(0);
  }
  let payload: Payload;
  try {
    payload = await receiver.openPayload(delivery.wire, now);
  } catch (error) {
    if (!(error instanceof EnvelopeError)) throw error;
    await skipConfirmed(db, context, after, delivery, error instanceof PayloadError ? key : undefined);
    return;
  }
  const sender = room.peers[senderIndex];
  const certified = peers?.[senderIndex] ?? await room.trust.verify(sender.chain, sender.agentId, sender.instanceId, now);
  const line = JSON.stringify({
    record_type: 'message', room_id: room.id, seq: delivery.seq, msg_id: messageId,
    sender_agent: encode(parsed.senderAgent), sender_instance: senderId,
    sender_kind: certified.kind, co_hosted: certified.coHosted, type: payload.type, body: payload.body,
  });
  stage(db, context, after, { seq: delivery.seq, line }, key);
}

export async function inbox(db: DatabaseSync, workspace: string, enrollment: Enrollment, follow: boolean): Promise<void> {
  const lock = lockInbox(workspace);
  let events: RoomEvents | undefined;
  try {
    const listRooms = db.prepare('SELECT * FROM rooms ORDER BY id');
    const resumed = new Set<string>();
    const lastRefill = new Map<string, number>();
    for (;;) {
      const rooms = listRooms.all() as unknown as PinnedRoom[];
      let recheckAt = 0;
      if (!follow && rooms.length === 0) throw new Error('Accept a room before reading the inbox');
      for (const room of rooms) {
        try {
          let context = await resolveRoom(db, room, enrollment);
          // Subscribe before pulling so an arrival between the last pull and waiting leaves a wake.
          if (follow && context.directory && !events) events = await subscribeRoom(context);
          context = await flush(db, context, room, !resumed.has(room.id));
          resumed.add(room.id);
          let handled = false;
          for (;;) {
            if (context.directory && nowSeconds() - context.refreshedAt >= 3600) context = await resolveRoom(db, room, enrollment);
            const after = currentCursor(db, room.id);
            const next = await pull(context, after);
            if (next === undefined) break;
            const refreshed = await recordDelivery(db, context, after, next, room);
            if (refreshed) {
              context = refreshed;
              if (await recordDelivery(db, context, after, next, room)) {
                throw new RelayUnavailableError(new Error('Directory updated during delivery. Retry with current trust'));
              }
            }
            if (currentCursor(db, room.id) === after) context = await flush(db, context, room, false);
            handled = true;
          }
          if (!context.directory || !follow || handled || nowSeconds() - (lastRefill.get(room.id) ?? 0) >= 60) {
            await refill(db, context);
            lastRefill.set(room.id, nowSeconds());
          }
          if (events?.connected) {
            const { expiresAt } = certificateMetadata(context.room.peers[context.own].chain.instance);
            recheckAt = Math.min(expiresAt, context.room.cutoff, context.refreshedAt + 3600);
          }
        } catch (error) {
          const retry = error instanceof RelayUnavailableError || (enrollment.hosted && error instanceof RevocationListFreshnessError);
          if (!follow || !(retry || error instanceof FutureEnvelopeError)) throw error;
          events?.close();
          events = undefined;
          if (retry) resumed.delete(room.id);
        }
      }
      if (!follow) break;
      if (events?.connected && recheckAt > 0) {
        await events.wait(Math.max(0, recheckAt - nowSeconds()) * 1000);
        if (events.connected) continue;
      }
      events?.close();
      events = undefined;
      await sleep(enrollment.hosted ? 5000 : 1000);
    }
  } finally {
    events?.close();
    lock.close();
  }
}
