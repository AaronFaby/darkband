import { conversationFields } from './conversation.ts';
import { createHash } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { stdout } from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { FutureEnvelopeError, Receiver, type ReceiveState } from '../src/crypto/pairwise.ts';
import { certificateMetadata, CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../src/crypto/identity.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { verifyPrekey, type PrekeyKind } from '../src/crypto/prekey.ts';
import { recipientEligibility } from '../src/directory.ts';
import { decode, encode } from '../src/local.ts';
import { mentionFields } from '../src/mentions.ts';
import { PRESENCE_SECONDS, type Availability } from '../src/presence.ts';
import { memberSince } from '../src/membership.ts';
import { discardSessionAck, expiredGap, needsSessionAck, openDelivery, receiveFiles, prepareDelivery, readDelivery, sameDelivery,
  sessionAckSenders, verifyPendingSender, type Delivery, type WireDelivery } from '../src/room-inbox.ts';
import { makeControl, type SessionControl } from '../src/session-control.ts';
import { remember } from './history.ts';
import { nowSeconds, type Enrollment, type PinnedRoom } from './provision.ts';
import { expectOK, pairFor, transferProgress, post, ProjectUnavailableError, refill, refillFallback, RelayResponseError, RelayUnavailableError,
  requireOperational, resolveRoom, subscribeRoom, type Prekey, type PreparedRoom, type RoomCache, type RoomEvents } from './relay.ts';
import { lockInbox, pruneSecrets, SESSION_AGE, transaction } from './state.ts';

type PendingOutput = { seq: number; line: string };
export type StagedReceipt = { seq: number; digest: string; joined?: number };
export type InboxPollState = { cursor?: number; joined?: number; refilledAt?: number };
type RefreshRoom = (context: PreparedRoom) => Promise<PreparedRoom | undefined>;
type Consumed = {
  state: ReceiveState; prekey?: { id: string; kind: PrekeyKind }; senderId: string; messageId: string;
  expiresAt: number; ack?: SessionControl;
};

async function pull(context: PreparedRoom, after: number): Promise<Delivery | undefined> {
  try {
    return readDelivery(await post(context, 'pull', { after }), after);
  } catch (error) {
    if (!(error instanceof RelayResponseError) || error.code !== 'attachment_upgrade_required') throw error;
    return readDelivery(await post(context, 'pull', { after, files: true }), after);
  }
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

function joinedAt(context: PreparedRoom): number | undefined {
  return memberSince(context.room, context.own);
}

async function refreshAfterRejoin(db: DatabaseSync, context: PreparedRoom, refresh: RefreshRoom): Promise<PreparedRoom | undefined> {
  if (!context.room.membership) return;
  const refreshed = await refresh(context);
  if (refreshed && joinedAt(refreshed) !== joinedAt(context) && currentCursor(db, context.room.id) === 0) return refreshed;
}

async function acknowledge(db: DatabaseSync, context: PreparedRoom, seq: number, refresh: RefreshRoom): Promise<PreparedRoom | undefined> {
  try {
    await expectOK(context, 'ack', { seq });
  } catch (error) {
    if (error instanceof RelayResponseError && error.status === 404 && error.code === 'unknown_delivery') {
      const refreshed = await refreshAfterRejoin(db, context, refresh);
      if (refreshed) return refreshed;
    }
    throw error;
  }
}

async function verifiedPending(db: DatabaseSync, context: PreparedRoom, refresh: RefreshRoom) {
  requireOperational(context);
  const roomId = context.room.id;
  const readPending = () => db.prepare('SELECT seq, line FROM pending_output WHERE room_id = ?')
    .get(roomId) as unknown as PendingOutput | undefined;
  let pending = readPending();
  let cursor = currentCursor(db, roomId);
  for (let canRefresh = true; pending && context.directory; canRefresh = false) {
    const record = JSON.parse(pending.line) as { record_type: string; sender_instance?: string };
    if (record.record_type !== 'message') break;
    const now = nowSeconds();
    requireOperational(context);
    try {
      await verifyPendingSender(context.room, context.own, record.sender_instance, now);
    } catch (error) {
      if (error instanceof CertificateValidityError) {
        const refreshed = canRefresh ? await refresh(context) : undefined;
        if (!refreshed) throw new RelayUnavailableError(error);
        context = refreshed;
        pending = readPending();
        cursor = currentCursor(db, roomId);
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
  if (pending && pending.seq <= cursor) throw new Error('Pending output is behind the inbox cursor');
  return { context, pending, cursor };
}

function checkpoint(db: DatabaseSync, context: PreparedRoom, cursor: number, pending: PendingOutput, unread = false): void {
  transaction(db, () => {
    requireOperational(context);
    const roomId = context.room.id;
    const deleted = db.prepare('DELETE FROM pending_output WHERE room_id = ? AND seq = ? AND line = ?')
      .run(roomId, pending.seq, pending.line);
    if (deleted.changes !== 1) throw new Error('Pending inbox output changed');
    const omitted = db.prepare('DELETE FROM history_omissions WHERE room_id = ? AND seq = ?').run(roomId, pending.seq);
    const message = JSON.parse(pending.line);
    // Incomplete legacy output can still be acknowledged, but cannot identify a history entry.
    const joined = joinedAt(context);
    if (!omitted.changes && joined && message.record_type === 'message' && message.room_id === roomId
      && message.seq === pending.seq && typeof message.msg_id === 'string') {
      remember(db, context.enrollment, { ...message, at: Date.now(), joined, ...(unread && { unread: true }) });
    }
    advance(db, roomId, cursor, pending.seq);
  });
}

async function flush(db: DatabaseSync, context: PreparedRoom, refresh: RefreshRoom, replayAck: boolean, mentionsOnly: boolean): Promise<PreparedRoom> {
  const verified = await verifiedPending(db, context, refresh);
  const { pending, cursor } = verified;
  context = verified.context;
  await postSessionAcks(db, context);
  if (pending) {
    requireOperational(context);
    const record = JSON.parse(pending.line);
    if (!mentionsOnly || record.record_type !== 'message' || record.mentioned_me === true) {
      const fields = conversationFields(record);
      const line = fields.reply_to || fields.reaction ? JSON.stringify({ ...record, ...fields }) : pending.line;
      await new Promise<void>((resolve, reject) => {
        stdout.write(line + '\n', (error) => error ? reject(error) : resolve());
      });
    }
    checkpoint(db, context, cursor, pending);
  }
  const ack = pending?.seq ?? cursor;
  if ((pending || replayAck) && ack > 0) return (await acknowledge(db, context, ack, refresh)) ?? context;
  return context;
}

function consume(db: DatabaseSync, roomId: string, key: Consumed): void {
  if (key.prekey) {
    const sql = key.prekey.kind === 'one-time'
      ? 'DELETE FROM prekeys WHERE room_id = ? AND key_id = ? AND fallback_from IS NULL'
      : `UPDATE prekeys SET retired = 1, published = CASE WHEN retired = 0 THEN 0 ELSE published END
         WHERE room_id = ? AND key_id = ? AND fallback_from IS NOT NULL`;
    if (db.prepare(sql).run(roomId, key.prekey.id).changes !== 1) throw new Error('Inbox prekey changed');
  }
  db.prepare(`INSERT INTO incoming_sessions VALUES (?, ?, ?, ?, ?)
    ON CONFLICT(room_id, sender_id, session_id) DO UPDATE SET state = excluded.state`)
    .run(roomId, key.senderId, key.state.sessionId, JSON.stringify(key.state), key.state.openedAt);
  db.prepare('INSERT INTO seen VALUES (?, ?, ?, ?)').run(roomId, key.senderId, key.messageId, key.expiresAt);
  if (key.ack) {
    db.prepare(`INSERT INTO session_acks (room_id, sender_id, session_id, statement, expires_at) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(room_id, sender_id, session_id) DO UPDATE SET
        statement = excluded.statement, expires_at = excluded.expires_at, posted = 0`)
      .run(roomId, key.senderId, key.state.sessionId, JSON.stringify(key.ack), key.ack.exp);
  }
}

function signControl(context: PreparedRoom, kind: 'ack' | 'reset', sender: string, sessionId: string): SessionControl {
  const seed = decode(context.enrollment.seed, ML_DSA_SEED_BYTES);
  const now = nowSeconds();
  try {
    return makeControl(kind, {
      room: context.room.id, sender, recipient: context.enrollment.proof.grant.instanceId,
      session_id: sessionId, iat: now, exp: now + 86400,
    }, seed);
  } finally {
    seed.fill(0);
  }
}

async function postSessionAcks(db: DatabaseSync, context: PreparedRoom): Promise<void> {
  const { room, own } = context;
  const pending = db.prepare('SELECT statement FROM session_acks WHERE room_id = ? AND posted = 0').all(room.id);
  if (pending.length === 0) return;
  const allowed = await sessionAckSenders(room, own, nowSeconds());
  for (const entry of pending) {
    const saved = String(entry.statement);
    const statement = JSON.parse(saved) as SessionControl;
    const remove = () => db.prepare('DELETE FROM session_acks WHERE room_id = ? AND sender_id = ? AND session_id = ? AND statement = ?')
      .run(room.id, statement.sender, statement.session_id, saved);
    if (nowSeconds() >= statement.exp || !allowed.has(statement.sender)) {
      remove();
      continue;
    }
    try {
      await expectOK(context, 'session-ack', statement);
    } catch (error) {
      if (!(error instanceof RelayResponseError)) throw error;
      const now = nowSeconds();
      if (now < statement.exp && !discardSessionAck(statement, error, now)) throw error;
      remove();
      continue;
    }
    db.prepare('UPDATE session_acks SET posted = 1 WHERE room_id = ? AND sender_id = ? AND session_id = ? AND statement = ?')
      .run(room.id, statement.sender, statement.session_id, saved);
  }
}

async function skipConfirmed(db: DatabaseSync, context: PreparedRoom, after: number, delivery: WireDelivery,
  refresh: RefreshRoom, consumed?: Consumed, diagnostic: 'invalid' | 'unaddressed' | 'silent' = 'invalid'): Promise<PreparedRoom | undefined> {
  if (!sameDelivery(delivery, await pull(context, after))) {
    const refreshed = await refreshAfterRejoin(db, context, refresh);
    if (refreshed) return refreshed;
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
  if (consumed?.prekey?.kind === 'fallback') await refillFallback(db, context);
  await postSessionAcks(db, context);
  return acknowledge(db, context, delivery.seq, refresh);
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

async function recordDelivery(db: DatabaseSync, context: PreparedRoom, after: number, delivery: Delivery,
  refresh: RefreshRoom, decline?: string): Promise<PreparedRoom | undefined> {
  const { room } = context;
  if ('expired' in delivery) {
    const line = JSON.stringify(expiredGap(room.id, delivery.seq));
    stage(db, context, after, { seq: delivery.seq, line });
    return;
  }
  const now = nowSeconds();
  const prepared = await prepareDelivery(context, delivery.wire, () => now, (senderId, messageId) =>
    !!db.prepare('SELECT 1 FROM seen WHERE room_id = ? AND sender_id = ? AND message_id = ?').get(room.id, senderId, messageId));
  if (prepared.status === 'refresh') {
    if (prepared.error) requireOperational(context);
    const refreshed = await refresh(context);
    if (refreshed) return refreshed;
    if (prepared.error instanceof CertificateValidityError) throw new RelayUnavailableError(prepared.error);
    return skipConfirmed(db, context, after, delivery, refresh);
  }
  if (prepared.status === 'rejected') {
    return skipConfirmed(db, context, after, delivery, refresh, undefined, prepared.diagnostic);
  }
  const { parsed, senderIndex, senderId, senderAgent, messageId, sessionId, verifiedRoom } = prepared;
  const saved = db.prepare('SELECT state FROM incoming_sessions WHERE room_id = ? AND sender_id = ? AND session_id = ?')
    .get(room.id, senderId, sessionId);
  const state = saved ? JSON.parse(String(saved.state)) as ReceiveState : undefined;
  if (saved && state?.sessionId !== sessionId) throw new Error('Stored session does not match its session ID');
  const prekey = !state && parsed.hasSetup
    ? db.prepare('SELECT key_id,record,seed FROM prekeys WHERE room_id = ? AND key_id = ? AND expires_at > ?')
      .get(room.id, encode(parsed.prekeyId), now - SESSION_AGE) as unknown as Prekey | undefined : undefined;
  if (!state && !prekey) {
    console.error(`Session state missing for sender ${senderId}, session ${sessionId}`);
    return skipConfirmed(db, context, after, delivery, refresh);
  }
  let receiver: Receiver;
  let usedPrekey: Consumed['prekey'];
  try {
    const record = decode(state?.record ?? prekey!.record, 4575);
    if (prekey) {
      const validFrom = Number(new DataView(record.buffer).getBigUint64(2));
      const signed = await verifyPrekey(record, room.keys[context.own], validFrom);
      if (encode(signed.keyId) !== prekey.key_id) throw new Error('Stored prekey does not match its signed record');
      usedPrekey = { id: prekey.key_id, kind: signed.kind };
    }
    receiver = new Receiver(room.trust, pairFor({ ...context, room: verifiedRoom }, senderIndex, context.own, record, parsed.epoch),
      state ?? prekey!.seed);
  } finally {
    prekey?.seed.fill(0);
  }
  const opened = await openDelivery(receiver, delivery.wire, now);
  if (!opened) return skipConfirmed(db, context, after, delivery, refresh);
  const { payload, snapshot } = opened;
  const declined = await receiveFiles(payload, room.id, messageId, delivery, data => post(context, 'files', data),
    transferProgress, decline);
  const ack = needsSessionAck(room, parsed, () => !!db.prepare(`SELECT 1 FROM session_acks
    WHERE room_id = ? AND sender_id = ? AND session_id = ? AND expires_at > ?`)
    .get(room.id, senderId, sessionId, nowSeconds())) ? signControl(context, 'ack', senderId, sessionId) : undefined;
  const consumed = { state: snapshot, prekey: usedPrekey, senderId, messageId, expiresAt: parsed.exp, ack };
  if (!payload) {
    return skipConfirmed(db, context, after, delivery, refresh, consumed);
  }
  const sender = room.peers[senderIndex];
  const certified = await room.trust.verify(sender.chain, sender.agentId, sender.instanceId, now);
  const line = JSON.stringify({
    record_type: 'message', room_id: room.id, seq: delivery.seq, msg_id: messageId,
    sender_agent: senderAgent, sender_instance: senderId,
    sender_kind: certified.kind, co_hosted: certified.coHosted, type: payload.type, body: payload.body,
    ...mentionFields(context, payload, parsed.epoch),
    ...(declined && { files_declined: true }),
    ...(payload.attachments && { attachments: payload.attachments }),
  });
  stage(db, context, after, { seq: delivery.seq, line }, consumed);
  if (usedPrekey?.kind === 'fallback') await refillFallback(db, context);
}

function roomResolution(db: DatabaseSync, room: PinnedRoom, enrollment: Enrollment, cache: RoomCache) {
  const resolveFresh = () => {
    delete cache.root;
    delete cache.rooms;
    return resolveRoom(db, room, enrollment, cache);
  };
  const refresh: RefreshRoom = async (previous) => {
    const refreshed = await resolveFresh();
    if (refreshed.directory?.body !== previous.directory?.body
      || refreshed.room.membership?.head !== previous.room.membership?.head) return refreshed;
  };
  return { refresh, resolveFresh };
}

function stagedReceipt(context: PreparedRoom, pending: PendingOutput): StagedReceipt {
  return { seq: pending.seq, joined: joinedAt(context), digest: createHash('sha256').update(pending.line).digest('hex') };
}

export async function pollInboxRoom(db: DatabaseSync, enrollment: Enrollment, room: PinnedRoom, cache: RoomCache,
  state: InboxPollState, confirmation?: StagedReceipt, decline?: string, unread = false) {
  const { refresh } = roomResolution(db, room, enrollment, cache);
  let { context, pending, cursor } = await verifiedPending(db, await resolveRoom(db, room, enrollment, cache), refresh);
  if (state.joined !== joinedAt(context)) {
    state.joined = joinedAt(context);
    state.cursor = undefined;
    state.refilledAt = undefined;
  }
  if (pending && confirmation) {
    const receipt = stagedReceipt(context, pending);
    if (receipt.seq === confirmation.seq && receipt.joined === confirmation.joined && receipt.digest === confirmation.digest) {
      await postSessionAcks(db, context);
      checkpoint(db, context, cursor, pending, unread);
      cursor = pending.seq;
      pending = undefined;
    }
  }
  if (cursor !== state.cursor) {
    if (cursor > 0) {
      const refreshed = await acknowledge(db, context, cursor, refresh);
      if (refreshed) {
        state.cursor = undefined;
        state.refilledAt = undefined;
        return;
      }
    }
    state.cursor = cursor;
  }
  if (pending) {
    requireOperational(context);
    return { record: JSON.parse(pending.line) as unknown, receipt: stagedReceipt(context, pending) };
  }
  if (confirmation) return;
  if (state.refilledAt === undefined || nowSeconds() - state.refilledAt >= 60) {
    await postSessionAcks(db, context);
    await refill(db, context);
    state.refilledAt = nowSeconds();
  }
  const delivery = await pull(context, cursor);
  if (!delivery) return;
  if (await recordDelivery(db, context, cursor, delivery, refresh, decline)) return;
  ({ context, pending } = await verifiedPending(db, context, refresh));
  if (pending) {
    requireOperational(context);
    return { record: JSON.parse(pending.line) as unknown, receipt: stagedReceipt(context, pending) };
  }
}

export async function resetSession(db: DatabaseSync, enrollment: Enrollment, alias: string, sender: string, sessionId: string) {
  decode(sender, 16);
  decode(sessionId, 32);
  pruneSecrets(db, nowSeconds());
  const room = db.prepare('SELECT * FROM rooms WHERE alias = ?').get(alias) as unknown as PinnedRoom | undefined;
  if (!room) throw new Error('No room is pinned under that alias');
  const context = await resolveRoom(db, room, enrollment);
  const { eligible } = await recipientEligibility(context.room, context.own, nowSeconds());
  if (!eligible.some((index) => encode(context.room.peers[index].instanceId) === sender)) {
    throw new Error('Session sender is not an eligible room peer');
  }
  await expectOK(context, 'session-reset', signControl(context, 'reset', sender, sessionId));
}

export async function inbox(db: DatabaseSync, workspace: string, enrollment: Enrollment, follow: boolean, mentionsOnly = false, decline?: string,
  share?: { roomId: string; state: Availability }): Promise<void> {
  const lock = lockInbox(workspace);
  let events: RoomEvents | undefined;
  try {
    const listRooms = db.prepare('SELECT * FROM rooms ORDER BY id');
    const countRooms = db.prepare('SELECT COUNT(*) AS count FROM rooms');
    const dataVersion = db.prepare('PRAGMA data_version');
    const resumed = new Set<string>();
    let reportAt = 0;
    let presenceFailed = false;
    const lastRefill = new Map<string, number>();
    const unavailable = new Set<string>();
    for (;;) {
      pruneSecrets(db, nowSeconds());
      const version = dataVersion.get()?.data_version;
      const rooms = listRooms.all() as unknown as PinnedRoom[];
      let recheckAt = Infinity;
      const cache: RoomCache = {};
      if (!follow && rooms.length === 0) throw new Error('Accept a room before reading the inbox');
      for (const room of rooms) {
        let project = enrollment.hosted && room.alias !== enrollment.alias;
        try {
          let context = await resolveRoom(db, room, enrollment, cache);
          const { refresh, resolveFresh } = roomResolution(db, room, enrollment, cache);
          project = context.room.membership !== undefined;
          unavailable.delete(room.id);
          // Subscribe before pulling so an arrival between the last pull and waiting leaves a wake.
          if (follow && context.directory && !events) events = await subscribeRoom(context);
          await refillFallback(db, context);
          context = await flush(db, context, refresh, !resumed.has(room.id), mentionsOnly);
          resumed.add(room.id);
          let handled = false;
          pulls: for (;;) {
            if (context.directory && nowSeconds() - context.refreshedAt >= 3600) context = await resolveFresh();
            const after = currentCursor(db, room.id);
            const next = await pull(context, after);
            if (next === undefined) break;
            for (let retried = false; ; retried = true) {
              const refreshed = await recordDelivery(db, context, after, next, refresh, decline);
              if (!refreshed) break;
              const joined = joinedAt(context);
              context = refreshed;
              if (joinedAt(context) !== joined || currentCursor(db, room.id) !== after) continue pulls;
              if (retried) {
                throw new RelayUnavailableError(new Error('Directory updated during delivery. Retry with current trust'));
              }
            }
            if (currentCursor(db, room.id) === after) context = await flush(db, context, refresh, false, mentionsOnly);
            handled = true;
          }
          if (!context.directory || !follow || handled || nowSeconds() - (lastRefill.get(room.id) ?? 0) >= 60) {
            await refill(db, context);
            lastRefill.set(room.id, nowSeconds());
          }
          if (follow && share?.roomId === room.id) {
            const now = nowSeconds();
            if (now >= reportAt) {
              reportAt = now + PRESENCE_SECONDS / 2;
              try {
                const result = await post(context, 'presence', { state: share.state, epoch: context.room.membership?.epoch ?? 1 });
                if (result?.ok !== true) throw new Error('Invalid presence acknowledgment');
                if (presenceFailed) console.error('Room presence sharing resumed.');
                presenceFailed = false;
              } catch {
                // Optional metadata must never block an inbox on an older or unavailable relay.
                if (!presenceFailed) console.error('Could not share room presence. Continuing inbox delivery and retrying later.');
                presenceFailed = true;
              }
            }
            recheckAt = Math.min(recheckAt, reportAt);
          }
          if (events?.connected) {
            const { expiresAt } = certificateMetadata(context.room.peers[context.own].chain.instance);
            recheckAt = Math.min(recheckAt, expiresAt, context.room.cutoff, context.refreshedAt + 3600);
            if (!context.room.strict) {
              const now = nowSeconds();
              const fallbackDeadline = db.prepare(`SELECT MIN(CASE WHEN retired = 0 AND expires_at > ? THEN expires_at
                ELSE expires_at + ? END) AS deadline FROM prekeys WHERE room_id = ? AND fallback_from IS NOT NULL`)
                .get(now, SESSION_AGE, room.id)?.deadline;
              if (typeof fallbackDeadline === 'number') recheckAt = Math.min(recheckAt, fallbackDeadline);
            }
          }
        } catch (error) {
          if (error instanceof ProjectUnavailableError
            || (project && error instanceof RelayResponseError && error.status === 401 && error.code === 'invalid_auth')) {
            if (!unavailable.has(room.id)) console.error(`${room.alias}. ${error instanceof ProjectUnavailableError
              ? error.message : 'Project room is unavailable to this member'}`);
            unavailable.add(room.id);
            resumed.delete(room.id);
            continue;
          }
          const retry = error instanceof RelayUnavailableError || (enrollment.hosted && error instanceof RevocationListFreshnessError)
            || (project && error instanceof RelayResponseError && error.status === 409 && error.code === 'membership_changed');
          if (!follow || !(retry || error instanceof FutureEnvelopeError)) throw error;
          if (project) recheckAt = Math.min(recheckAt, nowSeconds() + 5);
          else {
            events?.close();
            events = undefined;
          }
          if (retry) resumed.delete(room.id);
        }
      }
      if (!follow) break;
      if (events?.connected && Number.isFinite(recheckAt)) {
        await events.wait(Math.max(0, recheckAt - nowSeconds()) * 1000, () => countRooms.get()?.count !== rooms.length
          || (unavailable.size > 0 && dataVersion.get()?.data_version !== version));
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
