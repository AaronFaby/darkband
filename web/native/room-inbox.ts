import { mentionFields } from '../../src/mentions.ts';
import { memberSince } from '../../src/membership.ts';
import { remember } from './history.ts';
import { CertificateValidityError, RevokedCertificateError } from '../../src/crypto/identity.ts';
import { Receiver } from '../../src/crypto/pairwise.ts';
import { decode, encode } from '../../src/local.ts';
import { discardSessionAck, expiredGap, needsSessionAck, openDelivery, receiveFiles, prepareDelivery, readDelivery, sameDelivery,
  sessionAckSenders, verifyPendingSender, type WireDelivery } from '../../src/room-inbox.ts';
import { makeControl } from '../../src/session-control.ts';
import { BrowserResponseError } from './access.ts';
import { type Context, DAY, expectOK, MessageError, nowSeconds, pairFor,
  post, transferProgress, quarantineReceiveSender, randomId, receiveLimit, refill, requireCurrent } from './room-state.ts';

export type PollState = { acked?: number; refilledAt?: number };
export class ReceiveCapacityError extends MessageError {}

async function pull(context: Context) {
  const after = context.state.cursor;
  try {
    return readDelivery(await post(context, 'pull', { after }), after);
  } catch (error) {
    if (!(error instanceof BrowserResponseError) || error.code !== 'attachment_upgrade_required') throw error;
    return readDelivery(await post(context, 'pull', { after, files: true }), after);
  }
}

async function postSessionAcks(context: Context) {
  const { state, room, own } = context;
  const pending = Object.entries(state.sessionAcks).filter(([, { posted }]) => !posted);
  if (!pending.length) return;
  const allowed = await sessionAckSenders(room, own, nowSeconds());
  for (const [id, entry] of pending) {
    const { statement } = entry;
    if (statement.exp <= nowSeconds() || !allowed.has(statement.sender)) {
      delete state.sessionAcks[id];
      continue;
    }
    try {
      await expectOK(context, 'session-ack', statement);
      entry.posted = true;
    } catch (error) {
      if (!(error instanceof BrowserResponseError) || !discardSessionAck(statement, error, nowSeconds())) throw error;
      delete state.sessionAcks[id];
    }
  }
  await context.save();
}

async function verifyPending(context: Context, retry = true): Promise<void> {
  const { room, own, state } = context;
  const record = state.pending?.record;
  if (record?.record_type !== 'message') return;
  try {
    await verifyPendingSender(room, own, record.sender_instance, nowSeconds());
  } catch (error) {
    if (error instanceof CertificateValidityError && retry && await context.refresh()) return verifyPending(context, false);
    if (!(error instanceof RevokedCertificateError)) throw error;
    delete state.pending;
    await context.save();
  }
}

async function acknowledge(context: Context, poll: PollState) {
  const cursor = context.state.cursor;
  if (cursor === poll.acked) return;
  if (cursor > 0) await expectOK(context, 'ack', { seq: cursor });
  poll.acked = cursor;
}

async function confirmRejected(context: Context, delivery: WireDelivery) {
  if (!sameDelivery(delivery, await pull(context))) {
    throw new Error('Unable to confirm the rejected relay sequence');
  }
}

async function receive(context: Context, delivery: WireDelivery, poll: PollState, decline?: string, retry = true): Promise<void> {
  const { room, state, own, access } = context;
  const reject = async (beforeSave?: () => void) => {
    await confirmRejected(context, delivery);
    beforeSave?.();
    state.cursor = delivery.seq;
    await context.save();
    await acknowledge(context, poll);
  };
  const prepared = await prepareDelivery(context, delivery.wire, nowSeconds,
    (senderId, messageId) => Object.hasOwn(state.seen, senderId + ':' + messageId), !room.membership);
  if (prepared.status === 'refresh') {
    if (retry && await context.refresh()) return receive(context, delivery, poll, decline, false);
    if (prepared.error instanceof CertificateValidityError) throw prepared.error;
    if (prepared.epoch !== undefined) throw new MessageError('Unable to verify the message’s project membership epoch.', 503);
    return reject();
  }
  if (prepared.status === 'rejected') return reject();
  const { parsed, senderIndex, senderId, senderAgent, messageId, sessionId, verifiedRoom, now } = prepared;
  if ((state.quarantined?.[senderId] ?? 0) > now) {
    return reject(() => quarantineReceiveSender(state, senderId, parsed.exp));
  }
  const seenKey = senderId + ':' + messageId;
  const stored = state.incoming[senderId]?.[sessionId];
  const prekeyId = parsed.hasSetup ? encode(parsed.prekeyId) : undefined;
  const key = !stored && prekeyId ? state.prekeys[prekeyId] : undefined;
  if (!stored && !key) return reject();
  const pair = pairFor(verifiedRoom, senderIndex, own, stored?.record ?? key!.record, parsed.epoch);
  const seed = key ? decode(key.seed, 32) : undefined;
  let receiver;
  try {
    receiver = new Receiver(room.trust, pair, stored ?? seed!);
  } finally {
    seed?.fill(0);
  }
  const opened = await openDelivery(receiver, delivery.wire, now);
  if (!opened) return reject();
  const { payload, snapshot } = opened;
  const sender = room.peers[senderIndex];
  const certificate = await room.trust.verify(sender.chain, sender.agentId, sender.instanceId, now);
  requireCurrent(context);
  const controlKey = senderId + ':' + sessionId;
  const at = nowSeconds();
  const ack = needsSessionAck(room, parsed, () => (state.sessionAcks[controlKey]?.statement.exp ?? 0) > at)
    ? makeControl('ack', {
      room: room.id, sender: senderId, recipient: access.instance, session_id: sessionId, iat: at, exp: at + DAY,
    }, access.seed) : undefined;
  const limit = receiveLimit(state, senderId, messageId, sessionId, snapshot, parsed.exp, ack);
  if (limit === 'room') {
    // Leave the delivery queued. Pressure from other senders is not a rejection of this one.
    throw new ReceiveCapacityError('This room’s receive storage is full. Retry after older records expire.', 503);
  }
  if (limit === 'sender') {
    return reject(() => quarantineReceiveSender(state, senderId, parsed.exp));
  }
  const declined = await receiveFiles(payload, room.id, messageId, delivery, data => post(context, 'files', data),
    transferProgress, decline);
  if (!payload) await confirmRejected(context, delivery);
  requireCurrent(context);
  if (key?.fallback) {
    if (!key.retired) {
      key.retired = true;
      delete key.published;
      poll.refilledAt = undefined;
    }
  } else if (key && prekeyId) delete state.prekeys[prekeyId];
  (state.incoming[senderId] ??= {})[sessionId] = snapshot;
  state.seen[seenKey] = parsed.exp;
  if (ack) state.sessionAcks[controlKey] = { statement: ack };
  if (payload) {
    state.pending = {
      seq: delivery.seq, ack: randomId(), record: {
        ...payload, ...(declined && { files_declined: true }), ...mentionFields(context, payload, parsed.epoch), record_type: 'message', room_id: room.id, seq: delivery.seq, msg_id: messageId,
        sender_instance: senderId, sender_agent: senderAgent, sender_kind: certificate.kind, co_hosted: certificate.coHosted,
      },
    };
  } else state.cursor = delivery.seq;
  await context.save();
  if (!payload) await acknowledge(context, poll);
}

export async function ensurePrekeys(context: Context, poll: PollState) {
  if (poll.refilledAt !== undefined && nowSeconds() - poll.refilledAt < 60) return;
  await refill(context);
  poll.refilledAt = nowSeconds();
}

export async function confirmDelivery(context: Context, poll: PollState, ack: string, unread = false) {
  const { state } = context;
  await verifyPending(context);
  if (state.pending && state.pending.ack === ack) {
    await postSessionAcks(context);
    const { record, omitHistory } = state.pending;
    if (!omitHistory && record.record_type === 'message') {
      remember(context.access.state, { ...record, ...(unread && { unread: true as const }), joined: memberSince(context.room, context.own)!, at: Date.now() });
    }
    state.cursor = state.pending.seq;
    delete state.pending;
    await context.save();
  }
  await acknowledge(context, poll);
}

export async function inbox(context: Context, poll: PollState, decline?: string) {
  const { state } = context;
  await verifyPending(context);
  await acknowledge(context, poll);
  if (!state.pending) {
    await postSessionAcks(context);
    await ensurePrekeys(context, poll);
    const delivery = await pull(context);
    if (delivery && 'expired' in delivery) {
      state.pending = { seq: delivery.seq, ack: randomId(), record: expiredGap(context.room.id, delivery.seq) };
      await context.save();
    } else if (delivery) await receive(context, delivery, poll, decline);
  }
  requireCurrent(context);
  return state.pending ? { record: state.pending.record, ack: state.pending.ack } : { record: null };
}
