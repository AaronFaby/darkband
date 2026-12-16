import { CertificateValidityError, RevokedCertificateError } from '../../src/crypto/identity.ts';
import { Receiver } from '../../src/crypto/pairwise.ts';
import { sameDirectory } from '../../src/directory.ts';
import { decode, encode } from '../../src/local.ts';
import { discardSessionAck, expiredGap, needsSessionAck, openDelivery, prepareDelivery, readDelivery, sameDelivery,
  sessionAckSenders, verifyPendingSender, type WireDelivery } from '../../src/room-inbox.ts';
import { makeControl } from '../../src/session-control.ts';
import { BrowserResponseError } from './access.ts';
import { type Context, DAY, expectOK, MessageError, nowSeconds, pairFor,
  post, randomId, refill, requireCurrent } from './room-state.ts';

export type PollState = { acked?: number; refilledAt?: number };

async function pull(context: Context) {
  const after = context.state.cursor;
  return readDelivery(await post(context, 'pull', { after }), after);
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

async function refresh(context: Context) {
  const verified = await context.access.refresh();
  if (!verified || verified.room.id !== context.room.id) throw new Error('Unable to verify the current room');
  if (sameDirectory(verified.directory, context.directory)) return false;
  Object.assign(context, verified);
  return true;
}

async function verifyPending(context: Context, retry = true): Promise<void> {
  const { room, own, state } = context;
  const record = state.pending?.record;
  if (record?.record_type !== 'message') return;
  try {
    await verifyPendingSender(room, own, record.sender_instance, nowSeconds());
  } catch (error) {
    if (error instanceof CertificateValidityError && retry && await refresh(context)) return verifyPending(context, false);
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

async function receive(context: Context, delivery: WireDelivery, poll: PollState, retry = true): Promise<void> {
  const { room, state, own, access } = context;
  const reject = async () => {
    await confirmRejected(context, delivery);
    state.cursor = delivery.seq;
    await context.save();
    await acknowledge(context, poll);
  };
  const prepared = await prepareDelivery(context, delivery.wire, nowSeconds,
    (senderId, messageId) => Object.hasOwn(state.seen, senderId + ':' + messageId), true);
  if (prepared.status === 'refresh') {
    if (retry && await refresh(context)) return receive(context, delivery, poll, false);
    if (prepared.error instanceof CertificateValidityError) throw prepared.error;
    return reject();
  }
  if (prepared.status === 'rejected') return reject();
  const { parsed, senderIndex, senderId, senderAgent, messageId, sessionId, verifiedRoom, now } = prepared;
  const seenKey = senderId + ':' + messageId;
  const stored = state.incoming[senderId]?.[sessionId];
  const prekeyId = parsed.hasSetup ? encode(parsed.prekeyId) : undefined;
  const key = !stored && prekeyId ? state.prekeys[prekeyId] : undefined;
  if (!stored && !key) return reject();
  const pair = pairFor(verifiedRoom, senderIndex, own, stored?.record ?? key!.record);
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
  if (!payload) await confirmRejected(context, delivery);
  requireCurrent(context);
  const controlKey = senderId + ':' + sessionId;
  const at = nowSeconds();
  const ack = needsSessionAck(room, parsed, () => (state.sessionAcks[controlKey]?.statement.exp ?? 0) > at)
    ? makeControl('ack', {
      room: room.id, sender: senderId, recipient: access.instance, session_id: sessionId, iat: at, exp: at + DAY,
    }, access.seed) : undefined;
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
        ...payload, record_type: 'message', room_id: room.id, seq: delivery.seq, msg_id: messageId,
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

export async function inbox(context: Context, poll: PollState, ack: unknown) {
  if (ack !== undefined && (typeof ack !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(ack))) throw new MessageError('Invalid request');
  const { state } = context;
  await verifyPending(context);
  if (state.pending && state.pending.ack === ack) {
    await postSessionAcks(context);
    state.cursor = state.pending.seq;
    delete state.pending;
    await context.save();
  }
  await acknowledge(context, poll);
  if (!state.pending) {
    await postSessionAcks(context);
    await ensurePrekeys(context, poll);
    const delivery = await pull(context);
    if (delivery && 'expired' in delivery) {
      state.pending = { seq: delivery.seq, ack: randomId(), record: expiredGap(context.room.id, delivery.seq) };
      await context.save();
    } else if (delivery) await receive(context, delivery, poll);
  }
  requireCurrent(context);
  return state.pending ? { record: state.pending.record, ack: state.pending.ack } : { record: null };
}
