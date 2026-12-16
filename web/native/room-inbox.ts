import { certificateMetadata, CertificateValidityError, CLOCK_SKEW, RevokedCertificateError } from '../../src/crypto/identity.ts';
import { verify } from '../../src/crypto/mldsa.ts';
import { EnvelopeError, PayloadError, Receiver } from '../../src/crypto/pairwise.ts';
import { envelopeSignatureInput, parseEnvelopes, type Payload } from '../../src/crypto/pairwise-wire.ts';
import { deliveryRoom, recipientEligibility, sameDirectory } from '../../src/directory.ts';
import { decode, encode } from '../../src/local.ts';
import { makeControl } from '../../src/session-control.ts';
import { BrowserResponseError } from './access.ts';
import { type Context, DAY, expectOK, MessageError, nowSeconds, pairFor, positiveSequence,
  post, randomId, refill, requireCurrent } from './room-state.ts';

export type PollState = { acked?: number; refilledAt?: number };
type Delivery = { seq: number; wire: string } | { seq: number; expired: true };

async function pull(context: Context): Promise<Delivery | undefined> {
  const after = context.state.cursor;
  const next = await post(context, 'pull', { after });
  if (Object.keys(next).length === 0) return;
  if (Object.keys(next).length !== 2 || !positiveSequence(next.seq) || next.seq <= after) {
    throw new Error('Invalid relay delivery sequence');
  }
  if (next.expired === true && next.wire === undefined) return { seq: next.seq, expired: true };
  if (typeof next.wire !== 'string' || next.expired !== undefined) throw new Error('Invalid relay delivery');
  return { seq: next.seq, wire: next.wire };
}

async function postSessionAcks(context: Context) {
  const { state, room, own } = context;
  const pending = Object.entries(state.sessionAcks).filter(([, { posted }]) => !posted);
  if (!pending.length) return;
  const { eligible } = await recipientEligibility(room, own, nowSeconds());
  const allowed = new Set(eligible.map((index) => encode(room.peers[index].instanceId)));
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
      if (!(error instanceof BrowserResponseError)) throw error;
      const invalidParties = error.status === 403 && (error.code === 'invalid_recipient' || error.code === 'invalid_session_parties');
      const expiredAtRelay = error.status === 400 && error.code === 'invalid_session_control' && statement.exp <= nowSeconds() + CLOCK_SKEW;
      if (!invalidParties && !expiredAtRelay) throw error;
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
  const sender = room.peers.find((peer, index) => index !== own && encode(peer.instanceId) === record.sender_instance);
  if (!sender) throw new Error('Staged sender is not in the hosted room');
  const now = nowSeconds();
  try {
    const { expiresAt } = certificateMetadata(sender.chain.instance);
    await room.trust.verifyHistorical(sender.chain, sender.agentId, sender.instanceId, now, Math.min(now, expiresAt - 1));
    if (now >= expiresAt) throw new CertificateValidityError();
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

async function confirmRejected(context: Context, delivery: Extract<Delivery, { wire: string }>) {
  const confirmation = await pull(context);
  if (confirmation?.seq !== delivery.seq || !('wire' in confirmation) || confirmation.wire !== delivery.wire) {
    throw new Error('Unable to confirm the rejected relay sequence');
  }
}

async function receive(context: Context, delivery: Extract<Delivery, { wire: string }>, poll: PollState, retry = true): Promise<void> {
  const { room, state, own, access } = context;
  const reject = async () => {
    await confirmRejected(context, delivery);
    state.cursor = delivery.seq;
    await context.save();
    await acknowledge(context, poll);
  };
  let entries;
  try {
    entries = parseEnvelopes(delivery.wire);
  } catch (error) {
    if (!(error instanceof RangeError || error instanceof TypeError || error instanceof SyntaxError)) throw error;
    return reject();
  }
  const [header] = entries;
  const senderId = encode(header.senderInstance);
  const senderAgent = encode(header.senderAgent);
  if (encode(header.room) !== room.id || header.epoch !== 1 || senderId === access.instance) return reject();
  const senderIndex = room.peers.findIndex((peer) => encode(peer.instanceId) === senderId && encode(peer.agentId) === senderAgent);
  if (senderIndex < 0 && retry && await refresh(context)) return receive(context, delivery, poll, false);
  if (senderIndex < 0 || !verify('asm/v1/envelope', envelopeSignatureInput(header.headerBytes, header.ciphertext),
      header.signature, room.keys[senderIndex])) return reject();

  const parsed = entries.find(({ recipientInstance }) => encode(recipientInstance) === access.instance);
  const messageId = encode(header.msgId);
  const seenKey = senderId + ':' + messageId;
  if (!parsed || Object.hasOwn(state.seen, seenKey)) return reject();

  const now = nowSeconds();
  let verified: typeof room;
  try {
    verified = await deliveryRoom(context.directory, room, delivery.wire, now, own);
  } catch (error) {
    if (!(error instanceof EnvelopeError || error instanceof CertificateValidityError)) throw error;
    if (retry && await refresh(context)) return receive(context, delivery, poll, false);
    if (error instanceof CertificateValidityError) throw error;
    return reject();
  }
  const sessionId = encode(parsed.sessionId);
  const stored = state.incoming[senderId]?.[sessionId];
  const prekeyId = parsed.hasSetup ? encode(parsed.prekeyId) : undefined;
  const key = !stored && prekeyId ? state.prekeys[prekeyId] : undefined;
  if (!stored && !key) return reject();
  const pair = pairFor(verified, senderIndex, own, stored?.record ?? key!.record);
  const seed = key ? decode(key.seed, 32) : undefined;
  let receiver;
  try {
    receiver = new Receiver(room.trust, pair, stored ?? seed!);
  } finally {
    seed?.fill(0);
  }
  let payload: Payload | undefined;
  try {
    payload = await receiver.openPayload(delivery.wire, now);
  } catch (error) {
    if (!(error instanceof EnvelopeError)) throw error;
    if (!(error instanceof PayloadError)) return reject();
  }
  const snapshot = receiver.snapshot();
  if (!snapshot) throw new Error('Missing authenticated receive state');
  const sender = room.peers[senderIndex];
  const certificate = await room.trust.verify(sender.chain, sender.agentId, sender.instanceId, now);
  requireCurrent(context);
  if (!payload) await confirmRejected(context, delivery);
  requireCurrent(context);
  const controlKey = senderId + ':' + sessionId;
  const at = nowSeconds();
  const ack = parsed.hasSetup && (state.sessionAcks[controlKey]?.statement.exp ?? 0) <= at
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
      state.pending = { seq: delivery.seq, ack: randomId(), record: {
        record_type: 'expired_gap', room_id: context.room.id, from_seq: delivery.seq, to_seq: delivery.seq,
      } };
      await context.save();
    } else if (delivery) await receive(context, delivery, poll);
  }
  requireCurrent(context);
  return state.pending ? { record: state.pending.record, ack: state.pending.ack } : { record: null };
}
