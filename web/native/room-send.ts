import { CLOCK_SKEW } from '../../src/crypto/identity.ts';
import { encodePlaintext, MAX_SESSION_MESSAGES, MAX_WIRE_BYTES, parseEnvelopes, parseJsonBody,
  type Attachment, type Payload } from '../../src/crypto/pairwise-wire.ts';
import { sealSessions } from '../../src/crypto/pairwise.ts';
import { recipientEligibility } from '../../src/directory.ts';
import { decode, encode, fields } from '../../src/local.ts';
import { MAX_SESSION_OFFERS, verifyControl } from '../../src/session-control.ts';
import { BrowserResponseError } from './access.ts';
import { type Context, DAY, digest, MessageError, nowSeconds, pairFor, positiveSequence,
  post, randomId, type Receipt, type Recipient, type SendRecord, SESSION_AGE } from './room-state.ts';

type SessionOffer = { instance: string; session_id: string; next: number | null; acknowledged?: true };
type SendInput = { requestId: string; type: unknown; text: unknown; attachments?: unknown; ttl?: unknown; retry?: unknown };
const expired = () => new MessageError('Send expired');
const changed = (error: unknown) => error instanceof BrowserResponseError &&
  (error.code === 'directory_changed' || error.code === 'recipients_changed' || error.code === 'session_changed');
const requestKey = (id: string) => ':' + id;

function activeClaims(value: unknown, instances: string[]): Map<string, string> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Invalid active sessions');
  return new Map(Object.entries(value).map(([instance, id]) => {
    if (!instances.includes(instance) || typeof id !== 'string') throw new MessageError('The room members changed. Retry the original draft.', 503);
    decode(id, 32);
    return [instance, id];
  }));
}

async function stageWire(context: Context, record: SendRecord, payload: Payload) {
  const { room, own, state } = context;
  const now = nowSeconds();
  const { eligible, skipped } = await recipientEligibility(room, own, now);
  if (!eligible.length) throw new MessageError('This room has no eligible recipients');
  encodePlaintext(payload, eligible.length).fill(0);
  const instances = eligible.map((index) => encode(room.peers[index].instanceId));
  const sessions = new Map(Object.entries(state.outgoing).filter(([, { state }]) =>
    state.epoch === 1 && state.openedAt <= now && now - state.openedAt < SESSION_AGE && instances.includes(state.recipientInstance)));
  const offers = new Map<string, SessionOffer>([...sessions].map(([session_id, { state, acknowledged }]) => [session_id, {
    instance: state.recipientInstance, session_id, next: state.next, ...(acknowledged && { acknowledged: true }),
  }]));
  const claim = async (sessions: SessionOffer[]) => {
    const at = nowSeconds();
    if (record.expires <= at) throw expired();
    const response = await post(context, 'claim', { id: record.id, exp: record.expires, reconcile: true, sessions }, at);
    if (record.expires <= nowSeconds()) throw expired();
    return { at, response };
  };

  let offered = offers.size <= MAX_SESSION_OFFERS ? [...offers.values()] : [];
  let { at, response } = await claim(offered);
  for (let round = 0; round < 2 && Object.hasOwn(response, 'unavailable'); round++) {
    const active = activeClaims(response.active, instances);
    const unavailable = activeClaims(response.unavailable, instances);
    if (!unavailable.size || [...unavailable].some(([instance, id]) => active.get(instance) !== id)) {
      throw new Error('Invalid unavailable sessions');
    }
    offered = [...active].flatMap<SessionOffer>(([instance, session_id]) => {
      const saved = offers.get(session_id);
      if (saved && saved.instance !== instance) throw new Error('Invalid active session');
      const previous = offered.find((offer) => offer.session_id === session_id);
      if (previous?.next === null || (unavailable.has(instance) && (!saved || previous))) {
        return [{ instance, session_id, next: null }];
      }
      return saved ? [saved] : [];
    });
    ({ at, response } = await claim(offered));
  }
  if (Object.hasOwn(response, 'unavailable')) throw new Error('Unable to reconcile active sessions');

  const active = activeClaims(response.active, instances);
  const { records } = response;
  if (!Array.isArray(records) || records.length !== eligible.length) throw new Error('Invalid claimed recipients');
  const pending = new Set<number>();
  const targets = records.flatMap<Parameters<typeof sealSessions>[1][number]>((entry: unknown, position) => {
    const index = eligible[position];
    const instance = instances[position];
    if (!entry || typeof entry !== 'object' || !('instance' in entry) || entry.instance !== instance) {
      throw new MessageError('The room members changed. Retry the original draft.', 503);
    }
    if ('record' in entry) {
      const { record } = fields(entry, 'instance', 'record');
      if (typeof record !== 'string') throw new Error('Invalid claimed prekey');
      return [{ pair: pairFor(room, own, index, record), acknowledged: false }];
    }
    if ('pending' in entry) {
      if (fields(entry, 'instance', 'pending').pending !== true) throw new Error('Invalid pending prekey');
      pending.add(index);
      return [];
    }
    const { session_id, ack } = fields(entry, 'instance', 'session_id', ...('ack' in entry ? ['ack'] : []));
    const saved = typeof session_id === 'string' ? sessions.get(session_id) : undefined;
    if (typeof session_id !== 'string' || !saved || saved.state.recipientInstance !== instance ||
        active.get(instance) !== session_id || saved.state.next >= MAX_SESSION_MESSAGES) {
      throw new Error('Invalid claimed session');
    }
    const acknowledged = saved.acknowledged || (verifyControl('ack', ack, room.keys[index], nowSeconds())
      && ack.room === room.id && ack.sender === context.access.instance && ack.recipient === instance
      && ack.session_id === session_id && ack.iat >= saved.state.openedAt - CLOCK_SKEW);
    if (!acknowledged && record.expires - saved.state.prekeyExpiry > SESSION_AGE) {
      throw new MessageError('The recipient session changed. Retry the original draft.', 503);
    }
    return [{ pair: pairFor(room, own, index, saved.state.record), state: saved.state, acknowledged }];
  });
  if (!targets.length) throw new Error('Invalid claimed recipients');
  const proposed = await sealSessions(room.trust, targets, context.access.seed, payload, at, record.expires, decode(record.id, 16));
  const acknowledged = new Set(targets.filter(({ acknowledged }) => acknowledged).map(({ state }) => state?.sessionId));
  for (const next of proposed.states) {
    const saved = sessions.get(next.sessionId);
    state.outgoing[next.sessionId] = {
      ...(saved ?? { openingExpiry: record.expires }), state: next, acknowledged: acknowledged.has(next.sessionId),
    };
  }
  for (const [id, prior] of sessions) {
    if (prior.openingExpiry !== undefined && prior.openingExpiry <= now - CLOCK_SKEW && active.get(prior.state.recipientInstance) !== id) {
      delete state.outgoing[id];
    }
  }
  record.wire = proposed.wire;
  record.recipients = room.peers.flatMap<Recipient>(({ instanceId }, index) => {
    if (index === own) return [];
    const instance_id = encode(instanceId);
    const reason = skipped.find((entry) => entry.index === index)?.reason ?? (pending.has(index) ? 'no_prekey' : undefined);
    return [reason ? { instance_id, status: 'skipped', reason } : { instance_id, status: 'queued' }];
  });
  await context.save();
}

function saveAcceptance(context: Context, record: SendRecord, id: string, sequence: number) {
  const outgoing = context.state.outgoing;
  for (const entry of parseEnvelopes(record.wire!)) {
    const session = encode(entry.sessionId);
    const saved = outgoing[session];
    if (!saved) continue;
    const accepted = Object.entries(outgoing).filter(([, { state, acceptedSeq }]) =>
      acceptedSeq !== undefined && state.recipientInstance === saved.state.recipientInstance);
    if (accepted.some(([key, { acceptedSeq }]) => key !== session && acceptedSeq! > sequence)) delete outgoing[session];
    else {
      delete saved.openingExpiry;
      saved.acceptedSeq = Math.max(saved.acceptedSeq ?? 0, sequence);
      for (const [key] of accepted) if (key !== session) delete outgoing[key];
    }
  }
  const receipt: Receipt = { request_id: id, msg_id: record.id, seq: sequence, status: 'accepted', recipients: record.recipients! };
  record.receipt = receipt;
  return receipt;
}

async function refresh(context: Context) {
  const latest = await context.access.refresh();
  if (!latest || latest.room.id !== context.room.id) throw new Error('Unable to verify the current room');
  Object.assign(context, latest);
}

async function submit(context: Context, record: SendRecord) {
  if (record.expires <= nowSeconds()) throw expired();
  const { room, own } = context;
  const { eligible } = await recipientEligibility(room, own, nowSeconds());
  const instances = new Set(eligible.map((index) => encode(room.peers[index].instanceId)));
  const wire = record.wire!;
  if (parseEnvelopes(wire).every(({ recipientInstance }) => instances.has(encode(recipientInstance)))) {
    return post(context, 'send', { wire });
  }
  // Recover a lost acceptance without submitting a wrap for an ineligible peer.
  return post(context, 'send', { id: record.id, digest: await digest(wire) });
}

export async function send(context: Context, { requestId, type, text, attachments, ttl, retry }: SendInput) {
  if ((type !== 'text/plain' && type !== 'application/json') || typeof text !== 'string' ||
      (retry !== undefined && retry !== true) ||
      (ttl !== undefined && (retry === true || typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 1 || ttl > SESSION_AGE))) {
    throw new MessageError('Invalid request');
  }
  if (!text.isWellFormed() || new TextEncoder().encode(text).length > MAX_WIRE_BYTES) throw new MessageError('Invalid or oversized input');
  let payload: Payload;
  try {
    payload = type === 'application/json' ? { type, body: parseJsonBody(text) } : { type, body: text };
    if (attachments !== undefined) {
      if (!Array.isArray(attachments)) throw new TypeError();
      const parsed = attachments.map((entry: unknown): Attachment => {
        const { name, data } = fields(entry, 'name', 'data');
        if (typeof name !== 'string' || typeof data !== 'string') throw new TypeError();
        return { name, data };
      });
      if (parsed.length) payload.attachments = parsed;
    }
    encodePlaintext(payload).fill(0);
  } catch (error) {
    throw new MessageError('Check the message format and attachment names, encoding, and total size');
  }
  const fingerprint = await digest(JSON.stringify([type, text, payload.attachments]));
  const key = requestKey(requestId);
  let record = context.state.sends[key];
  if (retry) {
    if (!record || record.expires <= nowSeconds()) throw new MessageError('Retry request ID is missing or expired');
    if (record.digest !== fingerprint) throw new MessageError('Retry room, input type or text changed, or attachments differ');
  } else {
    if (record) throw new MessageError('Request ID already exists. Retry with the original draft');
    record = { digest: fingerprint, id: randomId(), expires: nowSeconds() + (typeof ttl === 'number' ? ttl : 7 * DAY) };
    context.state.sends[key] = record;
    await context.save();
  }
  if (record.receipt) return record.receipt;
  let replace = false;
  for (let attempt = 0; attempt < 4; attempt++) {
    if (!record.wire || replace) {
      try {
        await stageWire(context, record, payload);
      } catch (error) {
        if (error instanceof BrowserResponseError && error.status === 409 && error.code === 'pending') {
          return { status: 'pending', request_id: requestId, msg_id: record.id };
        }
        if (!changed(error) || attempt === 3) throw error;
        await refresh(context);
        continue;
      }
      replace = false;
    }
    let accepted;
    try {
      accepted = await submit(context, record);
    } catch (error) {
      const rejected = error instanceof BrowserResponseError &&
        (error.code === 'recipients_changed' || error.code === 'session_changed' ||
          error.code === 'stale_envelope_timestamp' || error.code === 'invalid_envelope_certificates');
      if ((!rejected && !changed(error)) || attempt === 3) throw error;
      replace = rejected;
      await refresh(context);
      continue;
    }
    if (Object.keys(accepted).length === 0 && attempt < 3) {
      replace = true;
      await refresh(context);
      continue;
    }
    if (accepted.msg_id !== record.id || !positiveSequence(accepted.seq)) throw new Error('Invalid relay acceptance');
    const receipt = saveAcceptance(context, record, requestId, accepted.seq);
    await context.save();
    return receipt;
  }
  throw new Error('Unable to send with current room membership');
}

export async function status(context: Context, id: string) {
  const { state } = context;
  const record = state.sends[requestKey(id)];
  if (!record) throw new MessageError('Send request ID is missing or expired for this room');
  if (record.expires <= nowSeconds()) throw expired();
  if (!record.receipt || !record.wire) throw new MessageError('Send has no saved acceptance. Retry with the original draft.');
  const addressed = parseEnvelopes(record.wire).map(({ recipientInstance }) => encode(recipientInstance));
  const { seq, msg_id, expires_at, recipients } = fields(await post(context, 'status',
    { id: record.id, digest: await digest(record.wire) }), 'seq', 'msg_id', 'expires_at', 'recipients');
  if (seq !== record.receipt.seq || msg_id !== record.id || expires_at !== record.expires ||
      !Array.isArray(recipients) || recipients.length !== addressed.length) throw new Error('Invalid relay status response');
  const delivered = new Map(recipients.map((entry: unknown, index) => {
    const { instance_id, status } = fields(entry, 'instance_id', 'status');
    if (instance_id !== addressed[index] || (status !== 'queued' && status !== 'pulled' && status !== 'acknowledged')) {
      throw new Error('Invalid relay delivery status');
    }
    return [instance_id, status];
  }));
  return { request_id: id, msg_id, seq, expires_at, recipients: record.receipt.recipients.map((entry) =>
    entry.status === 'skipped' ? entry : { instance_id: entry.instance_id, status: delivered.get(entry.instance_id) }) };
}
