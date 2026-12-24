import { checkFiles, transferKey, uploadFiles } from '../../src/attachments.ts';
import { mentionFields } from '../../src/mentions.ts';
import { memberSince } from '../../src/membership.ts';
import { sentEntry } from '../../src/history.ts';
import { remember } from './history.ts';
import { CLOCK_SKEW } from '../../src/crypto/identity.ts';
import { encodePlaintext, MAX_WIRE_BYTES, parseEnvelopes, parseJsonBody,
  type Attachment, type Payload } from '../../src/crypto/pairwise-wire.ts';
import { directoryMembers, recipientEligibility } from '../../src/directory.ts';
import { encode, fields } from '../../src/local.ts';
import { ClaimedRecipientsChangedError, ClaimedSessionChangedError, claimSend, currentSendSession, deliveryStatuses,
  InvalidActiveClaimsError, type Receipt, sealClaimedSend, sendSubmission, wireDigest } from '../../src/room-send.ts';
import { BrowserResponseError } from './access.ts';
import { type Context, DAY, digest, MessageError, nowSeconds, positiveSequence,
  post, randomId, transferProgress, type SendRecord, SESSION_AGE } from './room-state.ts';

type SendInput = { requestId: string; type: unknown; text: unknown; attachments?: unknown; ttl?: unknown; retry?: unknown };
const expired = () => new MessageError('Send expired');
const changed = (error: unknown) => error instanceof BrowserResponseError &&
  (error.code === 'directory_changed' || error.code === 'membership_changed' ||
    error.code === 'recipients_changed' || error.code === 'session_changed');
const requestKey = (id: string) => ':' + id;

async function stageWire(context: Context, record: SendRecord, payload: Payload) {
  const { room, own, state } = context;
  const now = nowSeconds();
  const selection = await recipientEligibility(room, own, now);
  const { eligible } = selection;
  if (!eligible.length) throw new MessageError('This room has no eligible recipients');
  encodePlaintext(payload, eligible.length).fill(0);
  const instances = eligible.map((index) => encode(room.peers[index].instanceId));
  const sessions = new Map(Object.entries(state.outgoing).filter(([, { state }]) =>
    currentSendSession(state, room.membership?.epoch ?? 1, now) && instances.includes(state.recipientInstance)));
  const claimed = await claimSend({ id: record.id, exp: record.expires }, room.membership?.epoch, instances, sessions,
    async (input, at) => {
      if (record.expires <= at) throw expired();
      const response = await post(context, 'claim', input, at);
      if (record.expires <= nowSeconds()) throw expired();
      return response;
    });
  if (claimed === 'pending' || claimed === 'unreconciled') throw new Error('Unable to reconcile active sessions');
  const proposed = await sealClaimedSend(context, selection, sessions, claimed, payload, context.access.seed);
  if (!proposed) return false;
  for (const next of proposed.states) {
    const saved = sessions.get(next.sessionId);
    state.outgoing[next.sessionId] = {
      ...(saved ?? { openingExpiry: record.expires }), state: next, acknowledged: proposed.acknowledged.has(next.sessionId),
    };
  }
  for (const [id, prior] of sessions) {
    if (prior.openingExpiry !== undefined && prior.openingExpiry <= now - CLOCK_SKEW && claimed.active.get(prior.state.recipientInstance) !== id) {
      delete state.outgoing[id];
    }
  }
  record.wire = proposed.wire;
  record.recipients = proposed.recipients;
  await context.save();
  return true;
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
  delete record.fileKey;
  record.receipt = receipt;
  return receipt;
}

async function submit(context: Context, record: SendRecord, size: number) {
  if (record.expires <= nowSeconds()) throw expired();
  const input = await sendSubmission(context.room, context.own, record.wire!, record.id);
  return post(context, 'send', size && input.wire ? { ...input, size } : input);
}

export async function send(context: Context, { requestId, type, text, attachments, ttl, retry }: SendInput) {
  if ((type !== 'text/plain' && type !== 'application/json') || typeof text !== 'string' ||
      (retry !== undefined && retry !== true) ||
      (ttl !== undefined && (retry === true || typeof ttl !== 'number' || !Number.isInteger(ttl) || ttl < 1 || ttl > SESSION_AGE))) {
    throw new MessageError('Invalid request');
  }
  if (!text.isWellFormed() || new TextEncoder().encode(text).length > MAX_WIRE_BYTES) throw new MessageError('Invalid or oversized input');
  let size: number;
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
    size = checkFiles(payload);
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
    if (size) record.fileKey = transferKey();
    context.state.sends[key] = record;
    await context.save();
  }
  if (record.receipt) return record.receipt;
  const content = record.fileKey ? await uploadFiles(payload, context.room.id, record.id, record.expires,
    record.fileKey, size, data => post(context, 'files', data), transferProgress) : payload;
  let replace = false;
  for (let attempt = 0; attempt < 4; attempt++) {
    if (!record.wire || replace) {
      try {
        if (!await stageWire(context, record, content)) {
          return { status: 'pending', request_id: requestId, msg_id: record.id };
        }
      } catch (error) {
        if (error instanceof BrowserResponseError && error.status === 409 && error.code === 'pending') {
          return { status: 'pending', request_id: requestId, msg_id: record.id };
        }
        if (error instanceof ClaimedRecipientsChangedError) {
          throw new MessageError('The room members changed. Retry the original draft.', 503);
        }
        if (error instanceof ClaimedSessionChangedError) {
          throw new MessageError('The recipient session changed. Retry the original draft.', 503);
        }
        if (error instanceof InvalidActiveClaimsError) {
          throw new MessageError('Unable to verify the active recipient sessions. Retry the original draft.', 503);
        }
        if (!changed(error) || attempt === 3) throw error;
        await context.refresh();
        continue;
      }
      replace = false;
    }
    let accepted;
    try {
      accepted = await submit(context, record, record.fileKey ? size : 0);
    } catch (error) {
      const rejected = error instanceof BrowserResponseError &&
        (error.code === 'recipients_changed' || error.code === 'session_changed' ||
          error.code === 'stale_envelope_timestamp' || error.code === 'invalid_envelope_certificates');
      if ((!rejected && !changed(error)) || attempt === 3) throw error;
      replace = rejected;
      await context.refresh();
      continue;
    }
    if (Object.keys(accepted).length === 0 && attempt < 3) {
      replace = true;
      await context.refresh();
      continue;
    }
    if (accepted.msg_id !== record.id || !positiveSequence(accepted.seq)) throw new Error('Invalid relay acceptance');
    const receipt = saveAcceptance(context, record, requestId, accepted.seq);
    const { room, own, directory, access } = context;
    const entry = sentEntry(directoryMembers(directory)[own].grant, room.id, memberSince(room, own)!, payload, receipt);
    remember(access.state, { ...entry, ...mentionFields(context, payload, room.membership?.epoch ?? 1, true) });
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
  const response = await post(context, 'status', { id: record.id, digest: await wireDigest(record.wire) });
  const delivered = deliveryStatuses(response, record.receipt.seq, record.id, record.expires, addressed);
  return { request_id: id, msg_id: record.id, seq: record.receipt.seq, expires_at: record.expires, recipients: record.receipt.recipients.map((entry) =>
    entry.status === 'skipped' ? entry : { instance_id: entry.instance_id, status: delivered.get(entry.instance_id) }) };
}
