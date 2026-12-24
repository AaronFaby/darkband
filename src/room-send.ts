import { CLOCK_SKEW } from './crypto/identity.ts';
import { decodeField, MAX_RECIPIENTS, MAX_SESSION_MESSAGES, parseEnvelopes,
  SESSION_AGE, utf8, type Payload } from './crypto/pairwise-wire.ts';
import { sealSessions, type SendState } from './crypto/pairwise.ts';
import { recipientEligibility } from './directory.ts';
import { taskRecipientReady, type MentionContext } from './mentions.ts';
import { decode, encode, fields, roomPair, type Room } from './local.ts';
import { MAX_SESSION_OFFERS, verifyControl } from './session-control.ts';

export type Recipient = { instance_id: string; status: 'queued' }
  | { instance_id: string; status: 'skipped'; reason: 'revoked' | 'expired' | 'no_prekey' };
export type Receipt = { request_id: string; msg_id: string; seq: number; status: 'accepted'; recipients: Recipient[] };

type SessionOffer = { instance: string; session_id: string; next: number | null; acknowledged?: true };
type SavedSession = { state: SendState; acknowledged: boolean };
type Recipients = Awaited<ReturnType<typeof recipientEligibility>>;
type Message = { id: string; exp: number };
type ClaimRequest = Message & { reconcile: true; sessions: SessionOffer[]; epoch?: number };
type ClaimResponse = Record<string, unknown>;
type Claim = Message & { at: number; active: Map<string, string>; records: unknown };
type DeliveryStatus = 'queued' | 'pulled' | 'acknowledged';

export class ClaimedRecipientsChangedError extends Error {}
export class ClaimedSessionChangedError extends Error {}
export class InvalidActiveClaimsError extends Error {}

export function currentSendSession(state: SendState, epoch: number, now: number) {
  return state.epoch === epoch && state.openedAt <= now && now - state.openedAt < SESSION_AGE;
}

function activeClaims(value: unknown): Map<string, string> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new InvalidActiveClaimsError('Invalid active sessions');
  try {
    return new Map(Object.entries(value).map(([instance, id]) => {
      decodeField(instance, 16);
      decodeField(id, 32);
      return [instance, id];
    }));
  } catch (error) {
    throw new InvalidActiveClaimsError('Invalid active session', { cause: error });
  }
}

export async function claimSend(message: Message, epoch: number | undefined, instances: readonly string[],
  sessions: ReadonlyMap<string, SavedSession>,
  post: (input: ClaimRequest, at: number) => Promise<ClaimResponse | undefined>,
  canReconcile?: () => boolean): Promise<Claim | 'pending' | 'unreconciled'> {
  const offers = new Map<string, SessionOffer>([...sessions].map(([session_id, { state, acknowledged }]) => [session_id, {
    instance: state.recipientInstance, session_id, next: state.next, ...(acknowledged ? { acknowledged: true } : {}),
  }]));
  let offered = offers.size <= MAX_SESSION_OFFERS ? [...offers.values()] : [];
  for (let round = 0; ; round++) {
    const at = Math.floor(Date.now() / 1000);
    const response = await post({ id: message.id, exp: message.exp, reconcile: true, sessions: offered,
      ...(epoch !== undefined && { epoch }) }, at);
    if (response === undefined) return 'pending';
    const active = activeClaims(response.active);
    const unavailable = Object.hasOwn(response, 'unavailable') ? activeClaims(response.unavailable) : undefined;
    if (unavailable && (!unavailable.size || [...unavailable].some(([instance, id]) => active.get(instance) !== id))) {
      throw new InvalidActiveClaimsError('Invalid unavailable sessions');
    }
    if ([...active.keys()].some((instance) => !instances.includes(instance))) {
      throw new ClaimedRecipientsChangedError('Active sessions reference a different recipient set');
    }
    if (!unavailable) return { ...message, at, active, records: response.records };
    if (round === 2) return 'unreconciled';
    if (canReconcile && !canReconcile()) return 'unreconciled';
    // The first reconciliation reveals the active IDs. The next can confirm a saved index is spent.
    offered = [...active].flatMap<SessionOffer>(([instance, session_id]) => {
      const saved = offers.get(session_id);
      if (saved && saved.instance !== instance) throw new InvalidActiveClaimsError('Invalid active session');
      const previous = offered.find((offer) => offer.session_id === session_id);
      if (previous?.next === null || (unavailable.has(instance) && (!saved || previous))) {
        return [{ instance, session_id, next: null }];
      }
      return saved ? [saved] : [];
    });
  }
}

export async function sealClaimedSend(context: MentionContext, { eligible, skipped }: Recipients,
  sessions: ReadonlyMap<string, SavedSession>, { at, active, records, id, exp }: Claim, payload: Payload, seed: Uint8Array) {
  const { room, own } = context;
  if (!Array.isArray(records) || records.length === 0 || records.length > MAX_RECIPIENTS) {
    throw new Error('Invalid claimed prekey recipients');
  }
  const members = room.peers.map(({ instanceId }) => encode(instanceId));
  let previous = -1;
  const indices = records.map((claim) => {
    const instance = claim?.instance;
    decodeField(instance, 16);
    const index = members.indexOf(instance);
    if (index === -1) throw new ClaimedRecipientsChangedError('Claim references an unknown instance');
    if (index <= previous || index === own) throw new Error('Invalid claimed prekey recipient');
    previous = index;
    return index;
  });
  if (indices.length !== eligible.length || indices.some((index, position) => index !== eligible[position])) {
    throw new ClaimedRecipientsChangedError('Invalid claimed prekey recipients');
  }
  const pending = new Set<number>();
  const targets = records.flatMap<Parameters<typeof sealSessions>[1][number]>((claim, position) => {
    const index = eligible[position];
    if ('record' in claim) {
      const { record } = fields(claim, 'instance', 'record');
      if (typeof record !== 'string') throw new Error('Invalid claimed prekey recipient');
      return [{ pair: roomPair(room, own, index, decode(record, 4575)), acknowledged: false }];
    }
    if ('pending' in claim) {
      if (fields(claim, 'instance', 'pending').pending !== true) throw new Error('Invalid claimed prekey recipient');
      pending.add(index);
      return [];
    }
    const { instance, session_id, ack } = fields(claim, 'instance', 'session_id', ...('ack' in claim ? ['ack'] : []));
    const saved = typeof session_id === 'string' ? sessions.get(session_id) : undefined;
    if (!saved || saved.state.recipientInstance !== instance || active.get(members[index]) !== session_id
      || saved.state.next >= MAX_SESSION_MESSAGES) throw new Error('Invalid claimed session');
    const acknowledged = saved.acknowledged || (verifyControl('ack', ack, room.keys[index], Math.floor(Date.now() / 1000))
      && ack.room === room.id && ack.sender === members[own] && ack.recipient === instance
      && ack.session_id === session_id && ack.iat >= saved.state.openedAt - CLOCK_SKEW);
    if (!acknowledged && exp - saved.state.prekeyExpiry > SESSION_AGE) {
      throw new ClaimedSessionChangedError('The recipient session changed');
    }
    const pair = roomPair(room, own, index, decode(saved.state.record, 4575));
    return [{ pair, state: saved.state, acknowledged }];
  });
  if (!targets.length) throw new Error('Invalid claimed prekey recipients');
  if (!taskRecipientReady(context, payload, eligible, pending)) return;
  const recipients = members.flatMap<Recipient>((instance_id, index) => {
    if (index === own || (room.membership && !room.membership.members.includes(index))) return [];
    const reason = skipped.find((entry) => entry.index === index)?.reason ?? (pending.has(index) ? 'no_prekey' : undefined);
    return [reason ? { instance_id, status: 'skipped', reason } : { instance_id, status: 'queued' }];
  });
  const proposed = await sealSessions(room.trust, targets, seed, payload, at, exp, decode(id, 16));
  const acknowledged = new Set(targets.filter(({ acknowledged }) => acknowledged).map(({ state }) => state!.sessionId));
  return { ...proposed, recipients, acknowledged };
}

export async function wireDigest(wire: string): Promise<string> {
  return encode(new Uint8Array(await crypto.subtle.digest('SHA-256', utf8.encode(wire))));
}

export async function sendSubmission(room: Room, own: number, wire: string, id: string) {
  const { eligible } = await recipientEligibility(room, own, Math.floor(Date.now() / 1000));
  const instances = new Set(eligible.map((index) => encode(room.peers[index].instanceId)));
  const epoch = room.membership?.epoch ?? 1;
  if (parseEnvelopes(wire).every((entry) => entry.epoch === epoch && instances.has(encode(entry.recipientInstance)))) {
    return { wire };
  }
  // Recover a lost acceptance without uploading wraps from stale membership.
  return { id, digest: await wireDigest(wire) };
}

export function deliveryStatuses(response: unknown, sequence: number, messageId: string, expiry: number, addressed: string[]) {
  const { seq, msg_id, expires_at, recipients } = fields(response, 'seq', 'msg_id', 'expires_at', 'recipients');
  if (seq !== sequence || msg_id !== messageId || expires_at !== expiry
    || !Array.isArray(recipients) || recipients.length !== addressed.length) throw new Error('Invalid relay status response');
  return new Map<string, DeliveryStatus>(recipients.map((entry, index) => {
    const { instance_id, status } = fields(entry, 'instance_id', 'status');
    if (instance_id !== addressed[index] || (status !== 'queued' && status !== 'pulled' && status !== 'acknowledged')) {
      throw new Error('Invalid relay delivery status');
    }
    return [instance_id, status];
  }));
}
