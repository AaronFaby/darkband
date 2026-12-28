import { PROJECT_LIST_BYTES } from '../../src/membership.ts';
import type { MentionFields } from '../../src/mentions.ts';
import { certificateMetadata, CLOCK_SKEW } from '../../src/crypto/identity.ts';
import { SESSION_AGE, utf8 } from '../../src/crypto/pairwise-wire.ts';
import type { Pair, Payload, ReceiveState, SendState } from '../../src/crypto/pairwise.ts';
import { signPrekey } from '../../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../../src/crypto/xwing.ts';
import { authenticate, decode, encode, roomPair, type Room } from '../../src/local.ts';
import type { Receipt, Recipient } from '../../src/room-send.ts';
import type { SessionControl } from '../../src/session-control.ts';
import { AccessDenied, browserPost, BrowserResponseError, type Access } from './access.ts';

export const DAY = 86400;
export { SESSION_AGE };
export const nowSeconds = () => Math.floor(Date.now() / 1000);
export const randomId = () => encode(crypto.getRandomValues(new Uint8Array(16)));
export const positiveSequence = (value: unknown): value is number =>
  typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
export const hash = async (value: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest('SHA-256', value));
export const digest = async (value: string) => encode(await hash(new TextEncoder().encode(value)));

export class MessageError extends Error {
  readonly status: number;
  constructor(message: string, status = 400) {
    super(message);
    this.status = status;
  }
}

export type { Receipt, Recipient };
export type SendRecord = {
  fileKey?: string;
  digest: string; id: string; expires: number; wire?: string; recipients?: Recipient[]; receipt?: Receipt;
};
type Prekey = { record: string; seed: string; validFrom: number; expires: number; fallback: boolean;
  published?: true; retired?: true };
export type InboxRecord = { record_type: 'expired_gap'; room_id: string; from_seq: number; to_seq: number }
  | (Payload & MentionFields & { record_type: 'message'; room_id: string; seq: number; msg_id: string; sender_instance: string;
    sender_agent: string; sender_kind: string; co_hosted: boolean });
export type MessageState = {
  room: string;
  cursor: number;
  pending?: { omitHistory?: true; ack: string; seq: number; record: InboxRecord };
  prekeys: Record<string, Prekey>;
  sends: Record<string, SendRecord>;
  outgoing: Record<string, { state: SendState; acknowledged: boolean; openingExpiry?: number; acceptedSeq?: number }>;
  incoming: Record<string, Record<string, ReceiveState>>;
  seen: Record<string, number>;
  sessionAcks: Record<string, { statement: SessionControl; posted?: true }>;
  quarantined?: Record<string, number>;
};

export type Context = NonNullable<Awaited<ReturnType<Access['refresh']>>> & {
  access: Access; state: MessageState; save: () => Promise<void>; refresh: () => Promise<boolean>;
};

export function requireCurrent({ access, room, own }: Context) {
  access.signal.throwIfAborted();
  const now = nowSeconds();
  if (now >= certificateMetadata(room.peers[own].chain.instance).expiresAt) throw new AccessDenied('Your certificate expired.');
  if (now >= room.cutoff) throw new MessageError('The signed revocation list has expired. Try again shortly.', 503);
}

type Operation = 'presence' | 'files' | 'publish' | 'claim' | 'send' | 'status' | 'pull' | 'ack' | 'session-ack' | 'rooms' | 'membership';
export async function post(context: Context, operation: Operation, input: object, at = nowSeconds()) {
  requireCurrent(context);
  const { access, room } = context;
  const path = `/v1/${room.id}/${operation}`;
  const body = JSON.stringify(input);
  const auth = await authenticate(path, body, access.instance, access.seed, at);
  requireCurrent(context);
  const response = await browserPost(path, { auth, body }, access.signal, operation === 'rooms' ? PROJECT_LIST_BYTES : undefined);
  requireCurrent(context);
  return response;
}

export async function expectOK(context: Context, operation: 'ack' | 'session-ack', input: object) {
  if ((await post(context, operation, input)).ok !== true) throw new Error('Invalid relay acknowledgment');
}

export function pairFor(room: Room, sender: number, recipient: number, record: string, epoch: number): Pair {
  return roomPair(room, sender, recipient, decode(record, 4575), epoch);
}

export const MAX_RECEIVE_RECORDS_PER_SENDER = 4096;
export const MAX_RECEIVE_RECORDS = 8192;
export const MAX_RECEIVE_BYTES_PER_SENDER = 1024 * 1024;
export const MAX_RECEIVE_BYTES = 2 * MAX_RECEIVE_BYTES_PER_SENDER;

type ReceiveRecords = Pick<MessageState, 'incoming' | 'seen' | 'sessionAcks' | 'quarantined'>;

function senderKey(key: string) {
  const separator = key.indexOf(':');
  return separator < 0 ? undefined : key.slice(0, separator);
}

function receiveSenders(state: ReceiveRecords) {
  const senders = new Set(Object.keys(state.incoming));
  for (const key in state.seen) {
    const sender = senderKey(key);
    if (sender) senders.add(sender);
  }
  for (const key in state.sessionAcks) {
    const sender = senderKey(key);
    if (sender) senders.add(sender);
  }
  return senders;
}

function receiveCount(state: ReceiveRecords, sender?: string) {
  const prefix = sender === undefined ? undefined : sender + ':';
  const quarantined = state.quarantined ?? {};
  let count = 0;
  for (const id in state.incoming) {
    if (sender !== undefined && id !== sender) continue;
    for (const session in state.incoming[id]) count++;
  }
  for (const key in state.seen) if (prefix === undefined || key.startsWith(prefix)) count++;
  for (const key in state.sessionAcks) if (prefix === undefined || key.startsWith(prefix)) count++;
  for (const id in quarantined) if (sender === undefined || id === sender) count++;
  return count;
}

function receiveBytes(state: ReceiveRecords, sender?: string, limit = Infinity) {
  const prefix = sender === undefined ? undefined : sender + ':';
  const quarantined = state.quarantined ?? {};
  // Encoding entries as tuples conservatively includes their JSON object separators without building one aggregate string.
  let bytes = 128;
  const add = (value: unknown) => {
    bytes += utf8.encode(JSON.stringify(value)).byteLength;
    return bytes <= limit;
  };
  for (const id in state.incoming) {
    if (sender !== undefined && id !== sender) continue;
    if (!add(id)) return bytes;
    for (const session in state.incoming[id]) {
      if (!add([session, state.incoming[id][session]])) return bytes;
    }
  }
  for (const key in state.seen) {
    if ((prefix === undefined || key.startsWith(prefix)) && !add([key, state.seen[key]])) return bytes;
  }
  for (const key in state.sessionAcks) {
    // Reserve the posted flag before the acknowledgment goes to the relay.
    if ((prefix === undefined || key.startsWith(prefix)) && !add([key, { ...state.sessionAcks[key], posted: true }])) return bytes;
  }
  for (const id in quarantined) {
    if ((sender === undefined || id === sender) && !add([id, quarantined[id]])) return bytes;
  }
  return bytes;
}

function senderOverLimit(state: ReceiveRecords, sender: string) {
  return receiveCount(state, sender) > MAX_RECEIVE_RECORDS_PER_SENDER
    || receiveBytes(state, sender, MAX_RECEIVE_BYTES_PER_SENDER) > MAX_RECEIVE_BYTES_PER_SENDER;
}

export function receiveLimit(state: MessageState, sender: string, message: string, session: string,
  snapshot: ReceiveState, expires: number, ack?: SessionControl) {
  const controlKey = sender + ':' + session;
  const projected: ReceiveRecords = {
    incoming: { ...state.incoming, [sender]: { ...state.incoming[sender], [session]: snapshot } },
    seen: { ...state.seen, [sender + ':' + message]: expires },
    sessionAcks: ack ? { ...state.sessionAcks, [controlKey]: { statement: ack } } : state.sessionAcks,
    quarantined: state.quarantined,
  };
  if (senderOverLimit(projected, sender)) return 'sender';
  if (receiveCount(projected) > MAX_RECEIVE_RECORDS ||
    receiveBytes(projected, undefined, MAX_RECEIVE_BYTES) > MAX_RECEIVE_BYTES) return 'room';
}

export function quarantineReceiveSender(state: MessageState, sender: string, until: number) {
  const prefix = sender + ':';
  let expires = Math.max(until, state.quarantined?.[sender] ?? 0);
  const sessions = state.incoming[sender] ?? {};
  for (const id in sessions) {
    expires = Math.max(expires, sessions[id].openedAt + 2 * SESSION_AGE);
  }
  for (const key in state.seen) {
    if (key.startsWith(prefix)) {
      expires = Math.max(expires, state.seen[key]);
      delete state.seen[key];
    }
  }
  for (const key in state.sessionAcks) {
    if (key.startsWith(prefix)) {
      expires = Math.max(expires, state.sessionAcks[key].statement.exp);
      delete state.sessionAcks[key];
    }
  }
  delete state.incoming[sender];
  (state.quarantined ??= {})[sender] = expires;
}

function removeExpired<T>(records: Record<string, T>, expired: (value: T) => boolean) {
  let changed = false;
  for (const id in records) {
    if (!expired(records[id])) continue;
    delete records[id];
    changed = true;
  }
  return changed;
}

function expireReceiveState(state: MessageState, now: number) {
  let changed = false;
  for (const [sender, sessions] of Object.entries(state.incoming)) {
    if (removeExpired(sessions, (value) => value.openedAt <= now - 2 * SESSION_AGE)) changed = true;
    if (Object.keys(sessions).length === 0) {
      delete state.incoming[sender];
      changed = true;
    }
  }
  if (removeExpired(state.seen, (expires) => expires <= now)) changed = true;
  if (removeExpired(state.sessionAcks, ({ statement }) => statement.exp <= now)) changed = true;
  if (state.quarantined && removeExpired(state.quarantined, (expires) => expires <= now)) changed = true;
  return changed;
}

export function pruneReceiveState(state: MessageState, now = nowSeconds()) {
  let changed = expireReceiveState(state, now);
  for (const sender of receiveSenders(state)) {
    if (!senderOverLimit(state, sender)) continue;
    quarantineReceiveSender(state, sender, now);
    changed = true;
  }
  for (;;) {
    const count = receiveCount(state);
    const overCount = count > MAX_RECEIVE_RECORDS;
    if (!overCount && receiveBytes(state, undefined, MAX_RECEIVE_BYTES) <= MAX_RECEIVE_BYTES) break;
    const measure = overCount ? receiveCount : receiveBytes;
    const sender = [...receiveSenders(state)].map((id) => ({ id, size: measure(state, id) }))
      .sort((a, b) => b.size - a.size)[0]?.id;
    if (!sender) break;
    quarantineReceiveSender(state, sender, now);
    changed = true;
  }
  return changed;
}

export async function prune({ state, save }: Context, now = nowSeconds()) {
  let changed = expireReceiveState(state, now);
  if (removeExpired(state.prekeys, (value) => value.expires <= now - SESSION_AGE)) changed = true;
  if (removeExpired(state.sends, (value) => value.expires <= now)) changed = true;
  if (removeExpired(state.outgoing, ({ state }) => state.openedAt <= now - SESSION_AGE)) changed = true;
  if (changed) await save();
}

const POOL = 100;

async function publish(context: Context, keys: Prekey[], retired: string[] = []) {
  const { ok, available } = await post(context, 'publish', {
    manifest: context.directory.manifest,
    records: keys.map(({ record }) => record),
    ...(retired.length > 0 ? { withdraw: retired } : {}),
  });
  if (ok !== true || typeof available !== 'number' || !Number.isSafeInteger(available) || available < 0 || available > POOL) {
    throw new Error('Invalid relay prekey response');
  }
  return available;
}

async function stageKeys(context: Context, slots: { validFrom: number; expires: number }[], fallback: boolean) {
  const keys: [string, Prekey][] = [];
  for (const { validFrom, expires } of slots) {
    requireCurrent(context);
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    try {
      const id = encode(await hash(publicKey));
      requireCurrent(context);
      const record = encode(await signPrekey(publicKey, fallback ? 'fallback' : 'one-time', validFrom, expires, context.access.seed));
      const key = { record, seed: encode(secretKey), validFrom, expires, fallback };
      keys.push([id, key]);
    } finally {
      secretKey.fill(0);
    }
  }
  if (keys.length) {
    requireCurrent(context);
    for (const [id, key] of keys) context.state.prekeys[id] = key;
    await context.save();
  }
  return keys.map(([, key]) => key);
}

async function publishKeys(context: Context, keys: Prekey[], retired: string[] = []) {
  let available;
  try {
    available = await publish(context, keys, retired);
  } catch (error) {
    if (!(error instanceof BrowserResponseError && error.status === 400 && error.code === 'expired_prekey')) throw error;
    const active = keys.filter(({ expires }) => expires > nowSeconds() + CLOCK_SKEW);
    if (active.length === keys.length) throw error;
    available = await publish(context, active, retired);
  }
  for (const key of keys) key.published = true;
  for (const id of retired) context.state.prekeys[id].published = true;
  if (keys.length || retired.length) await context.save();
  return available;
}

export async function refill(context: Context) {
  const { room, state } = context;
  const now = nowSeconds();
  const validFrom = Math.max(0, now - CLOCK_SKEW);
  const available = await publishKeys(context, Object.values(state.prekeys)
    .filter((key) => !key.fallback && !key.published && key.expires > now).slice(0, POOL));
  if (available < 20) {
    const slots = Array.from({ length: POOL - available }, () => ({ validFrom, expires: validFrom + SESSION_AGE }));
    await publishKeys(context, await stageKeys(context, slots, false));
  }
  if (room.strict) return;

  const fallback = Object.entries(state.prekeys).filter(([, key]) => key.fallback);
  const active = fallback.filter(([, key]) => key.expires > now && !key.retired);
  const slots = new Map(fallback.filter(([, key]) => key.expires > now)
    .map(([, key]) => [key.validFrom, { validFrom: key.validFrom, expires: key.expires }]));
  const covered = new Set(active.map(([, key]) => key.validFrom));
  const missing = [...slots.values()].filter(({ validFrom }) => !covered.has(validFrom));
  let start = Math.max(validFrom, ...fallback.map(([, key]) => key.expires));
  for (let i = slots.size; i < room.fallbackDays; i++) {
    missing.push({ validFrom: start, expires: start + DAY });
    start += DAY;
  }
  const keys = [...active.filter(([, key]) => !key.published).map(([, key]) => key), ...await stageKeys(context, missing, true)];
  const retired = fallback.flatMap(([id, key]) => key.retired && !key.published && key.expires > now ? [id] : []);
  if (keys.length || retired.length) await publishKeys(context, keys, retired);
}

export function transferProgress(direction: string, completed: number, total: number) {
  if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent('darkband-transfer', { detail: { direction, completed, total } }));
}
