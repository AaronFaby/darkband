import { certificateMetadata, CLOCK_SKEW } from '../../src/crypto/identity.ts';
import type { Pair, Payload, ReceiveState, SendState } from '../../src/crypto/pairwise.ts';
import { signPrekey } from '../../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../../src/crypto/xwing.ts';
import { authenticate, decode, encode, type Room } from '../../src/local.ts';
import type { SessionControl } from '../../src/session-control.ts';
import { AccessDenied, browserPost, BrowserResponseError, type Access } from './access.ts';

export const DAY = 86400;
export const SESSION_AGE = 30 * DAY;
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

export type Recipient = { instance_id: string; status: 'queued' }
  | { instance_id: string; status: 'skipped'; reason: 'revoked' | 'expired' | 'no_prekey' };
export type Receipt = { request_id: string; msg_id: string; seq: number; status: 'accepted'; recipients: Recipient[] };
export type SendRecord = {
  digest: string; id: string; expires: number; wire?: string; recipients?: Recipient[]; receipt?: Receipt;
};
type Prekey = { record: string; seed: string; validFrom: number; expires: number; fallback: boolean;
  published?: true; retired?: true };
export type InboxRecord = { record_type: 'expired_gap'; room_id: string; from_seq: number; to_seq: number }
  | (Payload & { record_type: 'message'; room_id: string; seq: number; msg_id: string; sender_instance: string;
    sender_agent: string; sender_kind: string; co_hosted: boolean });
export type MessageState = {
  room: string;
  cursor: number;
  pending?: { ack: string; seq: number; record: InboxRecord };
  prekeys: Record<string, Prekey>;
  sends: Record<string, SendRecord>;
  outgoing: Record<string, { state: SendState; acknowledged: boolean; openingExpiry?: number; acceptedSeq?: number }>;
  incoming: Record<string, Record<string, ReceiveState>>;
  seen: Record<string, number>;
  sessionAcks: Record<string, { statement: SessionControl; posted?: true }>;
};

export type Context = NonNullable<Awaited<ReturnType<Access['refresh']>>> & {
  access: Access; state: MessageState; save: () => Promise<void>;
};

export function requireCurrent({ access, room, own }: Context) {
  access.signal.throwIfAborted();
  const now = nowSeconds();
  if (now >= certificateMetadata(room.peers[own].chain.instance).expiresAt) throw new AccessDenied('Your certificate expired.');
  if (now >= room.cutoff) throw new MessageError('The signed revocation list has expired. Try again shortly.', 503);
}

type Operation = 'publish' | 'claim' | 'send' | 'status' | 'pull' | 'ack' | 'session-ack';
export async function post(context: Context, operation: Operation, input: object, at = nowSeconds()) {
  requireCurrent(context);
  const { access, room } = context;
  const path = `/v1/${room.id}/${operation}`;
  const body = JSON.stringify(input);
  const auth = await authenticate(path, body, access.instance, access.seed, at);
  requireCurrent(context);
  const response = await browserPost(path, { auth, body }, access.signal);
  requireCurrent(context);
  return response;
}

export async function expectOK(context: Context, operation: 'ack' | 'session-ack', input: object) {
  if ((await post(context, operation, input)).ok !== true) throw new Error('Invalid relay acknowledgment');
}

export function pairFor(room: Room, sender: number, recipient: number, record: string): Pair {
  return {
    room: decode(room.id, 32), epoch: 1, strict: room.strict,
    allowCoHosted: room.allowCoHosted === true, allowHumans: room.allowHumans === true,
    sender: room.peers[sender], recipient: room.peers[recipient], prekey: decode(record, 4575),
  };
}

export async function prune({ state, save }: Context, now = nowSeconds()) {
  let changed = false;
  const remove = <T>(records: Record<string, T>, expired: (value: T) => boolean) => {
    for (const [id, value] of Object.entries(records)) {
      if (!expired(value)) continue;
      delete records[id];
      changed = true;
    }
  };
  remove(state.prekeys, (value) => value.expires <= now - SESSION_AGE);
  remove(state.sends, (value) => value.expires <= now);
  remove(state.outgoing, ({ state }) => state.openedAt <= now - SESSION_AGE);
  for (const sessions of Object.values(state.incoming)) {
    remove(sessions, (value) => value.openedAt <= now - 2 * SESSION_AGE);
  }
  remove(state.seen, (expires) => expires <= now);
  remove(state.sessionAcks, ({ statement }) => statement.exp <= now);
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
