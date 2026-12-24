import type { Payload } from './crypto/pairwise-wire.ts';
import type { MentionFields } from './mentions.ts';
import type { Grant } from './local.ts';
import type { Receipt } from './room-send.ts';

const day = 86_400_000;
const periods = { off: 0, '24h': day, '7d': 7 * day, '30d': 30 * day, forever: Infinity };
export type Retention = keyof typeof periods;
export const defaultRetention: Retention = '24h';
export const historyLimit = 400;
export const historyBytes = 4 * 1024 * 1024;
export type HistoryEntry = Payload & MentionFields & {
  record_type: 'message'; room_id: string; joined: number; seq: number; msg_id: string; at: number;
  sender_instance: string; sender_agent: string; sender_kind: string; co_hosted: boolean;
  outgoing?: true; receipt?: Receipt; unread?: true; pinned?: true;
};
type Mark = { room_id: string; joined: number } & ({ seq: number; pinned: boolean } | { through: number } | { read: number[] });
export type HistoryChange = { clear?: true; retention?: Retention; mark?: Mark };

function validMark(value: unknown): value is Mark {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const mark = value as Mark;
  const count = Object.keys(mark).length;
  if (typeof mark.room_id !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(mark.room_id)
    || !Number.isSafeInteger(mark.joined) || mark.joined <= 0) return false;
  if ('read' in mark) return count === 3 && Array.isArray(mark.read) && mark.read.length > 0
    && mark.read.length <= historyLimit && mark.read.every(seq => Number.isSafeInteger(seq) && seq > 0);
  if ('through' in mark) return count === 3 && Number.isSafeInteger(mark.through) && mark.through > 0;
  return count === 4 && Number.isSafeInteger(mark.seq) && mark.seq > 0 && typeof mark.pinned === 'boolean';
}

// Local bookkeeping only. Never let a mark cross a leave/rejoin boundary or extend retention.
export function markEntry(entry: HistoryEntry, mark: Mark) {
  if (entry.room_id !== mark.room_id || entry.joined !== mark.joined) return false;
  if (!('pinned' in mark)) {
    if (!entry.unread || ('read' in mark ? !mark.read.includes(entry.seq) : entry.seq > mark.through)) return false;
    delete entry.unread;
  } else {
    if (entry.seq !== mark.seq || Boolean(entry.pinned) === mark.pinned) return false;
    if (mark.pinned) entry.pinned = true;
    else delete entry.pinned;
  }
  return true;
}

export function validRetention(value: unknown): value is Retention {
  return typeof value === 'string' && Object.hasOwn(periods, value);
}

export function validChange(value: unknown): value is HistoryChange {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = Object.keys(value);
  return !keys.length || (keys.length === 1 && (
    (keys[0] === 'mark' && 'mark' in value && validMark(value.mark))
    || (keys[0] === 'clear' && 'clear' in value && value.clear === true)
    || (keys[0] === 'retention' && 'retention' in value && validRetention(value.retention))));
}

export function cutoff(retention: Retention, now: number) {
  return retention === 'forever' ? -1 : now - periods[retention];
}

export function historyView(retention: Retention, entries: HistoryEntry[]) {
  return { retention, entries, durationMs: retention === 'forever' ? null : periods[retention] };
}

export function sentEntry(grant: Grant, room: string, joined: number, payload: Payload, receipt: Receipt): HistoryEntry {
  return { ...payload, record_type: 'message', room_id: room, joined, at: Date.now(),
    seq: receipt.seq, msg_id: receipt.msg_id, outgoing: true, receipt,
    sender_instance: grant.instanceId, sender_agent: grant.agentId,
    sender_kind: grant.kind ?? 'agent', co_hosted: grant.coHosted === true };
}

export function validIdleMinutes(value: unknown): value is number {
  return typeof value === 'number' && [1, 5, 10, 15, 30].includes(value);
}
