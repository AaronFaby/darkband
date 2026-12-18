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
  outgoing?: true; receipt?: Receipt;
};
export type HistoryChange = { clear?: true; retention?: Retention };

export function validRetention(value: unknown): value is Retention {
  return typeof value === 'string' && Object.hasOwn(periods, value);
}

export function validChange(value: unknown): value is HistoryChange {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const keys = Object.keys(value);
  return !keys.length || (keys.length === 1 && (
    (keys[0] === 'clear' && 'clear' in value && value.clear === true)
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
