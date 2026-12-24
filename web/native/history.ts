import { markEntry, cutoff, defaultRetention, historyBytes, historyLimit, type HistoryChange, type HistoryEntry, type Retention } from '../../src/history.ts';
import type { Access } from './access.ts';
import type { MessageState } from './room-state.ts';

type State = Access['state'];
type History = { retention: Retention; entries: HistoryEntry[] };

function history(state: State): History {
  return state.history ??= { retention: defaultRetention, entries: [] };
}

export function pruneHistory(state: State, now = Date.now(), forgetRoom?: string) {
  if (!state.history) return false;
  const saved = history(state);
  const oldest = cutoff(saved.retention, now);
  const kept = saved.entries.filter(e => e.at > oldest && e.at <= now && e.room_id !== forgetRoom);
  if (kept.length === saved.entries.length) return false;
  saved.entries = kept;
  return true;
}

// Persist in the same encrypted vault write as the receipt or receive checkpoint.
export function remember(state: State, entry: HistoryEntry) {
  const saved = history(state);
  if (saved.retention === 'off') return;
  pruneHistory(state, entry.at);
  const entries = saved.entries;
  const encoder = new TextEncoder();
  if (encoder.encode(JSON.stringify(entry)).length > historyBytes) return;
  entries.push(entry);
  let bytes = 0;
  for (let i = entries.length - 1; i >= 0; --i) {
    bytes += encoder.encode(JSON.stringify(entries[i])).length;
    if (bytes > historyBytes || entries.length - i > historyLimit) {
      entries.splice(0, i + 1);
      break;
    }
  }
}

export function changeHistory(state: State, change: HistoryChange, rooms: MessageState[]) {
  const saved = history(state);
  const now = Date.now();
  // Apply the previous window before extending it.
  let changed = pruneHistory(state, now);
  if (change.mark) {
    const entries = saved.entries.map(entry => {
      const updated = { ...entry };
      if (!markEntry(updated, change.mark!)) return entry;
      changed = true;
      return updated;
    });
    if (changed) {
      const encoder = new TextEncoder();
      if (entries.reduce((n, e) => n + encoder.encode(JSON.stringify(e)).length, 0) > historyBytes) throw new Error('Local history full');
      saved.entries = entries;
    }
  }
  if (change.clear || change.retention === 'off' || (saved.retention === 'off' && change.retention)) {
    saved.entries = [];
    for (const room of rooms) if (room.pending) room.pending.omitHistory = true;
    changed = true;
  }
  if (change.retention) {
    saved.retention = change.retention;
    pruneHistory(state, now);
    changed = true;
  }
  return { ...saved, changed };
}
