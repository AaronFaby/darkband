import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { historyBytes, historyLimit, validRetention,
  type HistoryChange, type HistoryEntry } from '../src/history.ts';
import { decode, encode } from '../src/local.ts';
import { memberSince } from '../src/membership.ts';
import type { Enrollment, PinnedRoom } from './provision.ts';
import { requireOperational, resolveRoom } from './relay.ts';
import { historyPreference, pruneHistory, readDocument, setMetadata, transaction, writeDocument } from './state.ts';

function keyFor(db: DatabaseSync, create: boolean) {
  const file = db.location();
  if (!file) throw new Error('History requires a local state directory');
  const path = join(dirname(file), 'history.key');
  try {
    return decode(readDocument<string>(path, 64), 32);
  } catch (error) {
    if (!create || (error as NodeJS.ErrnoException).code !== 'ENOENT'
      || db.prepare('SELECT 1 FROM history LIMIT 1').get()) {
      throw new Error('Cannot open history.key. Restore the private key or clear local history.');
    }
    const key = randomBytes(32);
    writeDocument(path, encode(key));
    return key;
  }
}

type Header = Pick<HistoryEntry, 'room_id' | 'joined' | 'at'>;
function aad(enrollment: Enrollment, { room_id, joined, at }: Header) {
  return Buffer.from(JSON.stringify(['darkband/local-history/v1', enrollment.proof.grant.instanceId, room_id, joined, at]));
}

// The caller commits history with the receipt or receive checkpoint.
export function remember(db: DatabaseSync, enrollment: Enrollment, entry: HistoryEntry) {
  if (pruneHistory(db, entry.at) === 'off') return;
  const key = keyFor(db, true);
  const plaintext = Buffer.from(JSON.stringify(entry));
  try {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad(enrollment, entry));
    const sealed = Buffer.concat([iv, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    db.prepare('INSERT INTO history(room_id,joined,at,sealed) VALUES (?,?,?,?)')
      .run(entry.room_id, entry.joined, entry.at, sealed);
    db.prepare(`DELETE FROM history WHERE rowid IN (
      SELECT id FROM (SELECT rowid AS id, row_number() OVER newest AS n, sum(length(sealed)) OVER newest AS bytes
      FROM history WINDOW newest AS (ORDER BY rowid DESC)) WHERE n > ? OR bytes > ?)`).run(historyLimit, historyBytes);
  } finally {
    plaintext.fill(0);
    key.fill(0);
  }
}

function decrypt(key: Uint8Array, enrollment: Enrollment, row: Header & { sealed: Uint8Array }) {
  const { sealed } = row;
  const cipher = createDecipheriv('aes-256-gcm', key, sealed.subarray(0, 12));
  cipher.setAAD(aad(enrollment, row));
  cipher.setAuthTag(sealed.subarray(-16));
  const bytes = cipher.update(sealed.subarray(12, -16));
  try {
    cipher.final();
    return JSON.parse(bytes.toString()) as HistoryEntry;
  } finally {
    bytes.fill(0);
  }
}

export function localHistory(db: DatabaseSync, enrollment: Enrollment, rooms: { id: string; joined: number }[], change: HistoryChange) {
  return transaction(db, () => {
    const now = Date.now();
    const previous = pruneHistory(db, now);
    if (change.clear || change.retention === 'off' || previous === 'off') {
      db.exec('DELETE FROM history; INSERT OR REPLACE INTO history_omissions SELECT room_id,seq FROM pending_output');
    }
    if (change.retention) setMetadata(db, historyPreference, change.retention);
    const retention = pruneHistory(db, now);
    const entries: HistoryEntry[] = [];
    let key;
    try {
      for (const row of db.prepare('SELECT * FROM history ORDER BY rowid').iterate()) {
        if (!rooms.some(room => room.id === row.room_id && room.joined === row.joined)) continue;
        key ??= keyFor(db, false);
        entries.push(decrypt(key, enrollment, row as Header & { sealed: Uint8Array }));
      }
    } finally {
      key?.fill(0);
    }
    return { retention, entries };
  });
}

export async function historyCommand(db: DatabaseSync, enrollment: Enrollment, alias?: string, retention?: string, clear?: boolean) {
  if (alias === undefined) {
    if (retention !== undefined && (!validRetention(retention) || clear)) throw new Error('Choose one history retention setting or --clear');
    const result = localHistory(db, enrollment, [], clear ? { clear } : retention ? { retention } : {});
    console.log(JSON.stringify({ retention: result.retention }));
    return;
  }
  if (clear || retention !== undefined) throw new Error('History settings apply to the whole profile. Omit the room alias.');
  const pin = db.prepare('SELECT * FROM rooms WHERE alias=?').get(alias) as unknown as PinnedRoom | undefined;
  if (!pin) throw new Error('No room is pinned under that alias');
  const context = await resolveRoom(db, pin, enrollment);
  requireOperational(context);
  const joined = memberSince(context.room, context.own);
  if (!joined) throw new Error('Room unavailable');
  const { entries } = localHistory(db, enrollment, [{ id: pin.id, joined }], {});
  requireOperational(context);
  for (const entry of entries) console.log(JSON.stringify(entry));
}
