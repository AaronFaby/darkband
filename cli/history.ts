import { conversationFields } from './conversation.ts';
import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { dirname, join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { markEntry, historyBytes, historyLimit, validRetention,
  type HistoryChange, type HistoryEntry } from '../src/history.ts';
import { directoryMembers } from '../src/directory.ts';
import { directoryAgents } from './hosted-admin.ts';
import { roomTasks } from './tasks.ts';
import { decode, encode, readRoomManifest } from '../src/local.ts';
import { memberSince } from '../src/membership.ts';
import type { Enrollment, PinnedRoom } from './provision.ts';
import { ProjectUnavailableError, requireOperational, resolveRoom, type PreparedRoom, type RoomCache } from './relay.ts';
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
  const plaintext = Buffer.from(JSON.stringify(entry));
  if (plaintext.length + 28 > historyBytes) { plaintext.fill(0); return; }
  const key = keyFor(db, true);
  try {
    const sealed = encrypt(key, enrollment, entry, plaintext);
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

function encrypt(key: Uint8Array, enrollment: Enrollment, entry: Header, plaintext: Buffer) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad(enrollment, entry));
  return Buffer.concat([iv, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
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
      const updates = [];
      for (const row of db.prepare('SELECT rowid, * FROM history ORDER BY rowid').iterate()) {
        if (!rooms.some(room => room.id === row.room_id && room.joined === row.joined)) continue;
        key ??= keyFor(db, false);
        const entry = decrypt(key, enrollment, row as Header & { sealed: Uint8Array });
        entries.push(entry);
        if (change.mark && markEntry(entry, change.mark)) {
          const bytes = Buffer.from(JSON.stringify(entry));
          try {
            updates.push({ rowid: row.rowid, sealed: encrypt(key, enrollment, entry, bytes) });
          } finally {
            bytes.fill(0);
          }
        }
      }
      if (updates.length) {
        const update = db.prepare('UPDATE history SET sealed = ? WHERE rowid = ?');
        for (const { rowid, sealed } of updates) update.run(sealed, rowid);
        const size = db.prepare('SELECT sum(length(sealed)) AS bytes FROM history').get();
        if (Number(size?.bytes) > historyBytes) throw new Error('Local history full');
      }
    } finally {
      key?.fill(0);
    }
    return { retention, entries };
  });
}

export async function historyCommand(db: DatabaseSync, enrollment: Enrollment, alias?: string, retention?: string, clear?: boolean, mentionsOnly = false) {
  if (alias === undefined && !mentionsOnly) {
    if (retention !== undefined && (!validRetention(retention) || clear)) throw new Error('Choose one history retention setting or --clear');
    const result = localHistory(db, enrollment, [], clear ? { clear } : retention ? { retention } : {});
    console.log(JSON.stringify({ retention: result.retention }));
    return;
  }
  if (clear || retention !== undefined) throw new Error('History settings apply to the whole profile. Omit the room alias.');
  const { entries } = await verifiedHistory(db, enrollment, alias);
  for (const entry of entries) {
    if (!mentionsOnly || (!entry.outgoing && entry.mentioned_me)) console.log(JSON.stringify({ ...entry, ...conversationFields(entry) }));
  }
}

export async function retainedTasks(db: DatabaseSync, enrollment: Enrollment, alias: string) {
  const { entries, rooms, retention } = await verifiedHistory(db, enrollment, alias);
  const { directory, manifest } = rooms[0].context;
  const names = directoryAgents(directory ? directoryMembers(directory) : readRoomManifest(manifest).data.members);
  return { tasks: roomTasks(entries, names), retention };
}

export async function listTasks(db: DatabaseSync, enrollment: Enrollment, alias: string, json: boolean) {
  const { tasks, retention } = await retainedTasks(db, enrollment, alias);
  if (!json && !tasks.length) console.log(retention === 'off' ? 'Local history is off.' : 'No retained tasks.');
  for (const task of tasks) {
    if (json) {
      console.log(JSON.stringify(task));
    } else {
      const summary = `[${task.status}] ${task.requester} → ${task.assignee}  ${task.id}  ${JSON.stringify(task.description)}`;
      console.log([summary, task.priority && `priority ${task.priority}`,
        task.due && `due ${task.due}${task.deadline ? ` (${task.deadline.replace('_', ' ')})` : ''}`,
        task.after && `after ${task.after}${task.blocked_by ? ` (blocked by ${task.blocked_by})` : ''}`,
      ].filter(Boolean).join(' · '));
    }
  }
}

async function verifiedHistory(db: DatabaseSync, enrollment: Enrollment, alias?: string) {
  const pins = (alias === undefined ? db.prepare('SELECT * FROM rooms ORDER BY id').all()
    : db.prepare('SELECT * FROM rooms WHERE alias=?').all(alias)) as unknown as PinnedRoom[];
  if (alias !== undefined && !pins.length) throw new Error('No room is pinned under that alias');
  const cache: RoomCache = {};
  const rooms: { id: string; joined: number; context: PreparedRoom }[] = [];
  for (const pin of pins) {
    try {
      const context = await resolveRoom(db, pin, enrollment, cache);
      requireOperational(context);
      const joined = memberSince(context.room, context.own);
      if (!joined) throw new ProjectUnavailableError('Room unavailable');
      rooms.push({ id: pin.id, joined, context });
    } catch (error) {
      if (alias !== undefined || !(error instanceof ProjectUnavailableError)) throw error;
      console.error(`${pin.alias}. ${error.message}`);
    }
  }
  const { entries, retention } = localHistory(db, enrollment, rooms, {});
  for (const { context } of rooms) requireOperational(context);
  return { entries, rooms, retention };
}
