import {
  closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync,
  realpathSync, unlinkSync, writeFileSync, type Stats,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { SESSION_AGE } from '../src/crypto/pairwise-wire.ts';
import { cutoff as historyCutoff, defaultRetention, validRetention, type Retention } from '../src/history.ts';

export { SESSION_AGE };

const owner = process.getuid?.();
const mask = 0o7777;
const readLimit = 262144;

function requireOwnerFile(info: Stats, privateLinks: boolean) {
  if (!info.isFile() || info.uid !== owner || (info.mode & mask) !== 0o600
    || (privateLinks && info.nlink !== 1)) {
    throw new Error('Expected an owner-only regular file with mode 0600');
  }
}

function hasCode(error: unknown, code: string): boolean {
  return error instanceof Error && (error as NodeJS.ErrnoException).code === code;
}

export function directory(path: string, create = false, privateMode = false): string {
  if (owner === undefined) throw new Error('The local CLI requires POSIX file ownership');
  const absolute = resolve(path);
  const parent = dirname(absolute);
  if (absolute === parent) {
    if (privateMode) throw new Error('Expected an owner-only directory with mode 0700');
    return absolute;
  }
  const name = join(directory(parent, create), basename(absolute));
  if (create) {
    try { mkdirSync(name, { mode: 0o700 }); }
    catch (error) { if (!hasCode(error, 'EEXIST')) throw error; }
  }
  const info = lstatSync(name);
  if (info.isSymbolicLink() && !privateMode && info.uid === 0) {
    return directory(realpathSync(name));
  }
  if (!info.isDirectory() || (info.uid !== owner && info.uid !== 0)
    || ((info.mode & 0o022) !== 0 && (info.mode & 0o1000) === 0)) {
    throw new Error('Unsafe directory ownership, permissions, or symlink');
  }
  if (privateMode && (info.uid !== owner || (info.mode & mask) !== 0o700)) {
    throw new Error('Expected an owner-only directory with mode 0700');
  }
  return name;
}

function ownerFilePath(path: string, flag: number, privateLinks = false): number {
  const fd = openSync(path, flag | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
  try {
    requireOwnerFile(fstatSync(fd), privateLinks);
    return fd;
  } catch (error) {
    closeSync(fd);
    throw error;
  }
}

function readOwnerFile(path: string, limit = readLimit): Buffer {
  const fd = ownerFilePath(path, constants.O_RDONLY);
  try {
    if (fstatSync(fd).size > limit) throw new RangeError('Provisioning file exceeds the size limit');
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function readPrivateFile(path: string, limit: number): Buffer {
  return readOwnerFile(join(directory(dirname(path)), basename(path)), limit);
}

export function readDocument<T>(path: string, limit = readLimit): T {
  const bytes = readPrivateFile(path, limit);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)) as T;
  } catch {
    throw new Error('Invalid provisioning JSON');
  }
}

export function writeDocument(path: string, document: unknown, limit = readLimit) {
  const parent = directory(dirname(path));
  const name = join(parent, basename(path));
  const data = Buffer.from(JSON.stringify(document) + '\n');
  if (data.length > limit) throw new RangeError('Provisioning file exceeds the size limit');
  const temporary = join(parent, `.darkband-${randomUUID()}.tmp`);
  const fd = ownerFilePath(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY);
  try {
    try {
      writeFileSync(fd, data);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    // Link a complete file into place without replacing an existing provisioning document.
    try { linkSync(temporary, name); }
    catch (error) {
      if (!hasCode(error, 'EEXIST')) throw error;
      if (!readOwnerFile(name, limit).equals(data)) throw new Error('A different provisioning file already exists');
    }
  } finally {
    unlinkSync(temporary);
  }
}

function requireDatabase(file: string, flags: number) {
  closeSync(ownerFilePath(file, flags, true));
  for (const suffix of ['-journal', '-wal', '-shm']) {
    try { requireOwnerFile(lstatSync(file + suffix), true); }
    catch (error) { if (!hasCode(error, 'ENOENT')) throw error; }
  }
}

function openDatabase(file: string) {
  requireDatabase(file, constants.O_CREAT | constants.O_RDWR);
  return new DatabaseSync(file);
}

export function openExistingState(
  workspace: string, missingStateMessage = 'Initialize hosted administrator state with init --remote first',
): DatabaseSync {
  try {
    const file = join(directory(workspace, false, true), 'state.sqlite');
    requireDatabase(file, constants.O_RDONLY);
    return new DatabaseSync(file, { readOnly: true, timeout: 5000 });
  } catch (error) {
    if (!hasCode(error, 'ENOENT')) throw error;
    throw new Error(missingStateMessage);
  }
}

export function attachSignerDatabase(db: DatabaseSync, workspace: string) {
  const file = join(directory(workspace, false, true), 'state.sqlite');
  requireDatabase(file, constants.O_RDWR);
  db.prepare('ATTACH DATABASE ? AS signer').run(file);
  if (metadata<string>(db, 'state:role', 'signer') !== 'signer') throw new Error('Signer requires a dedicated state directory');
  db.exec('PRAGMA signer.journal_mode = DELETE; PRAGMA signer.synchronous = FULL; PRAGMA signer.secure_delete = ON');
}

export function openState(workspace: string, role: 'agent-or-admin' | 'monitor' | 'signer' = 'agent-or-admin'): DatabaseSync {
  return initializeState(openDatabase(join(workspace, 'state.sqlite')), role);
}

// Run normal directory and membership verification without persisting observed
// changes or copying history, pending deliveries, session keys or admin state.
export function diagnosticState(source: DatabaseSync): DatabaseSync {
  const db = initializeState(new DatabaseSync(':memory:'), 'agent-or-admin');
  try {
    const insert = db.prepare('INSERT INTO metadata (name, value) VALUES (?, ?)');
    for (const { name, value } of source.prepare(`SELECT name, value FROM metadata
      WHERE name IN ('hosted:enrollment', 'hosted:accepted-directory') OR name GLOB 'hosted:room-log:*'`).iterate()) {
      insert.run(name, value);
    }
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function initializeState(db: DatabaseSync, role: 'agent-or-admin' | 'monitor' | 'signer'): DatabaseSync {
  const createSends = `CREATE TABLE IF NOT EXISTS sends (
    request_id TEXT NOT NULL, room_id TEXT NOT NULL, digest TEXT NOT NULL, message_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL, wire TEXT, receipt TEXT, recipients TEXT, PRIMARY KEY (room_id, request_id)
  ) STRICT;`;
  try {
    db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = DELETE;
      PRAGMA synchronous = FULL;
      PRAGMA secure_delete = ON;
      PRAGMA temp_store = MEMORY;
      CREATE TABLE IF NOT EXISTS metadata (name TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
    `);
    transaction(db, () => {
      const current = metadata<string>(db, 'state:role');
      if ((current !== undefined && current !== role) || (role === 'monitor'
        && db.prepare("SELECT 1 FROM metadata WHERE name NOT IN ('state:role', 'monitor:identity', 'monitor:directory') LIMIT 1").get())) {
        throw new Error(current === 'signer' || role === 'signer'
          ? 'Signer requires a dedicated state directory' : 'Monitor requires a dedicated state directory');
      }
      if (role === 'signer' && current === undefined && db.prepare('SELECT 1 FROM metadata LIMIT 1').get()) {
        throw new Error('Signer requires a dedicated state directory');
      }
      if (current === undefined) storeMetadata(db, 'state:role', role);
    });
    if (role === 'signer') return db;
    db.exec(`
      CREATE TABLE IF NOT EXISTS rooms (
        id TEXT PRIMARY KEY, alias TEXT NOT NULL UNIQUE, manifest TEXT NOT NULL, cursor INTEGER NOT NULL DEFAULT 0
      ) STRICT;
      ${createSends}
      CREATE TABLE IF NOT EXISTS prekeys (
        room_id TEXT NOT NULL, key_id TEXT NOT NULL, record TEXT NOT NULL, seed BLOB NOT NULL,
        expires_at INTEGER NOT NULL, published INTEGER NOT NULL DEFAULT 0 CHECK (published IN (0, 1)),
        fallback_from INTEGER, retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
        PRIMARY KEY (room_id, key_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS history (
        room_id TEXT NOT NULL, joined INTEGER NOT NULL, at INTEGER NOT NULL, sealed BLOB NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS history_omissions (room_id TEXT PRIMARY KEY, seq INTEGER NOT NULL) STRICT;
      CREATE TABLE IF NOT EXISTS seen (
        room_id TEXT NOT NULL, sender_id TEXT NOT NULL, message_id TEXT NOT NULL, expires_at INTEGER NOT NULL,
        PRIMARY KEY (room_id, sender_id, message_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS pending_output (
        room_id TEXT PRIMARY KEY, seq INTEGER NOT NULL, line TEXT NOT NULL
      ) STRICT;
      CREATE TABLE IF NOT EXISTS outgoing_sessions (
        room_id TEXT NOT NULL, recipient_id TEXT NOT NULL, state TEXT NOT NULL, opened_at INTEGER NOT NULL,
        acknowledged INTEGER NOT NULL CHECK (acknowledged IN (0, 1)), accepted_seq INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (room_id, recipient_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS outgoing_openings (
        room_id TEXT NOT NULL, recipient_id TEXT NOT NULL, session_id TEXT NOT NULL, state TEXT NOT NULL,
        opened_at INTEGER NOT NULL, send_expires_at INTEGER NOT NULL,
        acknowledged INTEGER NOT NULL CHECK (acknowledged IN (0, 1)),
        PRIMARY KEY (room_id, recipient_id, session_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS incoming_sessions (
        room_id TEXT NOT NULL, sender_id TEXT NOT NULL, session_id TEXT NOT NULL, state TEXT NOT NULL,
        opened_at INTEGER NOT NULL, PRIMARY KEY (room_id, sender_id, session_id)
      ) STRICT;
      CREATE TABLE IF NOT EXISTS session_acks (
        room_id TEXT NOT NULL, sender_id TEXT NOT NULL, session_id TEXT NOT NULL, statement TEXT NOT NULL,
        expires_at INTEGER NOT NULL, posted INTEGER NOT NULL DEFAULT 0 CHECK (posted IN (0, 1)),
        PRIMARY KEY (room_id, sender_id, session_id)
      ) STRICT;
    `);
    transaction(db, () => {
      const has = (table: string, column: string) => db.prepare(`PRAGMA table_info(${table})`).all().some(({ name }) => name === column);
      if (!has('sends', 'recipients')) db.exec('ALTER TABLE sends ADD COLUMN recipients TEXT');
      if (db.prepare('PRAGMA table_info(sends)').all().find(({ name }) => name === 'room_id')?.pk === 0) {
        db.exec(`ALTER TABLE sends RENAME TO sends_old;
          ${createSends}
          INSERT INTO sends SELECT request_id, room_id, digest, message_id, expires_at, wire, receipt, recipients FROM sends_old;
          DROP TABLE sends_old;`);
      }
      if (!has('sends', 'file_key')) db.exec('ALTER TABLE sends ADD COLUMN file_key TEXT');
      if (!has('prekeys', 'fallback_from')) db.exec('ALTER TABLE prekeys ADD COLUMN fallback_from INTEGER');
      if (!has('prekeys', 'retired')) {
        db.exec('ALTER TABLE prekeys ADD COLUMN retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1))');
      }
      if (!has('outgoing_sessions', 'accepted_seq')) {
        db.exec('ALTER TABLE outgoing_sessions ADD COLUMN accepted_seq INTEGER NOT NULL DEFAULT 0');
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function lockInbox(workspace: string): DatabaseSync {
  return lockSession(workspace, 'inbox');
}

export function lockSession(workspace: string, kind: 'inbox' | 'setup'): DatabaseSync {
  const lock = openDatabase(join(workspace, kind + '.sqlite'));
  try {
    lock.exec('PRAGMA busy_timeout = 0; BEGIN IMMEDIATE');
    return lock;
  } catch (error) {
    lock.close();
    if (error instanceof Error && (error as Error & { errcode?: number }).errcode === 5) {
      if (kind === 'setup') throw new Error('Setup is already running for this state directory. Lock or stop the other session first.');
      throw new Error('An inbox is already running for this state directory');
    }
    throw error;
  }
}

export function transaction<T>(db: DatabaseSync, action: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = action();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    if (db.isTransaction) db.exec('ROLLBACK');
    throw error;
  }
}

export const historyPreference = 'history:retention';

export function pruneHistory(db: DatabaseSync, now: number) {
  const value = metadata<Retention>(db, historyPreference) ?? defaultRetention;
  if (!validRetention(value)) throw new Error('Invalid local history retention');

  db.prepare('DELETE FROM history WHERE at <= ? OR at > ?').run(historyCutoff(value, now), now);
  return value;
}

export function pruneSecrets(db: DatabaseSync, now: number): void {
  const cutoff = now - SESSION_AGE;
  transaction(db, () => {
    pruneHistory(db, Date.now());
    db.prepare('DELETE FROM prekeys WHERE expires_at <= ?').run(cutoff);
    db.prepare('DELETE FROM outgoing_sessions WHERE opened_at <= ?').run(cutoff);
    db.prepare('DELETE FROM outgoing_openings WHERE opened_at <= ?').run(cutoff);
    // An entry sealed just before the session limit can live for another 30 days.
    db.prepare('DELETE FROM incoming_sessions WHERE opened_at <= ?').run(cutoff - SESSION_AGE);
    db.prepare('DELETE FROM session_acks WHERE expires_at <= ?').run(now);
    db.prepare('DELETE FROM sends WHERE expires_at <= ?').run(now);
    db.prepare('DELETE FROM seen WHERE expires_at <= ?').run(now);
  });
}

export function metadata<T>(db: DatabaseSync, name: string, schema: 'main' | 'signer' = 'main'): T | undefined {
  const row = db.prepare(`SELECT value FROM ${schema}.metadata WHERE name = ?`).get(name);
  return row === undefined ? undefined : JSON.parse(String(row.value)) as T;
}

export function requireManualProvisioning(db: DatabaseSync) {
  if (metadata(db, 'setup:id') && !metadata(db, 'setup:organization')) {
    throw new Error('This directory is reserved for guided setup. Resume with darkband setup or choose a different state directory.');
  }
}

export function storeMetadata(db: DatabaseSync, name: string, value: unknown, schema: 'main' | 'signer' = 'main') {
  db.prepare(`INSERT INTO ${schema}.metadata (name, value) VALUES (?, ?)`).run(name, JSON.stringify(value));
}

export function setMetadata(db: DatabaseSync, name: string, value: unknown, schema: 'main' | 'signer' = 'main') {
  db.prepare(`INSERT INTO ${schema}.metadata (name, value) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET value = excluded.value`)
    .run(name, JSON.stringify(value));
}
