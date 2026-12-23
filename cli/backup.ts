import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { on } from 'node:events';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { directoryAdmin, directoryDeadlines, directoryVersion, requireSignerSeed, verifyDirectory, type Directory } from '../src/directory.ts';
import { verifyInviteSignature } from '../src/enrollment.ts';
import { decode, fields, readRoomManifest } from '../src/local.ts';
import { authenticatedHostedRequest, RelayResponseError } from './http.ts';
import { backupRecords, pendingInvitesForDirectory } from './hosted-admin.ts';
import { nowSeconds } from './provision.ts';
import { directoryKey, publicationKey } from './signer.ts';
import { version } from './version.ts';
import { WebClientError } from './web-client.ts';

const header = Buffer.from('Darkband-admin-v1\n');
const nonceBytes = 12;
const tagBytes = 16;
const maxBytes = 32 * 1024 * 1024;
export const backupBodyLimit = 4 * Math.ceil(maxBytes / 3) + 64;
const backupId = (file: Buffer) => createHash('sha256').update(file).digest('hex').slice(0, 16);

export class BackupDownload {
  readonly id: string;
  readonly file: string;
  #key: Buffer;

  constructor(file: Buffer, key: Buffer) {
    this.id = backupId(file);
    this.file = file.toString('base64');
    this.#key = key;
  }

  disclose() {
    return new Promise<void>((resolve, reject) => {
      process.stderr.write('Darkband backup ' + this.id + ' recovery key: ' + this.#key.toString('hex') + '\n',
        error => error ? reject(error) : resolve());
    });
  }

  [Symbol.dispose]() {
    this.#key.fill(0);
  }
}

export function downloadBackup(db: DatabaseSync, directory: Directory, guard: () => void) {
  if (!process.stderr.isTTY || !process.stderr.writable) {
    throw new WebClientError('Run the dashboard with an interactive terminal for the recovery key.', 409);
  }
  const records = backupRecords(db, directory, guard);
  if (!records) throw new WebClientError('Finish administrator rotation before downloading a backup.', 409);
  const plaintext = Buffer.from(JSON.stringify({ createdAt: nowSeconds(), version, records }));
  const key = randomBytes(32);
  try {
    if (plaintext.length + header.length + nonceBytes + tagBytes > maxBytes) {
      throw new WebClientError('Administrator backup exceeds the size limit.', 409);
    }
    const nonce = randomBytes(nonceBytes);
    const cipher = createCipheriv('aes-256-gcm', key, nonce);
    cipher.setAAD(header);
    const file = Buffer.concat([header, nonce, cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    guard();
    return new BackupDownload(file, key);
  } catch (error) {
    key.fill(0);
    throw error;
  } finally {
    plaintext.fill(0);
  }
}

function readFile(path: string) {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    const invalid = new Error('Expected a Darkband administrator backup.');
    if (!stat.isFile() || stat.size > maxBytes || stat.size <= header.length + nonceBytes + tagBytes) throw invalid;
    const file = Buffer.alloc(stat.size);
    for (let offset = 0; offset < file.length;) {
      const count = readSync(fd, file, offset, file.length - offset, null);
      if (!count) throw invalid;
      offset += count;
    }
    if (!file.subarray(0, header.length).equals(header)) throw invalid;
    return file;
  } finally { closeSync(fd); }
}

async function recoveryKey(signal?: AbortSignal) {
  const input = process.stdin;
  const interactive = input.isTTY;
  const invalid = new Error('Expected a 64-character hexadecimal recovery key.');
  let value = '';
  if (interactive) input.setRawMode(true);
  try {
    if (interactive) process.stderr.write('Recovery key (hidden): ');
    const chunks = on(input, 'data', { signal, close: ['end', 'close'] });
    input.resume();
    outer: for await (const [chunk] of chunks) {
      for (const char of chunk.toString('utf8')) {
        if (char === '\r' || char === '\n') break outer;
        if (interactive && (char === '\x7f' || char === '\b')) value = value.slice(0, -1);
        else if (/^[0-9a-f]$/i.test(char) && value.length < 64) value += char;
        else throw invalid;
      }
    }
    if (value.length !== 64) throw invalid;
    return Buffer.from(value, 'hex');
  } finally {
    input.pause();
    if (interactive) {
      input.setRawMode(false);
      process.stderr.write('\n');
    }
  }
}

async function decryptBackup(file: Buffer, key: Buffer) {
  let plaintext: Buffer | undefined;
  try {
    const start = header.length + nonceBytes;
    const decipher = createDecipheriv('aes-256-gcm', key, file.subarray(header.length, start));
    decipher.setAAD(header);
    decipher.setAuthTag(file.subarray(-tagBytes));
    plaintext = decipher.update(file.subarray(start, -tagBytes));
    decipher.final();
    const { createdAt, records } = JSON.parse(plaintext.toString()) as {
      createdAt: number; records: NonNullable<ReturnType<typeof backupRecords>>;
    };
    const admin = records['hosted:admin'];
    const directory = records[directoryKey];
    const room = await verifyDirectory(directory, admin.masterHash, createdAt);
    const revision = directoryVersion(directory);
    const { data } = readRoomManifest(directory.manifest);
    if (records[publicationKey] !== revision || directoryAdmin(directory) !== admin.adminCert
      || room.relay !== admin.relay) throw new Error();
    for (const [seed, cert] of [[admin.adminSeed, admin.adminCert], [admin.revokerSeed, data.signer]]) {
      const bytes = decode(seed, 32);
      try { requireSignerSeed(bytes, decode(cert)); } finally { bytes.fill(0); }
    }
    return { id: backupId(file), createdAt, revision, masterHash: admin.masterHash, relay: admin.relay, records };
  } catch {
    throw new Error('Backup verification failed. Check the file and matching recovery key.');
  } finally {
    key.fill(0);
    plaintext?.fill(0);
  }
}

export async function verifyBackupFile(path: string) {
  const file = readFile(path);
  const { id, revision, createdAt, masterHash } = await decryptBackup(file, await recoveryKey());
  console.log('Verified backup ' + id + ' at revision ' + revision + ' (' + new Date(createdAt * 1000).toISOString() + ').');
  console.log('Organization fingerprint: ' + masterHash);
  console.log('Offline check only. Confirm the latest revision before recovery.');
}

export async function reviewBackup(encoded: string, signal: AbortSignal) {
  const file = Buffer.from(encoded, 'base64');
  if (file.length > maxBytes || file.length <= header.length + nonceBytes + tagBytes
    || !file.subarray(0, header.length).equals(header) || file.toString('base64') !== encoded) {
    throw new WebClientError('Choose an encrypted Darkband administrator backup.');
  }
  if (!process.stdin.isTTY || !process.stderr.isTTY || process.stdin.isRaw) {
    throw new WebClientError('Start setup in an interactive terminal to enter the recovery key.', 409);
  }
  const timeout = AbortSignal.timeout(120_000);
  try {
    process.stderr.write('Restore Darkband backup ' + backupId(file) + '. Check the file ID before continuing.\n');
    const key = await recoveryKey(AbortSignal.any([signal, timeout]));
    const backup = await decryptBackup(file, key);
    const { records, masterHash, relay } = backup;
    const admin = records['hosted:admin'];
    const directory = records[directoryKey];
    const { data } = readRoomManifest(directory.manifest);
    if (admin.invites.length !== data.members.length || admin.allowCoHosted !== data.allowCoHosted
      || admin.allowHumans !== data.allowHumans || admin.retention !== data.retention
      || (admin.fallbackDays ?? 0) !== (data.fallbackDays ?? 0)
      || (admin.eventDriven ?? false) !== directoryDeadlines(directory).eventDriven) throw new Error();
    for (const [index, invite] of admin.invites.entries()) {
      const grant = await verifyInviteSignature(invite, masterHash);
      if (JSON.stringify(grant) !== JSON.stringify(data.members[index].grant)) throw new Error();
    }
    for (const entry of records['hosted:sibling-invites']) {
      fields(entry, 'invite', ...(entry.denied === true ? ['denied'] : []));
      if ((await verifyInviteSignature(entry.invite, masterHash)).relay !== relay) throw new Error();
    }
    return backup;
  } catch {
    throw new WebClientError(timeout.aborted ? 'Recovery key entry timed out. Select the file again.'
      : 'Could not verify the backup. Check the file and matching recovery key.', 409);
  }
}

export async function recoveryDirectory(backup: Awaited<ReturnType<typeof reviewBackup>>, minimum: number) {
  const { records, masterHash, relay } = backup;
  const { adminCert, adminSeed } = records['hosted:admin'];
  const pending = pendingInvitesForDirectory(records['hosted:sibling-invites'], records[directoryKey]);
  const upgrade = 'Could not check invitation denials. Update the relay to the same release as the CLI and retry recovery.';
  try {
    const instances = pending.map(({ invite }) => invite.grant.instanceId);
    const request = instances.length ? { adminCert, instances } : { adminCert };
    const result = await authenticatedHostedRequest(relay, 'recovery', request, adminSeed, nowSeconds());
    const denied = instances.length ? result.denied : [];
    if (!Array.isArray(denied)) throw new WebClientError(upgrade, 409);
    if (denied.length > instances.length || denied.some(id => !instances.includes(id))) throw new Error();
    const current = fields(result, 'directory', ...(instances.length ? ['denied'] : [])).directory as Directory;
    const now = nowSeconds();
    const room = await verifyDirectory(current, masterHash, now, records[directoryKey]);
    const deadlines = directoryDeadlines(current);
    if (room.relay !== relay || directoryAdmin(current) !== adminCert || deadlines.admin <= now || deadlines.signer <= now
      || (!deadlines.eventDriven && deadlines.list <= now)) throw new Error();
    if (directoryVersion(current) < minimum) throw new WebClientError('The relay is behind the minimum expected revision. Recovery stopped.', 409);
    const invitations = pendingInvitesForDirectory(pending, current).filter(({ invite }) => !denied.includes(invite.grant.instanceId));
    return { current, invitations };
  } catch (error) {
    if (error instanceof WebClientError) throw error;
    // Older relays reject the extra instances field before returning a directory.
    if (pending.length && error instanceof RelayResponseError && error.status === 400 && error.code === 'invalid_request') {
      throw new WebClientError(upgrade, 409);
    }
    if (error instanceof RelayResponseError && error.status === 409 && error.code === 'rotation_pending') {
      throw new WebClientError('Administrator rotation is pending. Finish the rotation and create a new backup before restoring.', 409);
    }
    throw new WebClientError('Could not verify the current signed directory. Check the relay and signing credentials.', 409);
  }
}
