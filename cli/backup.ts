import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, openSync, readSync } from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { directoryAdmin, directoryVersion, requireSignerSeed, verifyDirectory, type Directory } from '../src/directory.ts';
import { decode, readRoomManifest } from '../src/local.ts';
import { backupRecords } from './hosted-admin.ts';
import { nowSeconds } from './provision.ts';
import { directoryKey, publicationKey } from './signer.ts';
import { version } from './version.ts';
import { WebClientError } from './web-client.ts';

const header = Buffer.from('Darkband-admin-v1\n');
const nonceBytes = 12;
const tagBytes = 16;
const maxBytes = 32 * 1024 * 1024;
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

async function recoveryKey() {
  const input = process.stdin;
  const interactive = input.isTTY;
  const invalid = new Error('Expected a 64-character hexadecimal recovery key.');
  let value = '';
  if (interactive) {
    input.setRawMode(true);
    process.stderr.write('Recovery key (hidden): ');
  }
  try {
    outer: for await (const chunk of input.iterator({ destroyOnReturn: false })) {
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

export async function verifyBackupFile(path: string) {
  const file = readFile(path);
  const key = await recoveryKey();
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
    console.log('Verified backup ' + backupId(file) + ' at revision ' + revision + ' (' + new Date(createdAt * 1000).toISOString() + ').');
    console.log('Organization fingerprint: ' + admin.masterHash);
    console.log('Offline check only. Confirm the latest revision before recovery.');
  } catch {
    throw new Error('Backup verification failed. Check the file and matching recovery key.');
  } finally {
    key.fill(0);
    plaintext?.fill(0);
  }
}
