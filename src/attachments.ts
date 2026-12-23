import { base64url, decodeField, encodePlaintext, MAX_RECIPIENTS, utf8, type Payload } from './crypto/pairwise-wire.ts';
import { INLINE_BYTES, FILE_BYTES, CHUNK_BYTES, CHUNK_OVERHEAD } from './attachment-limits.ts';

type Post = (input: object) => Promise<Record<string, unknown> | undefined>;
type Progress = (direction: 'upload' | 'download', completed: number, total: number) => void;

export function transferKey() {
  return base64url(crypto.getRandomValues(new Uint8Array(32)));
}

function descriptor(payload: Payload, key: string): Payload {
  return { ...payload, attachments: payload.attachments!.map(({ name, data }) =>
    ({ name, data: '!1.' + key + '.' + Math.floor(data.length * 3 / 4) })) };
}

// Only accept regular inline data at the client boundary. A descriptor is internal to the encrypted wire.
export function checkFiles(payload: Payload): number {
  const files = payload.attachments ?? [];
  const size = files.reduce((sum, file) => sum + Math.floor(file.data.length * 3 / 4), 0);
  if (size > FILE_BYTES) throw new RangeError('Attachments exceed 25 MiB');
  if (files.some(file => file.data.startsWith('!'))) throw new TypeError('Invalid attachment data');
  if (size <= INLINE_BYTES) {
    try {
      encodePlaintext(payload, size ? MAX_RECIPIENTS : 1).fill(0);
      return 0;
    } catch (error) {
      if (!(error instanceof RangeError) || !size) throw error;
    }
  }
  encodePlaintext(descriptor(payload, 'A'.repeat(43))).fill(0);
  for (const file of files) if (file.data) readBytes(file.data);
  return size;
}

function readBytes(data: string, output?: Uint8Array, offset = 0) {
  for (let i = 0; i < data.length; i += 65536) {
    const bytes = decodeField(data.slice(i, i + 65536));
    output?.set(bytes, offset);
    offset += bytes.length;
    bytes.fill(0);
  }
  return offset;
}

async function importKey(secret: string) {
  const bytes = decodeField(secret, 32);
  try {
    return await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['encrypt', 'decrypt']);
  } finally {
    bytes.fill(0);
  }
}

function params(iv: Uint8Array<ArrayBuffer>, room: string, id: string, size: number, index: number) {
  return { name: 'AES-GCM', iv, additionalData: utf8.encode(JSON.stringify(['darkband/files/v1', room, id, size, index])) };
}

async function request(post: Post, input: object) {
  for (let attempt = 0; ; attempt++) {
    try {
      const result = await post(input);
      if (!result) throw new Error('Missing file response');
      return result;
    } catch (error) {
      if (attempt >= 2 || !(error instanceof Error) || error.name === 'AbortError' ||
        ('status' in error && Number(error.status) < 500)) throw error;
      await new Promise(resolve => setTimeout(resolve, 250 * (attempt + 1)));
    }
  }
}

export async function uploadFiles(payload: Payload, room: string, id: string, expires: number, secret: string,
  size: number, post: Post, progress?: Progress): Promise<Payload> {
  const wire = descriptor(payload, secret);
  const count = Math.ceil(size / CHUNK_BYTES);
  const status = await request(post, { action: 'begin', id, expires, size });
  if (status.accepted === true) return wire; // Lost send response. The sender still verifies the original wire receipt.
  if (!Array.isArray(status.present) || status.present.length > count ||
    status.present.some(index => !Number.isSafeInteger(index) || index < 0 || index >= count)) {
    throw new Error('Invalid upload response');
  }
  const present = new Set(status.present);
  if (present.size !== status.present.length) throw new Error('Invalid upload response');
  const key = await importKey(secret);
  const bytes = new Uint8Array(size);
  try {
    let offset = 0;
    for (const file of payload.attachments!) offset = readBytes(file.data, bytes, offset);
    for (let index = 0; index < count; index++) {
      const end = Math.min((index + 1) * CHUNK_BYTES, size);
      if (!present.has(index)) {
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const sealed = await crypto.subtle.encrypt(params(iv, room, id, size, index), key, bytes.subarray(index * CHUNK_BYTES, end));
        const data = base64url(iv) + base64url(new Uint8Array(sealed));
        if ((await request(post, { action: 'put', id, index, data })).ok !== true) throw new Error('Upload failed');
      }
      progress?.('upload', end, size);
    }
    return wire;
  } finally {
    bytes.fill(0);
  }
}

export async function downloadFiles(payload: Payload, room: string, id: string, seq: number, post: Post, progress?: Progress, skipped = '') {
  const files = payload.attachments;
  if (!files?.length) throw new Error('Missing file manifest');
  const secret = files[0].data.split('.')[1];
  const sizes = files.map(({ data }) => {
    const length = Number(data.split('.')[2]);
    if (data !== '!1.' + secret + '.' + length || !Number.isSafeInteger(length) || length < 0) throw new Error('Invalid file manifest');
    return length;
  });
  const size = sizes.reduce((sum, length) => sum + length, 0);
  if (!size || size > FILE_BYTES) throw new Error('Invalid file size');
  // Adjacent files can share a chunk. Verify the entire chunk whenever any selected byte needs it.
  const needed = new Set<number>();
  let end = 0;
  for (const [i, length] of sizes.entries()) {
    const start = end;
    end += length;
    if (skipped[i] === '1' || !length) continue;
    for (let chunk = Math.floor(start / CHUNK_BYTES); chunk * CHUNK_BYTES < end; chunk++) needed.add(chunk);
  }
  const key = await importKey(secret);
  const bytes = new Uint8Array(size);
  try {
    for (let index = 0; index * CHUNK_BYTES < size; index++) {
      const start = index * CHUNK_BYTES;
      const length = Math.min(size - start, CHUNK_BYTES);
      if (!needed.has(index)) continue;
      const { data } = await request(post, { action: 'get', seq, index });
      const chunk = decodeField(data, length + CHUNK_OVERHEAD);
      const clear = new Uint8Array(await crypto.subtle.decrypt(params(chunk.subarray(0, 12), room, id, size, index), key, chunk.subarray(12)));
      bytes.set(clear, start);
      clear.fill(0);
      if (start + length < size) progress?.('download', start + length, size);
    }
    progress?.('download', size, size);
    let offset = 0;
    payload.attachments = files.flatMap(({ name }, i) => {
      const start = offset;
      offset += sizes[i];
      if (skipped[i] === '1') return [];
      const parts = [];
      // Align non-final slices on a multiple of three bytes so their encodings concatenate.
      for (let at = start; at < offset; at += 49152) parts.push(base64url(bytes.subarray(at, Math.min(at + 49152, offset))));
      return { name, data: parts.join('') };
    });
  } finally {
    bytes.fill(0);
  }
}
