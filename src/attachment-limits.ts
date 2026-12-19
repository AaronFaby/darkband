export const INLINE_BYTES = 96 * 1024;
export const FILE_BYTES = 25 * 1024 * 1024;
export const CHUNK_BYTES = 512 * 1024;
export const CHUNK_OVERHEAD = 12 + 16; // AES-GCM nonce and tag

export function validFileLimit(value: unknown): value is string {
  return typeof value === 'string' && /^[1-9][0-9]{0,7}$/.test(value) && Number(value) <= FILE_BYTES;
}
