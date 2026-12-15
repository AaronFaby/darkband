import { createHmac, hkdfSync } from 'node:crypto';
import { uint32, uint64 } from '../../src/crypto/pairwise-wire.ts';
import { decapsulate, XWING_SUITE } from '../../src/crypto/xwing.ts';

export function recordedOpening({ kemCiphertext, sessionId }, seed) {
  const shared = decapsulate(XWING_SUITE, kemCiphertext, seed);
  const chain = Buffer.from(hkdfSync('sha256', shared, sessionId, 'asm/v1/root', 32));
  return { shared, chain };
}

export const recordedWrapKey = (chain) => createHmac('sha256', chain).update('asm/v1/message').digest();

// Authenticate the recorded wrap directly, outside inbox and Receiver policy checks.
export async function unwrapRecorded({ wrappedKey, sessionId, n, msgId, room, epoch }, chain) {
  const key = await crypto.subtle.importKey('raw', recordedWrapKey(chain), 'AES-GCM', false, ['decrypt']);
  const params = {
    name: 'AES-GCM', iv: wrappedKey.subarray(0, 12),
    additionalData: Buffer.concat([sessionId, uint32(n), msgId, room, uint64(epoch)]),
  };
  return Buffer.from(await crypto.subtle.decrypt(params, key, wrappedKey.subarray(12)));
}
