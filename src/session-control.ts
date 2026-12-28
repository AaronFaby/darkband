import { concatBytes } from '@noble/post-quantum/utils.js';
import { CLOCK_SKEW } from './crypto/identity.ts';
import { ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { base64url, decodeField, MAX_RECIPIENTS, requireInteger, uint64 } from './crypto/pairwise-wire.ts';

export const MAX_SESSION_OFFERS = 2 * (MAX_RECIPIENTS + 1);

type Kind = 'ack' | 'reset';
type UnsignedControl = {
  room: string;
  sender: string;
  recipient: string;
  session_id: string;
  iat: number;
  exp: number;
};
export type SessionControl = UnsignedControl & { sig: string };

export function controlBytes({ room, sender, recipient, session_id, iat, exp }: UnsignedControl) {
  requireInteger(iat);
  requireInteger(exp);
  if (sender === recipient || exp <= iat || exp - iat > 86400) {
    throw new TypeError('Invalid session control');
  }
  return concatBytes(decodeField(room, 32), decodeField(sender, 16), decodeField(recipient, 16),
    decodeField(session_id, 32), uint64(iat), uint64(exp));
}

export function makeControl(kind: Kind, body: UnsignedControl, privateSeed: Uint8Array): SessionControl {
  const { room, sender, recipient, session_id, iat, exp } = body;
  const unsigned = { room, sender, recipient, session_id, iat, exp };
  return { ...unsigned, sig: base64url(sign(`asm/v1/session-${kind}`, controlBytes(unsigned), privateSeed)) };
}

export function verifyControl(kind: Kind, statement: unknown, publicKey: Uint8Array, now: number): statement is SessionControl {
  if (!statement || typeof statement !== 'object' || Array.isArray(statement) || Object.keys(statement).length !== 7 ||
    !['room', 'sender', 'recipient', 'session_id', 'iat', 'exp', 'sig'].every((key) => Object.hasOwn(statement, key))) return false;
  const control = statement as SessionControl;
  try {
    requireInteger(now);
    const bytes = controlBytes(control);
    return control.iat <= now + CLOCK_SKEW && control.exp > now &&
      verify(`asm/v1/session-${kind}`, bytes, decodeField(control.sig, ML_DSA_SIGNATURE_BYTES), publicKey);
  } catch {
    return false;
  }
}
