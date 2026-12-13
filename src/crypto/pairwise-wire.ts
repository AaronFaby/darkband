import { concatBytes } from '@noble/post-quantum/utils.js';

export const MAX_WIRE_BYTES = 262144;
export const MAX_RECIPIENTS = 3;
const PADDING_BLOCK = 1024;
const TAG_BYTES = 16;
// The header and signature leave 186 padded blocks, minus two per additional fixed-size wrap.
const PAIR_PADDED_BLOCKS = 186;

export const utf8 = new TextEncoder();
const utf8Decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function uint32(value: number) {
  const result = new Uint8Array(4);
  new DataView(result.buffer).setUint32(0, value);
  return result;
}

export function uint64(value: number) {
  const result = new Uint8Array(8);
  new DataView(result.buffer).setBigUint64(0, BigInt(value));
  return result;
}

export function envelopeSignatureInput(header: Uint8Array, ciphertext: Uint8Array) {
  return concatBytes(uint32(header.length), header, uint32(ciphertext.length), ciphertext);
}

export function base64url(bytes: Uint8Array): string {
  let raw = '';
  for (let offset = 0; offset < bytes.length; offset += 32768) {
    raw += String.fromCharCode(...bytes.subarray(offset, offset + 32768));
  }
  return btoa(raw).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

export function decodeField(value: unknown, length?: number) {
  if (typeof value !== 'string' || !value || /[^A-Za-z0-9_-]/.test(value) || value.length % 4 === 1) {
    throw new TypeError('Invalid base64url envelope field');
  }
  if (length !== undefined && value.length !== Math.ceil(length * 4 / 3)) {
    throw new TypeError('Invalid envelope field size or base64url encoding');
  }
  const padded = value.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - value.length % 4) % 4);
  const result = Uint8Array.from(atob(padded), (char) => char.charCodeAt(0));
  if ((length !== undefined && result.length !== length) || base64url(result) !== value) {
    throw new TypeError('Invalid envelope field size or base64url encoding');
  }
  return result;
}

export function requireInteger(value: unknown): asserts value is number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    throw new RangeError('Expected a nonnegative safe integer');
  }
}

function readJSON(text: string): unknown {
  const value: unknown = JSON.parse(text);
  const scopes: Set<string>[] = [];
  // Scan the syntax already validated by JSON.parse, including escaped property names.
  for (const match of text.matchAll(/("[^"\\]*(?:\\.[^"\\]*)*")\s*(:)?|[{}]|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/gs)) {
    if (match[0] === '{') scopes.push(new Set());
    else if (match[0] === '}') scopes.pop();
    else if (match[2]) {
      const key: string = JSON.parse(match[1]);
      const keys = scopes.at(-1)!;
      if (keys.has(key)) throw new TypeError('Duplicate JSON field');
      keys.add(key);
    } else if (match[3] && /[.eE]/.test(match[3])) {
      throw new TypeError('Expected integer JSON syntax');
    }
  }
  return value;
}

function exactFields(value: unknown, fields: string[]): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    throw new TypeError('Expected a JSON object');
  }
  if (Object.keys(value).length !== fields.length || !fields.every((field) => Object.hasOwn(value, field))) {
    throw new TypeError('Unexpected JSON fields');
  }
  return value as Record<string, unknown>;
}

export function requireWireSize(wire: unknown): asserts wire is string {
  if (typeof wire !== 'string' || wire.length > MAX_WIRE_BYTES || utf8.encode(wire).length > MAX_WIRE_BYTES) {
    throw new RangeError('Envelope exceeds the wire size limit or is not text');
  }
}

export function parseEnvelopes(wire: string) {
  requireWireSize(wire);
  const envelope = exactFields(readJSON(wire), ['v', 'h', 'c', 's']);
  if (envelope.v !== 1) throw new TypeError('Unsupported envelope version');
  const headerBytes = decodeField(envelope.h);
  const ciphertext = decodeField(envelope.c);
  const signature = decodeField(envelope.s, 3309);
  if (ciphertext.length <= TAG_BYTES || (ciphertext.length - TAG_BYTES) % PADDING_BLOCK !== 0) {
    throw new TypeError('Invalid envelope ciphertext size');
  }
  const header = exactFields(readJSON(utf8Decoder.decode(headerBytes)), [
    'suite', 'room', 'epoch', 'msg_id', 'sender_agent', 'sender_instance', 'ts', 'exp',
    'recipients', 'nonce', 'key_commitment',
  ]);
  if (header.suite !== 2) throw new TypeError('Unsupported envelope suite');
  if (!Array.isArray(header.recipients) || header.recipients.length < 1 || header.recipients.length > MAX_RECIPIENTS) {
    throw new TypeError('Envelope requires one to three recipients');
  }
  const { epoch, ts, exp } = header;
  requireInteger(epoch);
  requireInteger(ts);
  requireInteger(exp);
  const common = {
    headerBytes, ciphertext, signature, epoch, ts, exp,
    room: decodeField(header.room, 32),
    msgId: decodeField(header.msg_id, 16),
    senderAgent: decodeField(header.sender_agent, 16),
    senderInstance: decodeField(header.sender_instance, 16),
    nonce: decodeField(header.nonce, 12),
    commitment: decodeField(header.key_commitment, 32),
  };
  const recipients = header.recipients.map((value) => {
    const recipient = exactFields(value, [
      'instance', 'session_id', 'n', 'wrapped_key', 'prekey_id', 'kem_ct', 'opened_at',
      'sender_cert_hash', 'recipient_cert_hash',
    ]);
    const { n, opened_at: openedAt } = recipient;
    requireInteger(n);
    requireInteger(openedAt);
    return {
      ...common, n, openedAt,
      recipientInstance: decodeField(recipient.instance, 16),
      sessionId: decodeField(recipient.session_id, 32),
      wrappedKey: decodeField(recipient.wrapped_key, 60),
      prekeyId: decodeField(recipient.prekey_id, 32),
      kemCiphertext: decodeField(recipient.kem_ct, 1120),
      senderCertHash: decodeField(recipient.sender_cert_hash, 32),
      recipientCertHash: decodeField(recipient.recipient_cert_hash, 32),
    };
  });
  if (recipients.length > 1) {
    const instances = recipients.map(({ recipientInstance }) => base64url(recipientInstance));
    if (instances.includes(base64url(common.senderInstance)) || new Set(instances).size !== recipients.length
      || new Set(recipients.map(({ prekeyId }) => base64url(prekeyId))).size !== recipients.length) {
      throw new TypeError('Room envelope requires distinct recipients and prekeys');
    }
    const senderHash = base64url(recipients[0].senderCertHash);
    if (epoch !== 1 || recipients.some(({ n, openedAt, senderCertHash }) => n !== 0 || openedAt !== ts
      || base64url(senderCertHash) !== senderHash)) {
      throw new TypeError('Room envelope requires epoch 1, one-shot sessions and one sender certificate');
    }
  }
  return recipients;
}

export type Envelope = ReturnType<typeof parseEnvelopes>[number];

export function parseEnvelope(wire: string): Envelope {
  const entries = parseEnvelopes(wire);
  if (entries.length !== 1) throw new TypeError('Pairwise envelope requires one recipient');
  return entries[0];
}

function paddedLength(jsonLength: number): number {
  return Math.ceil((4 + jsonLength) / PADDING_BLOCK) * PADDING_BLOCK;
}

export function encodePlaintext(body: string, recipientCount = 1) {
  if (!Number.isInteger(recipientCount) || recipientCount < 1 || recipientCount > MAX_RECIPIENTS) {
    throw new RangeError('Invalid envelope recipient count');
  }
  if (typeof body !== 'string' || !body.isWellFormed() || body.length > MAX_WIRE_BYTES) {
    throw new RangeError('Invalid text payload');
  }
  const json = utf8.encode(JSON.stringify({ type: 'text/plain', body, attachments: [] }));
  try {
    const size = paddedLength(json.length);
    if (size > (PAIR_PADDED_BLOCKS - 2 * (recipientCount - 1)) * PADDING_BLOCK) {
      throw new RangeError('Text payload exceeds the wire size limit');
    }
    const plaintext = new Uint8Array(size);
    plaintext.set(uint32(json.length));
    plaintext.set(json, 4);
    return plaintext;
  } finally {
    json.fill(0);
  }
}

export function decodePlaintext(plaintext: Uint8Array<ArrayBuffer>): string {
  if (plaintext.length < 4) throw new TypeError('Invalid payload length');
  const length = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0);
  if (paddedLength(length) !== plaintext.length || plaintext.subarray(4 + length).some((byte) => byte !== 0)) {
    throw new TypeError('Invalid payload padding');
  }
  const payload = exactFields(readJSON(utf8Decoder.decode(plaintext.subarray(4, 4 + length))), [
    'type', 'body', 'attachments',
  ]);
  if (payload.type !== 'text/plain' || typeof payload.body !== 'string'
    || !payload.body.isWellFormed() || !Array.isArray(payload.attachments) || payload.attachments.length !== 0) {
    throw new TypeError('Invalid text payload');
  }
  return payload.body;
}
