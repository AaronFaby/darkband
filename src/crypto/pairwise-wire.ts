import { concatBytes } from '@noble/post-quantum/utils.js';

export const MAX_WIRE_BYTES = 262144;
export const MAX_RECIPIENTS = 3;
export const MAX_SESSION_MESSAGES = 1000;
const PADDING_BLOCK = 1024;
const TAG_BYTES = 16;
// The header and signature leave 186 padded blocks, minus two per additional fixed-size wrap.
const PAIR_PADDED_BLOCKS = 186;
const MAX_JSON_DEPTH = 64;

export type Payload = { type: 'text/plain'; body: string } | { type: 'application/json'; body: unknown };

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

function requireJsonNumber(value: number) {
  if (!Number.isFinite(value) || Math.abs(value) > Number.MAX_SAFE_INTEGER) {
    throw new TypeError('Invalid JSON payload number');
  }
}

function readJSON(text: string, payloadDepth?: number): unknown {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (error) {
    if (payloadDepth === undefined) throw error;
    throw new TypeError('Invalid payload JSON');
  }
  const scopes: (Set<string> | undefined)[] = [];
  // Scan the syntax already validated by JSON.parse, including escaped property names.
  const tokens = text.matchAll(/("[^"\\]*(?:\\.[^"\\]*)*")\s*(:)?|[{}\[\]]|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/gs);
  for (const [token, quoted, colon, number] of tokens) {
    if (token === '{' || token === '[') {
      scopes.push(token === '{' ? new Set() : undefined);
      if (payloadDepth !== undefined && scopes.length > payloadDepth) throw new TypeError('JSON payload is nested too deeply');
    } else if (token === '}' || token === ']') {
      scopes.pop();
    } else if (quoted && (colon || payloadDepth !== undefined)) {
      const string: string = JSON.parse(quoted);
      if (payloadDepth !== undefined && !string.isWellFormed()) throw new TypeError('Invalid Unicode in JSON payload');
      if (colon) {
        const keys = scopes.at(-1)!;
        if (keys.has(string)) throw new TypeError('Duplicate JSON field');
        keys.add(string);
      }
    } else if (number) {
      if (payloadDepth !== undefined) requireJsonNumber(Number(number));
      else if (/[.eE]/.test(number)) throw new TypeError('Expected integer JSON syntax');
    }
  }
  return value;
}

export function parseJsonBody(text: string): unknown {
  if (typeof text !== 'string') throw new TypeError('Invalid payload JSON');
  return readJSON(text, MAX_JSON_DEPTH);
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
    const fixed = ['instance', 'session_id', 'n', 'wrapped_key'];
    const setupFields = ['prekey_id', 'kem_ct', 'opened_at', 'sender_cert_hash', 'recipient_cert_hash'];
    const hasSetup = typeof value === 'object' && value !== null && setupFields.some((field) => Object.hasOwn(value, field));
    const recipient = exactFields(value, hasSetup ? [...fixed, ...setupFields] : fixed);
    const { n } = recipient;
    requireInteger(n);
    if (n >= MAX_SESSION_MESSAGES) throw new RangeError('Pairwise session message limit exceeded');
    const entry = {
      ...common, n,
      recipientInstance: decodeField(recipient.instance, 16),
      sessionId: decodeField(recipient.session_id, 32),
      wrappedKey: decodeField(recipient.wrapped_key, 60),
    };
    if (!hasSetup) {
      if (n === 0) throw new TypeError('Opening entry requires session setup');
      return {
        ...entry, hasSetup: false as const, openedAt: undefined, prekeyId: undefined,
        kemCiphertext: undefined, senderCertHash: undefined, recipientCertHash: undefined,
      };
    }
    const { opened_at: openedAt } = recipient;
    requireInteger(openedAt);
    if (openedAt > ts || (n === 0 && openedAt !== ts)) throw new TypeError('Invalid session opening time');
    return {
      ...entry, hasSetup: true as const, openedAt,
      prekeyId: decodeField(recipient.prekey_id, 32),
      kemCiphertext: decodeField(recipient.kem_ct, 1120),
      senderCertHash: decodeField(recipient.sender_cert_hash, 32),
      recipientCertHash: decodeField(recipient.recipient_cert_hash, 32),
    };
  });
  const instances = recipients.map(({ recipientInstance }) => base64url(recipientInstance));
  const prekeys = recipients.filter((entry) => entry.hasSetup).map(({ prekeyId }) => base64url(prekeyId));
  if (instances.includes(base64url(common.senderInstance)) || new Set(instances).size !== recipients.length
    || new Set(prekeys).size !== prekeys.length) {
    throw new TypeError('Room envelope requires distinct recipients and prekeys');
  }
  const openingSenders = recipients.flatMap(({ hasSetup, n, senderCertHash }) =>
    hasSetup && n === 0 ? [base64url(senderCertHash)] : []);
  if (recipients.length > 1 && (epoch !== 1 || new Set(openingSenders).size > 1)) {
    throw new TypeError('Room envelope requires epoch 1 and one sender certificate for new sessions');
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

function serializeJsonBody(body: unknown): string {
  const parts: string[] = [];
  const oversized = new RangeError('JSON payload exceeds the wire size limit');
  const invalid = new TypeError('Invalid JSON payload value');
  let length = 0;
  function append(part: string) {
    length += part.length;
    if (length > MAX_WIRE_BYTES) throw oversized;
    parts.push(part);
  }
  function write(value: unknown, depth: number) {
    if (typeof value === 'string') {
      if (value.length > MAX_WIRE_BYTES) throw oversized;
      if (!value.isWellFormed()) throw invalid;
      return append(JSON.stringify(value));
    }
    if (typeof value === 'number') requireJsonNumber(value);
    if (value === null || typeof value === 'boolean' || typeof value === 'number') {
      return append(JSON.stringify(value));
    }
    if (typeof value !== 'object' || depth === MAX_JSON_DEPTH) throw invalid;
    const array = Array.isArray(value);
    const prototype: unknown = Object.getPrototypeOf(value);
    if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) throw invalid;
    const keys = Reflect.ownKeys(value);
    if (array && keys.length !== Object.getOwnPropertyDescriptor(value, 'length')!.value + 1) throw invalid;
    append(array ? '[' : '{');
    let index = 0;
    for (const key of keys) {
      if (array && key === 'length') continue;
      if (typeof key !== 'string' || !key.isWellFormed() || (array && key !== String(index))) throw invalid;
      const property = Object.getOwnPropertyDescriptor(value, key);
      if (!property?.enumerable || !Object.hasOwn(property, 'value')) throw invalid;
      if (index++ > 0) append(',');
      if (!array) {
        if (key.length > MAX_WIRE_BYTES) throw oversized;
        append(JSON.stringify(key));
        append(':');
      }
      write(property.value, depth + 1);
    }
    append(array ? ']' : '}');
  }
  try {
    write(body, 0);
  } catch (error) {
    throw error === oversized ? oversized : invalid;
  }
  return parts.join('');
}

export function encodePlaintext(input: string | Payload, recipientCount = 1) {
  if (!Number.isInteger(recipientCount) || recipientCount < 1 || recipientCount > MAX_RECIPIENTS) {
    throw new RangeError('Invalid envelope recipient count');
  }
  let type: unknown = 'text/plain';
  let body: unknown = input;
  if (typeof input !== 'string') {
    try {
      if (typeof input !== 'object' || input === null || Reflect.ownKeys(input).length !== 2) throw new TypeError();
      const typeField = Object.getOwnPropertyDescriptor(input, 'type');
      const bodyField = Object.getOwnPropertyDescriptor(input, 'body');
      if (!typeField || !Object.hasOwn(typeField, 'value') || !bodyField || !Object.hasOwn(bodyField, 'value')) {
        throw new TypeError();
      }
      type = typeField.value;
      body = bodyField.value;
    } catch {
      throw new TypeError('Invalid payload fields');
    }
  }
  let encodedBody: string;
  if (type === 'text/plain') {
    if (typeof body !== 'string' || !body.isWellFormed() || body.length > MAX_WIRE_BYTES) {
      throw new RangeError('Invalid text payload');
    }
    encodedBody = JSON.stringify(body);
  } else if (type === 'application/json') {
    encodedBody = serializeJsonBody(body);
  } else {
    throw new TypeError('Unsupported payload type');
  }
  const json = utf8.encode(`{"type":"${type}","body":${encodedBody},"attachments":[]}`);
  try {
    const size = paddedLength(json.length);
    if (size > (PAIR_PADDED_BLOCKS - 2 * (recipientCount - 1)) * PADDING_BLOCK) {
      throw new RangeError('Payload exceeds the wire size limit');
    }
    const plaintext = new Uint8Array(size);
    plaintext.set(uint32(json.length));
    plaintext.set(json, 4);
    return plaintext;
  } finally {
    json.fill(0);
  }
}

export function decodePayload(plaintext: Uint8Array<ArrayBuffer>): Payload {
  if (plaintext.length < 4) throw new TypeError('Invalid payload length');
  const length = new DataView(plaintext.buffer, plaintext.byteOffset, plaintext.byteLength).getUint32(0);
  if (paddedLength(length) !== plaintext.length || plaintext.subarray(4 + length).some((byte) => byte !== 0)) {
    throw new TypeError('Invalid payload padding');
  }
  const payload = exactFields(readJSON(utf8Decoder.decode(plaintext.subarray(4, 4 + length)), MAX_JSON_DEPTH + 1), [
    'type', 'body', 'attachments',
  ]);
  const { type, body, attachments } = payload;
  if (!Array.isArray(attachments) || attachments.length !== 0) throw new TypeError('Invalid payload attachments');
  if (type === 'application/json') return { type, body };
  if (type !== 'text/plain') throw new TypeError('Unsupported payload type');
  if (typeof body !== 'string') throw new TypeError('Invalid text payload');
  return { type, body };
}
