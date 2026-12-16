import { concatBytes, equalBytes } from '@noble/post-quantum/utils.js';
import { isBytes, requireBytes } from './bytes.ts';
import type { Chain, Trust } from './identity.ts';
import { generateSigningKeyPair, sign, verify } from './mldsa.ts';
import {
  base64url, decodeField, decodePayload, encodePlaintext, envelopeSignatureInput, MAX_RECIPIENTS,
  MAX_SESSION_MESSAGES as MAX_MESSAGES, parseEnvelopes, type Envelope, type Payload, requireInteger,
  requireWireSize, uint32, uint64, utf8,
} from './pairwise-wire.ts';
import { PrekeyValidityError, verifyPrekey } from './prekey.ts';
import { decapsulate, encapsulate, generateKeyPair, XWING_SUITE } from './xwing.ts';

export type { Attachment, Payload } from './pairwise-wire.ts';

export interface Peer {
  agentId: Uint8Array;
  instanceId: Uint8Array;
  chain: Chain;
  historicalChain?: Chain;
  historicalChains?: Chain[];
  messageChain?: Chain;
}

export interface Pair {
  room: Uint8Array;
  epoch: number;
  sender: Peer;
  recipient: Peer;
  prekey: Uint8Array;
  strict: boolean;
  allowCoHosted?: boolean;
  allowHumans?: boolean;
}

// Permanent rejection of an incoming wire. Other errors leave its delivery undecided.
export class EnvelopeError extends RangeError {}

export class FutureEnvelopeError extends RangeError {}

// The receiver has already consumed the authenticated message and its keys.
export class PayloadError extends EnvelopeError {
  constructor(cause: unknown) {
    super('Invalid authenticated payload', { cause });
  }
}

type Bytes = Uint8Array<ArrayBuffer>;
type Credentials = Awaited<ReturnType<Trust['verify']>>;

type SetupState = {
  sessionId: string;
  openedAt: number;
  prekeyExpiry: number;
  record: string;
  room: string;
  epoch: number;
  strict: boolean;
  senderAgent: string;
  senderInstance: string;
  recipientAgent: string;
  recipientInstance: string;
  prekeyId: string;
  kemCiphertext: string;
  senderCertHash: string;
  recipientCertHash: string;
  senderKeyHash: string;
  recipientKeyHash: string;
};
export type SendState = SetupState & { next: number; chainKey: string | null };
export type ReceiveState = SendState & { skipped: [number, string][]; received: string[] };

const CONTEXT = 'asm/v1/envelope';
const MAX_AGE = 30 * 86400;
const FUTURE_SKEW = 300;
const ROOT_LABEL = utf8.encode('asm/v1/root');
const MESSAGE_LABEL = utf8.encode('asm/v1/message');
const CHAIN_LABEL = utf8.encode('asm/v1/chain');
const COMMIT_LABEL = utf8.encode('asm/v1/commit');

function copyChain(chain: Chain): Chain {
  requireBytes(chain.admin, undefined, 'Admin certificate');
  requireBytes(chain.instance, undefined, 'Instance certificate');
  return { admin: new Uint8Array(chain.admin), instance: new Uint8Array(chain.instance) };
}

function copyPeer(peer: Peer): Peer {
  requireBytes(peer.agentId, 16, 'Agent ID');
  requireBytes(peer.instanceId, 16, 'Instance ID');
  const result: Peer = {
    agentId: new Uint8Array(peer.agentId),
    instanceId: new Uint8Array(peer.instanceId),
    chain: copyChain(peer.chain),
  };
  if (peer.historicalChain) result.historicalChain = copyChain(peer.historicalChain);
  if (peer.historicalChains) result.historicalChains = peer.historicalChains.map(copyChain);
  if (peer.messageChain) result.messageChain = copyChain(peer.messageChain);
  return result;
}

function copyPair(pair: Pair): Pair {
  requireBytes(pair.room, 32, 'Room ID');
  requireBytes(pair.prekey, 4575, 'Signed prekey');
  requireInteger(pair.epoch);
  const { strict, allowCoHosted = false, allowHumans = false } = pair;
  if (typeof strict !== 'boolean' || typeof allowCoHosted !== 'boolean' || typeof allowHumans !== 'boolean') {
    throw new TypeError('Expected a boolean room policy');
  }
  const sender = copyPeer(pair.sender);
  const recipient = copyPeer(pair.recipient);
  if (equalBytes(sender.instanceId, recipient.instanceId)) throw new TypeError('Pairwise roles must be distinct');
  return {
    room: new Uint8Array(pair.room), epoch: pair.epoch, prekey: new Uint8Array(pair.prekey),
    strict, allowCoHosted, allowHumans, sender, recipient,
  };
}

function requirePairPolicy(pair: Pair, ...peers: Credentials[]) {
  if (!pair.allowHumans && peers.some(({ kind }) => kind !== 'agent')) throw new EnvelopeError('Room membership requires agents');
  if (!pair.allowCoHosted && peers.some(({ coHosted }) => coHosted)) {
    throw new EnvelopeError('Room membership requires independently hosted agents');
  }
}

async function authorize(trust: Trust, pair: Pair, now: number) {
  const { sender, recipient } = pair;
  const credentials = await Promise.all([
    trust.verify(sender.chain, sender.agentId, sender.instanceId, now),
    trust.verify(recipient.chain, recipient.agentId, recipient.instanceId, now),
  ] as const);
  requirePairPolicy(pair, ...credentials);
  return credentials;
}

function outsideValidityWindow(ts: number, exp: number, openedAt: number, now: number): boolean {
  return exp <= ts || exp <= now || exp - ts > MAX_AGE || ts < openedAt || ts - openedAt >= MAX_AGE;
}

function sameCredential(a: Credentials, b: Credentials) {
  return equalBytes(a.publicKey, b.publicKey) && a.kind === b.kind && a.coHosted === b.coHosted;
}

async function digest(bytes: Bytes): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

export function sessionId(pair: Pick<Pair, 'sender' | 'recipient'>, senderHash: Uint8Array, recipientHash: Uint8Array,
  prekeyId: Uint8Array, ciphertext: Uint8Array, openedAt: number) {
  return digest(concatBytes(
    Uint8Array.of(XWING_SUITE), pair.sender.instanceId, pair.recipient.instanceId,
    senderHash, recipientHash, prekeyId, ciphertext, uint64(openedAt),
  ));
}

async function deriveRoot(secret: Bytes, id: Bytes): Promise<Bytes> {
  const key = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: id, info: ROOT_LABEL }, key, 256);
  return new Uint8Array(bits);
}

async function step(chain: Bytes) {
  const key = await crypto.subtle.importKey('raw', chain, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const wrap = new Uint8Array(await crypto.subtle.sign('HMAC', key, MESSAGE_LABEL));
  try {
    const next = new Uint8Array(await crypto.subtle.sign('HMAC', key, CHAIN_LABEL));
    return { wrap, next };
  } catch (error) {
    wrap.fill(0);
    throw error;
  }
}

async function crypt(operation: 'encrypt' | 'decrypt', key: Bytes, nonce: Bytes, data: Bytes, aad: Bytes) {
  const cryptoKey = await crypto.subtle.importKey('raw', key, 'AES-GCM', false, [operation]);
  const parameters = { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 };
  try {
    return new Uint8Array(await crypto.subtle[operation](parameters, cryptoKey, data));
  } catch (error) {
    if (operation === 'decrypt' && error instanceof DOMException && error.name === 'OperationError') {
      throw new EnvelopeError('Envelope authentication failed', { cause: error });
    }
    throw error;
  }
}

async function commitKey(key: Bytes): Promise<Bytes> {
  const input = concatBytes(COMMIT_LABEL, key);
  try {
    return await digest(input);
  } finally {
    input.fill(0);
  }
}

function wrapAAD(pair: Pair, id: Bytes, n: number, msgId: Bytes): Bytes {
  return concatBytes(id, uint32(n), msgId, pair.room, uint64(pair.epoch));
}

function random(length: number) {
  return crypto.getRandomValues(new Uint8Array(length));
}

class Serial {
  #tail: Promise<void> = Promise.resolve();

  run<T>(task: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(task);
    this.#tail = result.then(() => {}, () => {});
    return result;
  }
}

interface SendSetup {
  id: Bytes;
  setup: SetupState;
  chain: Bytes;
}

interface SendSession extends SendSetup {
  next: number;
  sent: Set<string>;
}

async function startSender(pair: Pair, sender: Credentials, recipient: Credentials, now: number): Promise<SendSetup> {
  const prekey = await verifyPrekey(pair.prekey, recipient.publicKey, now);
  if (pair.strict && prekey.kind !== 'one-time') throw new Error('Room requires a one-time prekey');
  const { ciphertext, sharedSecret } = encapsulate(XWING_SUITE, prekey.publicKey);
  try {
    const id = await sessionId(pair, sender.certHash, recipient.certHash, prekey.keyId, ciphertext, now);
    const chain = await deriveRoot(sharedSecret, id);
    try {
      const setup = await describeSetup(pair, id, now, prekey.expiresAt, prekey.keyId, ciphertext, sender, recipient);
      return { id, setup, chain };
    } catch (error) {
      chain.fill(0);
      throw error;
    }
  } finally {
    sharedSecret.fill(0);
  }
}

function pairBinding(pair: Pair) {
  return {
    room: base64url(pair.room), epoch: pair.epoch, strict: pair.strict, record: base64url(pair.prekey),
    senderAgent: base64url(pair.sender.agentId), senderInstance: base64url(pair.sender.instanceId),
    recipientAgent: base64url(pair.recipient.agentId), recipientInstance: base64url(pair.recipient.instanceId),
  };
}

async function describeSetup(pair: Pair, id: Bytes, openedAt: number, prekeyExpiry: number, prekeyId: Bytes,
  ciphertext: Bytes, sender: Credentials, recipient: Credentials): Promise<SetupState> {
  return {
    ...pairBinding(pair), sessionId: base64url(id), openedAt, prekeyExpiry, prekeyId: base64url(prekeyId),
    kemCiphertext: base64url(ciphertext), senderCertHash: base64url(sender.certHash),
    recipientCertHash: base64url(recipient.certHash), senderKeyHash: base64url(await digest(sender.publicKey)),
    recipientKeyHash: base64url(await digest(recipient.publicKey)),
  };
}

function restoreSession(pair: Pair, state: SendState) {
  if (!state || typeof state !== 'object') throw new TypeError('Invalid pairwise state');
  const binding = pairBinding(pair);
  for (const key of Object.keys(binding) as (keyof typeof binding)[]) {
    if (state[key] !== binding[key]) throw new TypeError('Saved session does not match the pair');
  }
  const { sessionId, openedAt, prekeyExpiry, prekeyId, kemCiphertext, senderCertHash, recipientCertHash,
    senderKeyHash, recipientKeyHash, next, chainKey } = state;
  requireInteger(openedAt);
  requireInteger(prekeyExpiry);
  requireInteger(next);
  if (openedAt >= prekeyExpiry || next < 1 || next > MAX_MESSAGES || (next === MAX_MESSAGES) !== (chainKey === null)) {
    throw new RangeError('Invalid saved session bounds');
  }
  const id = decodeField(sessionId, 32);
  for (const field of [prekeyId, senderCertHash, recipientCertHash, senderKeyHash, recipientKeyHash]) decodeField(field, 32);
  decodeField(kemCiphertext, 1120);
  const setup: SetupState = {
    ...binding, sessionId, openedAt, prekeyExpiry, prekeyId, kemCiphertext, senderCertHash, recipientCertHash,
    senderKeyHash, recipientKeyHash,
  };
  return { id, setup, next, chain: chainKey === null ? new Uint8Array(32) : decodeField(chainKey, 32) };
}

function snapshotSession({ next, setup, chain }: { next: number } & SendSetup): SendState {
  return { ...setup, next, chainKey: next === MAX_MESSAGES ? null : base64url(chain) };
}

async function checkPins(setup: SetupState, sender: Credentials, recipient: Credentials) {
  if (setup.senderKeyHash !== base64url(await digest(sender.publicKey))
    || setup.recipientKeyHash !== base64url(await digest(recipient.publicKey))) {
    throw new Error('Saved session does not match the current peer keys');
  }
}

async function validateRestored(pair: Pair, session: SendSetup, sender: Credentials, recipient: Credentials) {
  const { setup, id } = session;
  await checkPins(setup, sender, recipient);
  const { prekeyId, openedAt, prekeyExpiry, senderCertHash, recipientCertHash, kemCiphertext } = setup;
  const prekey = await verifyPrekey(pair.prekey, recipient.publicKey, openedAt);
  if ((pair.strict && prekey.kind !== 'one-time') || prekeyExpiry !== prekey.expiresAt || prekeyId !== base64url(prekey.keyId)
    || !equalBytes(id, await sessionId(pair, decodeField(senderCertHash, 32), decodeField(recipientCertHash, 32),
      prekey.keyId, decodeField(kemCiphertext, 1120), openedAt))) {
    throw new Error('Invalid saved session setup');
  }
}

async function wrapRecipient(pair: Pair, session: SendSetup, n: number, wrapKey: Bytes, contentKey: Bytes,
  msgId: Bytes, acknowledged: boolean) {
  const wrapNonce = random(12);
  const wrapped = await crypt('encrypt', wrapKey, wrapNonce, contentKey, wrapAAD(pair, session.id, n, msgId));
  const entry = {
    instance: base64url(pair.recipient.instanceId), session_id: base64url(session.id), n,
    wrapped_key: base64url(concatBytes(wrapNonce, wrapped)),
  };
  const setup = session.setup;
  return acknowledged ? entry : {
    ...entry, prekey_id: setup.prekeyId, kem_ct: setup.kemCiphertext, opened_at: setup.openedAt,
    sender_cert_hash: setup.senderCertHash, recipient_cert_hash: setup.recipientCertHash,
  };
}

async function sealEnvelope(pair: Pair, recipients: Awaited<ReturnType<typeof wrapRecipient>>[], signingSeed: Uint8Array,
  contentKey: Bytes, plaintext: Bytes, msgId: Bytes, now: number, expiresAt: number) {
  const nonce = random(12);
  const header = utf8.encode(JSON.stringify({
    suite: XWING_SUITE,
    room: base64url(pair.room), epoch: pair.epoch, msg_id: base64url(msgId),
    sender_agent: base64url(pair.sender.agentId), sender_instance: base64url(pair.sender.instanceId),
    ts: now, exp: expiresAt, recipients,
    nonce: base64url(nonce), key_commitment: base64url(await commitKey(contentKey)),
  }));
  const ciphertext = await crypt('encrypt', contentKey, nonce, plaintext, header);
  const signature = sign(CONTEXT, envelopeSignatureInput(header, ciphertext), signingSeed);
  const wire = JSON.stringify({ v: 1, h: base64url(header), c: base64url(ciphertext), s: base64url(signature) });
  requireWireSize(wire);
  return wire;
}

export async function sealRoom(trust: Trust, pairs: Pair[], seed: Uint8Array, body: string | Payload, now: number,
  expiresAt: number, messageId: Uint8Array): Promise<string> {
  return (await sealSessions(trust, pairs.map((pair) => ({ pair, acknowledged: false })), seed, body, now, expiresAt,
    messageId)).wire;
}

// The caller verifies recipient acknowledgments and persists the advanced state with the exact wire.
export async function sealSessions(trust: Trust, targets: { pair: Pair; state?: SendState; acknowledged: boolean }[],
  seed: Uint8Array, body: string | Payload, now: number, expiresAt: number, messageId: Uint8Array):
  Promise<{ wire: string; states: SendState[] }> {
  requireInteger(now);
  requireInteger(expiresAt);
  requireBytes(seed, 32, 'ML-DSA private seed');
  requireBytes(messageId, 16, 'Message ID');
  if (outsideValidityWindow(now, expiresAt, now, now)) throw new RangeError('Envelope is outside its validity window');
  if (!Array.isArray(targets) || targets.length < 1 || targets.length > MAX_RECIPIENTS) {
    throw new TypeError(`Room envelope requires 1 to ${MAX_RECIPIENTS} recipients`);
  }
  const peers = targets.map(({ pair, state, acknowledged }) => {
    if (typeof acknowledged !== 'boolean' || (acknowledged && state === undefined)) throw new TypeError('Invalid acknowledgment');
    return { pair: copyPair(pair), state: state === undefined ? undefined : { ...state }, acknowledged };
  });
  const [{ pair: first }] = peers;
  if (first.epoch === 0 || peers.some(({ pair: { room, strict, allowCoHosted, allowHumans, epoch, sender } }) =>
    strict !== first.strict || allowCoHosted !== first.allowCoHosted || allowHumans !== first.allowHumans
    || epoch !== first.epoch || !equalBytes(room, first.room)
    || !equalBytes(sender.agentId, first.sender.agentId) || !equalBytes(sender.instanceId, first.sender.instanceId)
    || !equalBytes(sender.chain.admin, first.sender.chain.admin) || !equalBytes(sender.chain.instance, first.sender.chain.instance))) {
    throw new TypeError('Room envelope requires the same sender, policy and positive room epoch');
  }
  if (new Set(peers.map(({ pair }) => base64url(pair.recipient.instanceId))).size !== peers.length) {
    throw new TypeError('Room envelope requires distinct recipients');
  }
  const trustSequence = trust.sequence;
  const msgId = new Uint8Array(messageId);
  const signing = generateSigningKeyPair(seed);
  let plaintext: Bytes | undefined;
  let contentKey: Bytes | undefined;
  try {
    plaintext = encodePlaintext(body, peers.length);
    const sender = await trust.verify(first.sender.chain, first.sender.agentId, first.sender.instanceId, now);
    if (!equalBytes(sender.publicKey, signing.publicKey)) throw new Error('Signing seed does not match sender');
    contentKey = random(32);
    const recipients: Awaited<ReturnType<typeof wrapRecipient>>[] = [];
    const states: SendState[] = [];
    for (const { pair, state, acknowledged } of peers) {
      const peer = pair.recipient;
      const recipient = await trust.verify(peer.chain, peer.agentId, peer.instanceId, now);
      requirePairPolicy(pair, sender, recipient);
      const session = state ? restoreSession(pair, state) : { ...await startSender(pair, sender, recipient, now), next: 0 };
      let keys: Awaited<ReturnType<typeof step>> | undefined;
      try {
        if (session.next >= MAX_MESSAGES) throw new RangeError('Pairwise session message limit reached');
        if (outsideValidityWindow(now, expiresAt, session.setup.openedAt, now)) {
          throw new RangeError('Envelope is outside its validity window');
        }
        if (!acknowledged && expiresAt - session.setup.prekeyExpiry > MAX_AGE) {
          throw new RangeError('Envelope exceeds its prekey expiry bound');
        }
        if (state) await validateRestored(pair, session, sender, recipient);
        keys = await step(session.chain);
        recipients.push(await wrapRecipient(pair, session, session.next, keys.wrap, contentKey, msgId, acknowledged));
        states.push(snapshotSession({ ...session, next: session.next + 1, chain: keys.next }));
      } finally {
        session.chain.fill(0);
        keys?.wrap.fill(0);
        keys?.next.fill(0);
      }
    }
    const prekeys = recipients.flatMap((entry) => 'prekey_id' in entry ? [entry.prekey_id] : []);
    if (new Set(prekeys).size !== prekeys.length) {
      throw new TypeError('Room envelope requires distinct prekeys');
    }
    const wire = await sealEnvelope(first, recipients, signing.privateSeed, contentKey, plaintext, msgId, now, expiresAt);
    if (trust.sequence !== trustSequence) throw new Error('Trust changed during pairwise operation');
    return { wire, states };
  } finally {
    signing.privateSeed.fill(0);
    plaintext?.fill(0);
    contentKey?.fill(0);
  }
}

export class Sender {
  #trust: Trust;
  #pair: Pair;
  #signingKey: ReturnType<typeof generateSigningKeyPair>;
  #session?: SendSession;
  #serial = new Serial();

  constructor(trust: Trust, pair: Pair, signingSeed: Uint8Array) {
    this.#trust = trust;
    this.#pair = copyPair(pair);
    requireBytes(signingSeed, 32, 'ML-DSA private seed');
    this.#signingKey = generateSigningKeyPair(signingSeed);
  }

  async seal(body: string | Payload, now: number, expiresAt: number, msgId?: Uint8Array): Promise<string> {
    if (msgId !== undefined) requireBytes(msgId, 16, 'Message ID');
    const id = msgId === undefined ? random(16) : new Uint8Array(msgId);
    const plaintext = encodePlaintext(body);
    try {
      return await this.#serial.run(() => this.#seal(plaintext, now, expiresAt, id));
    } finally {
      plaintext.fill(0);
    }
  }

  async #seal(plaintext: Bytes, now: number, expiresAt: number, msgId: Bytes): Promise<string> {
    requireInteger(now);
    requireInteger(expiresAt);
    const previous = this.#session;
    if (outsideValidityWindow(now, expiresAt, previous?.setup.openedAt ?? now, now)) {
      throw new RangeError('Envelope is outside its validity window');
    }
    if (previous?.next === MAX_MESSAGES) throw new RangeError('Pairwise session message limit reached');
    const encodedId = base64url(msgId);
    if (previous?.sent.has(encodedId)) throw new Error('Message ID already used in this session');
    const trustSequence = this.#trust.sequence;
    const [sender, recipient] = await authorize(this.#trust, this.#pair, now);
    if (!equalBytes(sender.publicKey, this.#signingKey.publicKey)) throw new Error('Signing seed does not match sender');
    const session = previous ?? { ...await startSender(this.#pair, sender, recipient, now), next: 0, sent: new Set<string>() };
    let keys: Awaited<ReturnType<typeof step>> | undefined;
    let contentKey: Bytes | undefined;
    let committed = false;
    try {
      if (expiresAt - session.setup.prekeyExpiry > MAX_AGE) throw new RangeError('Envelope exceeds its prekey expiry bound');
      keys = await step(session.chain);
      contentKey = random(32);
      const entry = await wrapRecipient(this.#pair, session, session.next, keys.wrap, contentKey, msgId, false);
      const wire = await sealEnvelope(this.#pair, [entry], this.#signingKey.privateSeed, contentKey, plaintext, msgId, now, expiresAt);
      if (this.#trust.sequence !== trustSequence) throw new Error('Trust changed during pairwise operation');

      session.chain.fill(0);
      session.chain = keys.next;
      session.next++;
      session.sent.add(encodedId);
      if (session.next === MAX_MESSAGES) session.chain.fill(0);
      this.#session = session;
      committed = true;
      return wire;
    } finally {
      if (!committed) {
        keys?.next.fill(0);
        if (!previous) session.chain.fill(0);
      }
      keys?.wrap.fill(0);
      contentKey?.fill(0);
    }
  }
}

interface ReceiveSession extends SendSetup {
  next: number;
  skipped: Map<number, Bytes>;
  received: Set<string>;
}

export class Receiver {
  #trust: Trust;
  #pair: Pair;
  #prekeySeed?: Bytes;
  #session?: ReceiveSession;
  #restored = false;
  #serial = new Serial();

  constructor(trust: Trust, pair: Pair, source: Uint8Array | ReceiveState) {
    this.#trust = trust;
    this.#pair = copyPair(pair);
    if (isBytes(source)) {
      requireBytes(source, 32, 'X-Wing secret key');
      this.#prekeySeed = new Uint8Array(source);
      return;
    }
    const session = restoreSession(this.#pair, source);
    const skipped = new Map<number, Bytes>();
    try {
      if (!Array.isArray(source.skipped) || !Array.isArray(source.received) || source.received.length < 1
        || source.skipped.length + source.received.length !== session.next) throw new TypeError('Invalid saved receive state');
      const received = new Set<string>();
      for (const id of source.received) {
        decodeField(id, 16);
        if (received.has(id)) throw new TypeError('Duplicate saved message ID');
        received.add(id);
      }
      for (const entry of source.skipped) {
        if (!Array.isArray(entry) || entry.length !== 2) throw new TypeError('Invalid saved skipped key');
        const [index, key] = entry;
        requireInteger(index);
        if (index >= session.next || skipped.has(index)) throw new RangeError('Invalid saved skipped key index');
        skipped.set(index, decodeField(key, 32));
      }
      this.#session = { ...session, skipped, received };
      this.#restored = true;
    } catch (error) {
      session.chain.fill(0);
      for (const key of skipped.values()) key.fill(0);
      throw error;
    }
  }

  snapshot(): ReceiveState | undefined {
    const session = this.#session;
    if (session) return {
      ...snapshotSession(session), skipped: [...session.skipped].map(([i, key]) => [i, base64url(key)]),
      received: [...session.received],
    };
  }

  async open(wire: string, now: number): Promise<string> {
    const payload = await this.openPayload(wire, now);
    if (payload.type !== 'text/plain') throw new PayloadError(new TypeError('Expected a text payload'));
    if (payload.attachments) throw new PayloadError(new TypeError('Use openPayload to receive attachments'));
    return payload.body;
  }

  async openPayload(wire: string, now: number): Promise<Payload> {
    return this.#serial.run(() => this.#open(wire, now));
  }

  async #openingCredentials(peer: Peer, current: Credentials, hash: Bytes, openedAt: number, now: number) {
    if (equalBytes(hash, current.certHash) && openedAt >= current.validFrom && openedAt < current.expiresAt) return current;
    const history = peer.historicalChains ?? (peer.historicalChain ? [peer.historicalChain] : []);
    for (const chain of history) {
      if (!equalBytes(hash, await digest(new Uint8Array(chain.instance)))) continue;
      const opening = await this.#trust.verifyHistorical(chain, peer.agentId, peer.instanceId, now, openedAt);
      if (!sameCredential(opening, current)) throw new EnvelopeError('Envelope certificate changed the peer identity');
      return opening;
    }
    throw new EnvelopeError('Envelope does not match the pair certificates');
  }

  async #start(message: Extract<Envelope, { hasSetup: true }>, sender: Credentials, recipient: Credentials): Promise<ReceiveSession> {
    let prekey: Awaited<ReturnType<typeof verifyPrekey>>;
    try {
      prekey = await verifyPrekey(this.#pair.prekey, recipient.publicKey, message.openedAt);
    } catch (error) {
      if (error instanceof PrekeyValidityError) throw new EnvelopeError(error.message, { cause: error });
      throw error;
    }
    if (this.#pair.strict && prekey.kind !== 'one-time') throw new EnvelopeError('Room requires a one-time prekey');
    if (!equalBytes(prekey.keyId, message.prekeyId)) throw new EnvelopeError('Envelope targets a different prekey');
    const seed = this.#prekeySeed!;
    const keypair = generateKeyPair(XWING_SUITE, seed);
    keypair.secretKey.fill(0);
    if (!equalBytes(keypair.publicKey, prekey.publicKey)) throw new Error('Prekey seed does not match recipient');
    let secret: Bytes;
    try {
      secret = decapsulate(XWING_SUITE, message.kemCiphertext, seed);
    } catch (error) {
      // Noble uses this error for low-order X25519 inputs. The local seed was checked above.
      if (error instanceof Error && error.message === 'invalid private or public key received') {
        throw new EnvelopeError('Invalid KEM ciphertext', { cause: error });
      }
      throw error;
    }
    try {
      const setup = await describeSetup(this.#pair, message.sessionId, message.openedAt, prekey.expiresAt,
        prekey.keyId, message.kemCiphertext, sender, recipient);
      const chain = await deriveRoot(secret, message.sessionId);
      return {
        id: message.sessionId, setup, chain, next: 0, skipped: new Map(), received: new Set(),
      };
    } finally {
      secret.fill(0);
    }
  }

  async #open(wire: string, now: number): Promise<Payload> {
    requireInteger(now);
    let entries: Envelope[];
    try {
      entries = parseEnvelopes(wire);
    } catch (error) {
      if (error instanceof SyntaxError || error instanceof TypeError || error instanceof RangeError) {
        throw new EnvelopeError(error.message, { cause: error });
      }
      throw error;
    }
    const { room, epoch, sender, recipient } = this.#pair;
    const message = entries.find(({ recipientInstance }) => equalBytes(recipientInstance, recipient.instanceId));
    if (!message || message.epoch !== epoch || !equalBytes(message.room, room)
      || !equalBytes(message.senderAgent, sender.agentId) || !equalBytes(message.senderInstance, sender.instanceId)) {
      throw new EnvelopeError('Envelope does not match the pair');
    }
    const n = message.n;
    const previous = this.#session;
    if (!message.hasSetup && !previous) throw new EnvelopeError('Envelope requires an established pairwise session');
    const openedAt = message.openedAt ?? message.ts;
    if (outsideValidityWindow(message.ts, message.exp, openedAt, now)) {
      throw new EnvelopeError('Envelope is outside its validity window');
    }
    const trustSequence = this.#trust.sequence;
    const current = await authorize(this.#trust, this.#pair, now);
    await Promise.all([sender, recipient].map(async (peer, i) => {
      if (!peer.messageChain && current[i].validFrom <= message.ts && message.ts < current[i].expiresAt) return;
      const chain = peer.messageChain ?? peer.chain;
      const historical = await this.#trust.verifyHistorical(chain, peer.agentId, peer.instanceId, now, message.ts);
      if (!sameCredential(historical, current[i])) {
        throw new EnvelopeError('Envelope certificate changed the peer identity');
      }
    }));
    if (!verify(CONTEXT, envelopeSignatureInput(message.headerBytes, message.ciphertext), message.signature,
      current[0].publicKey)) {
      throw new EnvelopeError('Invalid envelope signature');
    }
    let opening: [Credentials, Credentials] | undefined;
    if (previous) {
      const { setup } = previous;
      if (this.#restored) await validateRestored(this.#pair, previous, ...current);
      else await checkPins(setup, ...current);
      if (!equalBytes(message.sessionId, previous.id) || (message.hasSetup && (setup.openedAt !== openedAt
        || base64url(message.prekeyId) !== setup.prekeyId || base64url(message.kemCiphertext) !== setup.kemCiphertext
        || base64url(message.senderCertHash) !== setup.senderCertHash || base64url(message.recipientCertHash) !== setup.recipientCertHash))) {
        throw new EnvelopeError('Envelope does not match the pairwise session');
      }
      if (!message.hasSetup && outsideValidityWindow(message.ts, message.exp, setup.openedAt, now)) {
        throw new EnvelopeError('Envelope is outside its validity window');
      }
    } else if (message.hasSetup) {
      const id = await sessionId(this.#pair, message.senderCertHash, message.recipientCertHash,
        message.prekeyId, message.kemCiphertext, message.openedAt);
      if (!equalBytes(message.sessionId, id)) throw new EnvelopeError('Envelope does not match the pairwise session');
      opening = await Promise.all([
        this.#openingCredentials(sender, current[0], message.senderCertHash, openedAt, now),
        this.#openingCredentials(recipient, current[1], message.recipientCertHash, openedAt, now),
      ]);
    }
    const msgId = base64url(message.msgId);
    if (previous?.received.has(msgId)) throw new EnvelopeError('Replayed envelope');
    if (previous && n < previous.next && !previous.skipped.has(n)) throw new EnvelopeError('Replayed envelope index');
    if (message.ts - now > FUTURE_SKEW) {
      throw new FutureEnvelopeError('Envelope timestamp is ahead of the local clock');
    }
    if (previous) return this.#decrypt(message, previous, msgId, trustSequence);
    if (!message.hasSetup || !opening) throw new EnvelopeError('Envelope requires an established pairwise session');
    const session = await this.#start(message, ...opening);
    return this.#decrypt(message, session, msgId, trustSequence);
  }

  async #decrypt(message: Envelope, session: ReceiveSession, msgId: string, trustSequence: number | undefined): Promise<Payload> {
    const n = message.n;
    const delayed = n < session.next;
    const staged = new Map<number, Bytes>();
    let chain = session.chain;
    let wrapKey = session.skipped.get(n);
    let contentKey: Bytes | undefined;
    let plaintext: Bytes | undefined;
    let committed = false;
    try {
      if (message.hasSetup && message.exp - session.setup.prekeyExpiry > MAX_AGE) {
        throw new EnvelopeError('Envelope exceeds its prekey expiry bound');
      }
      for (let i = session.next; i <= n; i++) {
        const keys = await step(chain);
        if (chain !== session.chain) chain.fill(0);
        chain = keys.next;
        if (i === n) wrapKey = keys.wrap;
        else staged.set(i, keys.wrap);
      }
      if (!wrapKey) throw new Error('Missing receive wrap key');
      const wrapped = message.wrappedKey;
      contentKey = await crypt('decrypt', wrapKey, wrapped.subarray(0, 12), wrapped.subarray(12),
        wrapAAD(this.#pair, session.id, n, message.msgId));
      if (!equalBytes(message.commitment, await commitKey(contentKey))) throw new EnvelopeError('Invalid content key commitment');
      plaintext = await crypt('decrypt', contentKey, message.nonce, message.ciphertext, message.headerBytes);
      let payload: Payload | PayloadError;
      try {
        payload = decodePayload(plaintext);
      } catch (error) {
        if (!(error instanceof TypeError)) throw error;
        payload = new PayloadError(error);
      }
      if (this.#trust.sequence !== trustSequence) throw new Error('Trust changed during pairwise operation');

      if (delayed) {
        session.skipped.delete(n);
      } else {
        session.chain.fill(0);
        session.chain = chain;
        session.next = n + 1;
        if (session.next === MAX_MESSAGES) session.chain.fill(0);
        for (const [index, key] of staged) session.skipped.set(index, key);
      }
      session.received.add(msgId);
      this.#session = session;
      this.#prekeySeed?.fill(0);
      this.#prekeySeed = undefined;
      this.#restored = false;
      committed = true;
      if (payload instanceof PayloadError) throw payload;
      return payload;
    } finally {
      if (committed || !delayed) wrapKey?.fill(0);
      if (!committed) {
        if (chain !== session.chain) chain.fill(0);
        if (!this.#session) session.chain.fill(0);
        for (const key of staged.values()) key.fill(0);
      }
      contentKey?.fill(0);
      plaintext?.fill(0);
    }
  }
}
