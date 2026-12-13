import { concatBytes, equalBytes } from '@noble/post-quantum/utils.js';
import { requireBytes } from './bytes.ts';
import type { Chain, Trust } from './identity.ts';
import { generateSigningKeyPair, sign, verify } from './mldsa.ts';
import {
  base64url, decodePayload, encodePlaintext, envelopeSignatureInput, MAX_RECIPIENTS, parseEnvelopes, type Envelope,
  type Payload, requireInteger, requireWireSize, uint32, uint64, utf8,
} from './pairwise-wire.ts';
import { PrekeyValidityError, verifyPrekey } from './prekey.ts';
import { decapsulate, encapsulate, generateKeyPair, XWING_SUITE } from './xwing.ts';

export type { Payload } from './pairwise-wire.ts';

export interface Peer {
  agentId: Uint8Array;
  instanceId: Uint8Array;
  chain: Chain;
  historicalChain?: Chain;
}

export interface Pair {
  room: Uint8Array;
  epoch: number;
  sender: Peer;
  recipient: Peer;
  prekey: Uint8Array;
  strict: boolean;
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

const CONTEXT = 'asm/v1/envelope';
const MAX_MESSAGES = 1000;
const MAX_AGE = 30 * 86400;
const FUTURE_SKEW = 300;
const ROOT_LABEL = utf8.encode('asm/v1/root');
const MESSAGE_LABEL = utf8.encode('asm/v1/message');
const CHAIN_LABEL = utf8.encode('asm/v1/chain');
const COMMIT_LABEL = utf8.encode('asm/v1/commit');

function copyPeer(peer: Peer): Peer {
  requireBytes(peer.agentId, 16, 'Agent ID');
  requireBytes(peer.instanceId, 16, 'Instance ID');
  requireBytes(peer.chain.admin, undefined, 'Admin certificate');
  requireBytes(peer.chain.instance, undefined, 'Instance certificate');
  const result: Peer = {
    agentId: new Uint8Array(peer.agentId),
    instanceId: new Uint8Array(peer.instanceId),
    chain: { admin: new Uint8Array(peer.chain.admin), instance: new Uint8Array(peer.chain.instance) },
  };
  if (peer.historicalChain) {
    requireBytes(peer.historicalChain.admin, undefined, 'Historical admin certificate');
    requireBytes(peer.historicalChain.instance, undefined, 'Historical instance certificate');
    result.historicalChain = {
      admin: new Uint8Array(peer.historicalChain.admin), instance: new Uint8Array(peer.historicalChain.instance),
    };
  }
  return result;
}

function copyPair(pair: Pair): Pair {
  requireBytes(pair.room, 32, 'Room ID');
  requireBytes(pair.prekey, 4575, 'Signed prekey');
  requireInteger(pair.epoch);
  if (typeof pair.strict !== 'boolean') throw new TypeError('Expected a strict room policy');
  const sender = copyPeer(pair.sender);
  const recipient = copyPeer(pair.recipient);
  if (equalBytes(sender.instanceId, recipient.instanceId)) throw new TypeError('Pairwise roles must be distinct');
  return {
    room: new Uint8Array(pair.room), epoch: pair.epoch, prekey: new Uint8Array(pair.prekey),
    strict: pair.strict, sender, recipient,
  };
}

function authorize(trust: Trust, { sender, recipient }: Pair, now: number) {
  return Promise.all([
    trust.verify(sender.chain, sender.agentId, sender.instanceId, now),
    trust.verify(recipient.chain, recipient.agentId, recipient.instanceId, now),
  ]);
}

function outsideValidityWindow(ts: number, exp: number, openedAt: number, now: number): boolean {
  return exp <= ts || exp <= now || exp - ts > MAX_AGE || ts < openedAt || ts - openedAt >= MAX_AGE;
}

function outsideCredentialValidity(credentials: Credentials[], openedAt: number, ts: number): boolean {
  return credentials.some(({ validFrom, expiresAt }) => openedAt < validFrom || ts >= expiresAt);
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
  openedAt: number;
  prekeyId: Bytes;
  prekeyExpiry: number;
  ciphertext: Bytes;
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
    return { id, openedAt: now, prekeyId: prekey.keyId, prekeyExpiry: prekey.expiresAt, ciphertext, chain };
  } finally {
    sharedSecret.fill(0);
  }
}

async function wrapRecipient(pair: Pair, session: SendSetup, n: number, wrapKey: Bytes, contentKey: Bytes,
  msgId: Bytes, sender: Credentials, recipient: Credentials) {
  const wrapNonce = random(12);
  const wrapped = await crypt('encrypt', wrapKey, wrapNonce, contentKey, wrapAAD(pair, session.id, n, msgId));
  return {
    instance: base64url(pair.recipient.instanceId), session_id: base64url(session.id), n,
    wrapped_key: base64url(concatBytes(wrapNonce, wrapped)), prekey_id: base64url(session.prekeyId),
    kem_ct: base64url(session.ciphertext), opened_at: session.openedAt,
    sender_cert_hash: base64url(sender.certHash), recipient_cert_hash: base64url(recipient.certHash),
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
  requireInteger(now);
  requireInteger(expiresAt);
  requireBytes(seed, 32, 'ML-DSA private seed');
  requireBytes(messageId, 16, 'Message ID');
  if (outsideValidityWindow(now, expiresAt, now, now)) throw new RangeError('Envelope is outside its validity window');
  if (!Array.isArray(pairs) || pairs.length < 1 || pairs.length > MAX_RECIPIENTS) {
    throw new TypeError('Room envelope requires one to three recipients');
  }
  const peers = Array.from(pairs, copyPair);
  const [first] = peers;
  if (peers.some(({ room, strict, epoch, sender }) => !strict || epoch !== 1 || !equalBytes(room, first.room)
    || !equalBytes(sender.agentId, first.sender.agentId) || !equalBytes(sender.instanceId, first.sender.instanceId)
    || !equalBytes(sender.chain.admin, first.sender.chain.admin) || !equalBytes(sender.chain.instance, first.sender.chain.instance))) {
    throw new TypeError('Room envelope requires the same sender and strict epoch 1 room');
  }
  if (new Set(peers.map(({ recipient }) => base64url(recipient.instanceId))).size !== peers.length) {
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
    for (const pair of peers) {
      const peer = pair.recipient;
      const recipient = await trust.verify(peer.chain, peer.agentId, peer.instanceId, now);
      if ([sender, recipient].some(({ kind, coHosted }) => kind !== 'agent' || coHosted)) {
        throw new Error('Room membership does not match the strict room policy');
      }
      const setup = await startSender(pair, sender, recipient, now);
      let keys: Awaited<ReturnType<typeof step>> | undefined;
      try {
        if (expiresAt - setup.prekeyExpiry > MAX_AGE) throw new RangeError('Envelope exceeds its prekey expiry bound');
        keys = await step(setup.chain);
        recipients.push(await wrapRecipient(pair, setup, 0, keys.wrap, contentKey, msgId, sender, recipient));
      } finally {
        setup.chain.fill(0);
        keys?.wrap.fill(0);
        keys?.next.fill(0);
      }
    }
    if (new Set(recipients.map(({ prekey_id }) => prekey_id)).size !== recipients.length) {
      throw new TypeError('Room envelope requires distinct prekeys');
    }
    const wire = await sealEnvelope(first, recipients, signing.privateSeed, contentKey, plaintext, msgId, now, expiresAt);
    if (trust.sequence !== trustSequence) throw new Error('Trust changed during pairwise operation');
    return wire;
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
    if (outsideValidityWindow(now, expiresAt, previous?.openedAt ?? now, now)) {
      throw new RangeError('Envelope is outside its validity window');
    }
    if (previous?.next === MAX_MESSAGES) throw new RangeError('Pairwise session message limit reached');
    const encodedId = base64url(msgId);
    if (previous?.sent.has(encodedId)) throw new Error('Message ID already used in this session');
    const trustSequence = this.#trust.sequence;
    const credentials = await authorize(this.#trust, this.#pair, now);
    const [sender, recipient] = credentials;
    if (outsideCredentialValidity(credentials, previous?.openedAt ?? now, now)) {
      throw new RangeError('Envelope time is outside its certificate validity');
    }
    if (!equalBytes(sender.publicKey, this.#signingKey.publicKey)) throw new Error('Signing seed does not match sender');
    const session = previous ?? { ...await startSender(this.#pair, sender, recipient, now), next: 0, sent: new Set<string>() };
    let keys: Awaited<ReturnType<typeof step>> | undefined;
    let contentKey: Bytes | undefined;
    let committed = false;
    try {
      if (expiresAt - session.prekeyExpiry > MAX_AGE) throw new RangeError('Envelope exceeds its prekey expiry bound');
      keys = await step(session.chain);
      contentKey = random(32);
      const entry = await wrapRecipient(this.#pair, session, session.next, keys.wrap, contentKey, msgId, sender, recipient);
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

interface ReceiveSession {
  id: Bytes;
  prekeyExpiry: number;
  chain: Bytes;
  next: number;
  skipped: Map<number, Bytes>;
  received: Set<string>;
}

export class Receiver {
  #trust: Trust;
  #pair: Pair;
  #prekeySeed: Bytes;
  #session?: ReceiveSession;
  #serial = new Serial();

  constructor(trust: Trust, pair: Pair, prekeySeed: Uint8Array) {
    this.#trust = trust;
    this.#pair = copyPair(pair);
    requireBytes(prekeySeed, 32, 'X-Wing secret key');
    this.#prekeySeed = new Uint8Array(prekeySeed);
  }

  async open(wire: string, now: number): Promise<string> {
    const payload = await this.openPayload(wire, now);
    if (payload.type !== 'text/plain') throw new PayloadError(new TypeError('Expected a text payload'));
    return payload.body;
  }

  async openPayload(wire: string, now: number): Promise<Payload> {
    return this.#serial.run(() => this.#open(wire, now));
  }

  async #start(message: Envelope, recipient: Credentials): Promise<ReceiveSession> {
    let prekey: Awaited<ReturnType<typeof verifyPrekey>>;
    try {
      prekey = await verifyPrekey(this.#pair.prekey, recipient.publicKey, message.openedAt);
    } catch (error) {
      if (error instanceof PrekeyValidityError) throw new EnvelopeError(error.message, { cause: error });
      throw error;
    }
    if (this.#pair.strict && prekey.kind !== 'one-time') throw new EnvelopeError('Room requires a one-time prekey');
    if (!equalBytes(prekey.keyId, message.prekeyId)) throw new EnvelopeError('Envelope targets a different prekey');
    const keypair = generateKeyPair(XWING_SUITE, this.#prekeySeed);
    keypair.secretKey.fill(0);
    if (!equalBytes(keypair.publicKey, prekey.publicKey)) throw new Error('Prekey seed does not match recipient');
    let secret: Bytes;
    try {
      secret = decapsulate(XWING_SUITE, message.kemCiphertext, this.#prekeySeed);
    } catch (error) {
      // Noble uses this error for low-order X25519 inputs. The local seed was checked above.
      if (error instanceof Error && error.message === 'invalid private or public key received') {
        throw new EnvelopeError('Invalid KEM ciphertext', { cause: error });
      }
      throw error;
    }
    try {
      const chain = await deriveRoot(secret, message.sessionId);
      return {
        id: message.sessionId, prekeyExpiry: prekey.expiresAt, chain, next: 0, skipped: new Map(), received: new Set(),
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
    const { room, epoch, sender, recipient, strict } = this.#pair;
    const message = entries.find(({ recipientInstance }) => equalBytes(recipientInstance, recipient.instanceId));
    if (!message || (entries.length > 1 && !strict)) throw new EnvelopeError('Envelope does not match the pair');
    if (outsideValidityWindow(message.ts, message.exp, message.openedAt, now)) {
      throw new EnvelopeError('Envelope is outside its validity window');
    }
    if (message.epoch !== epoch || !equalBytes(message.room, room)
      || !equalBytes(message.senderAgent, sender.agentId) || !equalBytes(message.senderInstance, sender.instanceId)) {
      throw new EnvelopeError('Envelope does not match the pair');
    }
    const n = message.n;
    if (n >= MAX_MESSAGES) throw new EnvelopeError('Pairwise session message limit exceeded');
    const trustSequence = this.#trust.sequence;
    const current = await authorize(this.#trust, this.#pair, now);
    const credentials = await Promise.all([sender, recipient].map(async (peer, i) => {
      if (!peer.historicalChain) return current[i];
      const historical = await this.#trust.verifyHistorical(peer.historicalChain, peer.agentId, peer.instanceId, now, message.ts);
      if (!equalBytes(historical.publicKey, current[i].publicKey) || historical.kind !== current[i].kind
        || historical.coHosted !== current[i].coHosted) {
        throw new EnvelopeError('Envelope certificate changed the peer identity');
      }
      return historical;
    }));
    if (outsideCredentialValidity(credentials, message.openedAt, message.ts)) {
      throw new EnvelopeError('Envelope time is outside its certificate validity');
    }
    const [senderCredentials, recipientCredentials] = credentials;
    if (!equalBytes(message.senderCertHash, senderCredentials.certHash)
      || !equalBytes(message.recipientCertHash, recipientCredentials.certHash)) {
      throw new EnvelopeError('Envelope does not match the pair certificates');
    }
    if (!verify(CONTEXT, envelopeSignatureInput(message.headerBytes, message.ciphertext), message.signature,
      senderCredentials.publicKey)) {
      throw new EnvelopeError('Invalid envelope signature');
    }
    const id = await sessionId(this.#pair, message.senderCertHash, message.recipientCertHash,
      message.prekeyId, message.kemCiphertext, message.openedAt);
    const previous = this.#session;
    if (!equalBytes(message.sessionId, id) || (previous && !equalBytes(previous.id, id))) {
      throw new EnvelopeError('Envelope does not match the pairwise session');
    }
    const msgId = base64url(message.msgId);
    if (previous?.received.has(msgId)) throw new EnvelopeError('Replayed envelope');
    if (previous && n < previous.next && !previous.skipped.has(n)) throw new EnvelopeError('Replayed envelope index');
    if (message.ts - now > FUTURE_SKEW) {
      throw new FutureEnvelopeError('Envelope timestamp is ahead of the local clock');
    }
    const session = previous ?? await this.#start(message, recipientCredentials);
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
      if (message.exp - session.prekeyExpiry > MAX_AGE) {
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
      this.#prekeySeed.fill(0);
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
