import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import test from 'node:test';
import { setupPairwise } from '../examples/handoff.ts';
import { sign } from '../src/crypto/mldsa.ts';
import {
  base64url, decodePayload, encodePlaintext, envelopeSignatureInput, parseEnvelope,
  parseJsonBody, type Payload, uint32, utf8,
} from '../src/crypto/pairwise-wire.ts';
import { EnvelopeError, FutureEnvelopeError, PayloadError, Receiver, sealRoom, sealSessions, Sender, sessionId,
  type SendState,
} from '../src/crypto/pairwise.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';

const setup = () => setupPairwise(1780000000);

function alterHeader(wire: string, change: (header: string) => string): string {
  const envelope = JSON.parse(wire);
  envelope.h = Buffer.from(change(Buffer.from(envelope.h, 'base64url').toString('utf8'))).toString('base64url');
  return JSON.stringify(envelope);
}

function corruptPayload(wire: string, seed: Uint8Array): string {
  const envelope = JSON.parse(wire);
  const ciphertext = Buffer.from(envelope.c, 'base64url');
  ciphertext[0] ^= 1;
  envelope.c = ciphertext.toString('base64url');
  return resign(JSON.stringify(envelope), seed);
}

function resign(wire: string, seed: Uint8Array) {
  const envelope = JSON.parse(wire);
  const header = Buffer.from(envelope.h, 'base64url');
  const ciphertext = Buffer.from(envelope.c, 'base64url');
  envelope.s = Buffer.from(sign('asm/v1/envelope', envelopeSignatureInput(header, ciphertext), seed)).toString('base64url');
  return JSON.stringify(envelope);
}

test('pairwise handoff and reply authenticate separately and copy caller inputs', async () => {
  const { trust, forward, reply, now } = await setup();
  for (const direction of [forward, reply]) {
    const seed = direction.signingSeed.slice();
    const prekey = direction.pair.prekey.slice();
    const secret = direction.prekeySeed.slice();
    const pair = { ...direction.pair, prekey };
    const sender = new Sender(trust, pair, seed);
    const receiver = new Receiver(trust, pair, secret);
    seed.fill(0);
    secret.fill(0);
    prekey.fill(0);
    const body = 'Handoff 🔐 — ready for review';
    const wire = await sender.seal(body, now, now + 1800);
    assert.equal(wire.includes(body), false);
    const { v, h, c, s } = JSON.parse(wire);
    assert.equal(await receiver.open(JSON.stringify({ c, s, v, h }), now), body);
    await assert.rejects(receiver.open(wire, now), /Replay/i);
  }
});

test('pairwise hosting policy requires opt-in for opening and resuming co-hosted sessions', async () => {
  const { trust, forward, reply, now } = await setupPairwise(1780000000, true);
  const exp = now + 1800;
  const denied = /independently hosted agents/;
  const id = () => crypto.getRandomValues(new Uint8Array(16));
  for (const { pair, signingSeed, prekeySeed } of [forward, reply]) {
    const allowed = { ...pair, allowCoHosted: true };
    await assert.rejects(new Sender(trust, pair, signingSeed).seal('blocked', now, exp), denied);
    await assert.rejects(sealRoom(trust, [pair], signingSeed, 'blocked', now, exp, id()), denied);
    await assert.rejects(sealRoom(trust, [allowed, pair], signingSeed, 'mixed policies', now, exp, id()), /same sender, policy/);
    const first = await sealSessions(trust, [{ pair: allowed, acknowledged: false }], signingSeed, 'first', now, exp, id());
    await assert.rejects(new Receiver(trust, pair, prekeySeed).open(first.wire, now), denied);
    const receiver = new Receiver(trust, allowed, prekeySeed);
    assert.equal(await receiver.open(first.wire, now), 'first');
    const target = { pair: allowed, state: first.states[0], acknowledged: true };
    await assert.rejects(sealSessions(trust, [{ ...target, pair }], signingSeed, 'blocked', now, exp, id()), denied);
    const next = await sealSessions(trust, [target], signingSeed, 'second', now, exp, id());
    const restored = receiver.snapshot()!;
    await assert.rejects(new Receiver(trust, pair, restored).open(next.wire, now), denied);
    assert.equal(await new Receiver(trust, allowed, restored).open(next.wire, now), 'second');
  }
});

test('human certificates require a consistent room opt-in during session setup and resumption', async () => {
  const { trust, forward, reply, now } = await setupPairwise(1780000000, false, 'human');
  const expiresAt = now + 1800;
  const id = () => crypto.getRandomValues(new Uint8Array(16));
  for (const { pair, signingSeed, prekeySeed } of [forward, reply]) {
    const allowed = { ...pair, allowHumans: true };
    await assert.rejects(sealRoom(trust, [pair], signingSeed, 'blocked', now, expiresAt, id()), /requires agents/);
    await assert.rejects(sealRoom(trust, [allowed, pair], signingSeed, 'mixed', now, expiresAt, id()), /same sender, policy/);
    const first = await sealSessions(trust, [{ pair: allowed, acknowledged: false }], signingSeed, 'first', now, expiresAt, id());
    await assert.rejects(new Receiver(trust, pair, prekeySeed).open(first.wire, now), /requires agents/);
    const receiver = new Receiver(trust, allowed, prekeySeed);
    assert.equal(await receiver.open(first.wire, now), 'first');
    const second = await sealSessions(trust, [
      { pair: allowed, state: first.states[0], acknowledged: true },
    ], signingSeed, 'second', now, expiresAt, id());
    const state = receiver.snapshot()!;
    await assert.rejects(new Receiver(trust, pair, state).open(second.wire, now), /requires agents/);
    assert.equal(await new Receiver(trust, allowed, state).open(second.wire, now), 'second');
  }
});

test('pairwise payloads preserve the media type and take a snapshot before sealing', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const body = { type: 'review_requested', items: [42, 0.125, null, '🔐'] };
  const expected = structuredClone(body);
  const pending = sender.seal({ type: 'application/json', body }, now, now + 1800);
  body.items[0] = 99;
  const wire = await pending;
  assert.equal(wire.includes('review_requested'), false);
  assert.deepEqual(await receiver.openPayload(wire, now), { type: 'application/json', body: expected });
  await assert.rejects(receiver.openPayload(wire, now), /Replayed envelope/);

  const json = await sender.seal({ type: 'application/json', body: 'a JSON string' }, now, now + 1800);
  await assert.rejects(receiver.open(json, now), PayloadError);
  await assert.rejects(receiver.openPayload(json, now), /Replayed envelope/);
  const text = { type: 'text/plain', body: '{"pr":42}' } as const;
  assert.deepEqual(await receiver.openPayload(await sender.seal(text, now, now + 1800), now), text);
  assert.deepEqual(encodePlaintext(text), encodePlaintext(text.body));
  assert.deepEqual(encodePlaintext({ ...text, attachments: [] }), encodePlaintext(text));
  assert.deepEqual(decodePayload(encodePlaintext({ ...text, attachments: [] })), text);
});

test('pairwise inline attachments encrypt binary data and are consumed by text-only open', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const bytes = Uint8Array.of(0x00, 0xfb, 0xff, 0x42, 0xd8);
  const attachments = [{ name: '🔐 draft.bin', data: base64url(bytes) }, { name: 'empty.txt', data: '' }];
  const expected = structuredClone(attachments);
  const message = { type: 'text/plain', body: 'Review these files', attachments } as const;
  const id = new Uint8Array(16);
  await assert.rejects(sender.seal({ ...message, attachments: [{ name: 'private.bin', data: 'AB' }] }, now, now + 1800, id),
    { name: 'TypeError', message: 'Invalid payload attachments' });
  const first = sender.seal(message, now, now + 1800, id);
  attachments[0].name = 'changed.bin';
  attachments[0].data = '';
  attachments.pop();
  const wire = await first;
  assert.equal(parseEnvelope(wire).n, 0);
  const { h } = JSON.parse(wire);
  const header = Buffer.from(h, 'base64url').toString('utf8');
  for (const secret of [message.body, expected[0].name, expected[0].data, expected[1].name]) {
    assert.equal(header.includes(secret), false);
  }
  const opened = await receiver.openPayload(wire, now);
  assert.deepEqual(opened, { ...message, attachments: expected });
  assert.deepEqual(Uint8Array.from(Buffer.from(opened.attachments![0].data, 'base64url')), bytes);

  const attached = await sender.seal(message, now, now + 1800);
  await assert.rejects(receiver.open(attached, now), PayloadError);
  await assert.rejects(receiver.openPayload(attached, now), /Replayed envelope/);
  assert.equal(await receiver.open(await sender.seal('plain text', now, now + 1800), now), 'plain text');
});

test('inline attachment inputs reject malformed values without calling accessors or disclosing contents', () => {
  const attachment = { name: 'file.bin', data: 'AA' };
  const text = { type: 'text/plain', body: 'private text' } as const;
  let called = false;
  const accessor = () => { called = true; return attachment; };
  const indexAccessor = Object.defineProperty([], '0', { enumerable: true, get: accessor });
  const inherited = Object.assign(Object.create({ attachments: [attachment] }), text);
  for (const payload of [inherited, { ...text, get attachments() { return accessor(); } }, { ...text, extra: true }]) {
    assert.throws(() => encodePlaintext(payload as Payload), { name: 'TypeError', message: 'Invalid payload fields' });
  }
  for (const attachments of [
    undefined, null, {}, Array(1), indexAccessor, Object.assign([attachment], { extra: true }),
    Object.assign([attachment], { [Symbol()]: true }), [null], ['file.bin'], [{ name: 'file.bin' }],
    [{ ...attachment, extra: true }], [Object.defineProperty({ ...attachment }, 'hidden', { value: true })],
    [{ name: 'file.bin', get data() { return accessor(); } }], [{ name: 'file.bin', data: 42 }],
    [new Proxy(attachment, { ownKeys() { throw new Error('private details'); } })],
    [attachment, { ...attachment, data: '' }],
    ...['', '.', '..', 'folder/file', 'folder\\file', 'file\0', 'file\n', 'file\u007f', '\ud800']
      .map((name) => [{ ...attachment, name }]),
    ...['A', 'AB', 'AAB', 'AA=', 'AA\n', 'A/A', 'A+A'].map((data) => [{ ...attachment, data }]),
  ]) {
    assert.throws(() => encodePlaintext({ ...text, attachments } as Payload),
      { name: 'TypeError', message: 'Invalid payload attachments' });
  }
  assert.equal(called, false);
});

test('JSON payloads accept one interoperable value and reject ambiguous or lossy inputs', () => {
  const depth64 = '['.repeat(64) + '0' + ']'.repeat(64);
  const depth65 = '[' + depth64 + ']';
  for (const raw of [
    'null', 'false', '"🔐"', ' -9.5e-1 ', '9007199254740991', '-9007199254740991',
    '{"a":[{"a":1e2}], "🚀":"\\uD83D\\uDE80", "__proto__":null}', depth64,
  ]) {
    const body = parseJsonBody(raw);
    assert.deepEqual(body, JSON.parse(raw));
    assert.deepEqual(decodePayload(encodePlaintext({ type: 'application/json', body })), { type: 'application/json', body });
  }

  for (const raw of [
    '', 'null true', '{"x":1,"\\u0078":2}', '["\\uD800"]', '{"\\uDC00":0}',
    '9007199254740992', '-9007199254740992', '9007199254740992e0', '9007199254740992.0', '1.5e20', '1e400', depth65,
  ]) {
    assert.throws(() => parseJsonBody(raw), TypeError);
  }
  assert.throws(() => parseJsonBody('private invalid text'), { name: 'TypeError', message: 'Invalid payload JSON' });

  let called = false;
  const hook = () => { called = true; return null; };
  const cyclic: { self?: unknown } = {};
  cyclic.self = cyclic;
  for (const body of [
    undefined, NaN, Infinity, 9007199254740992, 1.5e20, 1n, Symbol(), hook, '\ud800', new Date(), cyclic, Array(1),
    { hidden: undefined }, { toJSON: hook }, { get x() { return hook(); } }, { [Symbol()]: true },
    new Proxy({}, { ownKeys() { throw new Error('private caught error'); } }), JSON.parse(depth65),
  ]) {
    assert.throws(() => encodePlaintext({ type: 'application/json', body }),
      { name: 'TypeError', message: 'Invalid JSON payload value' });
  }
  assert.equal(called, false);
});

test('a failed seal erases its plaintext and leaves the ratchet reusable', async (t) => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  let plaintext: Uint8Array | undefined;
  const failure = t.mock.method(crypto.subtle, 'encrypt', async (...args: Parameters<typeof encrypt>) => {
    const [, , data] = args;
    if (data instanceof Uint8Array && data.length >= 1024) {
      plaintext = data;
      throw new Error('Test encryption failure');
    }
    return encrypt(...args);
  });
  const message = { type: 'application/json', body: 42 } as const;
  const id = new Uint8Array(16);
  await assert.rejects(sender.seal(message, now, now + 1800, id), /Test encryption failure/);
  failure.mock.restore();
  assert.ok(plaintext?.every((byte) => byte === 0));
  const wire = await sender.seal(message, now, now + 1800, id);
  assert.equal(parseEnvelope(wire).n, 0);
  assert.deepEqual(await receiver.openPayload(wire, now), message);
});

test('pairwise ratchets keep skipped keys after failed authentication and serialize concurrent use', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const exp = now + 1800;
  const [zero, one, two] = await Promise.all(['first', 'second', 'third'].map((text) => sender.seal(text, now, exp)));
  await assert.rejects(receiver.open(corruptPayload(two, forward.signingSeed), now), EnvelopeError);
  assert.equal(await receiver.open(two, now), 'third');
  await assert.rejects(receiver.open(corruptPayload(zero, forward.signingSeed), now));
  const wrongCommitment = alterHeader(one, (original) => {
    const header = JSON.parse(original);
    const commitment = Buffer.from(header.key_commitment, 'base64url');
    commitment[0] ^= 1;
    header.key_commitment = commitment.toString('base64url');
    return JSON.stringify(header);
  });
  await assert.rejects(receiver.open(resign(wrongCommitment, forward.signingSeed), now), /content key commitment/);
  const received = await Promise.allSettled([receiver.open(zero, now), receiver.open(zero, now), receiver.open(one, now)]);
  assert.deepEqual(received.map((item) => item.status === 'fulfilled' ? item.value : item.status), [
    'first', 'rejected', 'second',
  ]);
  await assert.rejects(receiver.open(one, now), /Replay/i);
});

test('restored session setup corruption is distinct from permanent wire rejection', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  assert.equal(await receiver.open(await sender.seal('opening', now, now + 1800), now), 'opening');
  const wire = await sender.seal('next', now, now + 1800);
  const saved = receiver.snapshot()!;
  const wrongHash = base64url(new Uint8Array(32));
  for (const [overrides, diagnostic] of [
    [{ senderKeyHash: wrongHash }, /current peer keys/],
    [{ prekeyExpiry: saved.prekeyExpiry + 1 }, /saved session setup/],
    [{ openedAt: saved.openedAt + 1 }, /saved session setup/],
    [{ senderCertHash: wrongHash }, /saved session setup/],
  ] as const) {
    const damaged = new Receiver(trust, forward.pair, { ...saved, ...overrides });
    await assert.rejects(damaged.open(wire, now),
      (error: Error) => !(error instanceof EnvelopeError) && diagnostic.test(error.message));
  }
  const mismatched = alterHeader(wire, (original) => {
    const header = JSON.parse(original);
    header.recipients[0].sender_cert_hash = wrongHash;
    return JSON.stringify(header);
  });
  const restored = new Receiver(trust, forward.pair, saved);
  await assert.rejects(restored.open(resign(mismatched, forward.signingSeed), now), EnvelopeError);
  assert.equal(await restored.open(wire, now), 'next');
});

test('saved skipped keys must be two-element arrays', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const first = await sender.seal('first', now, now + 1800);
  await receiver.open(await sender.seal('second', now, now + 1800), now);
  const saved = receiver.snapshot()!;
  const [entry] = saved.skipped;
  for (const malformed of [[...entry, 'extra'], [entry[0]], new Set(entry)]) {
    assert.throws(() => new Receiver(trust, forward.pair, { ...saved, skipped: [malformed as typeof entry] }),
      /Invalid saved skipped key/);
  }
  assert.equal(await new Receiver(trust, forward.pair, saved).open(first, now), 'first');
});

test('exhausted snapshots carry no chain key and restore skipped receive keys', async () => {
  const { trust, forward, now } = await setup();
  const { pair, prekeySeed, signingSeed } = forward;
  const seal = (index: number, state?: SendState) => sealSessions(trust, [{ pair, state, acknowledged: false }],
    signingSeed, String(index), now, now + 1800, crypto.getRandomValues(new Uint8Array(16)));
  const opening = await seal(0);
  const [first] = opening.states;
  let chain = Buffer.from(first.chainKey!, 'base64url');
  // Advance past messages 1–998 without signing wires the receiver will never open.
  for (let index = 1; index < 999; index++) chain = createHmac('sha256', chain).update('asm/v1/chain').digest();
  const last = await seal(999, { ...first, next: 999, chainKey: base64url(chain) });
  assert.equal(last.states[0].next, 1000);
  assert.equal(last.states[0].chainKey, null);
  await assert.rejects(seal(1000, last.states[0]), /message limit/);
  const receiver = new Receiver(trust, pair, prekeySeed);
  assert.equal(await receiver.open(last.wire, now), '999');
  const saved = JSON.parse(JSON.stringify(receiver.snapshot()));
  assert.equal(saved.next, 1000);
  assert.equal(saved.chainKey, null);
  assert.equal(saved.skipped.length, 999);
  const restored = new Receiver(trust, pair, saved);
  assert.equal(await restored.open(opening.wire, now), '0');
  assert.equal(restored.snapshot()!.chainKey, null);
  assert.equal(restored.snapshot()!.skipped.length, 998);
  await assert.rejects(restored.open(last.wire, now), /Replayed envelope/);
});

test('an acknowledged session can outlive its prekey until the caller refills', async () => {
  const { trust, forward, reply, now, updateRevocations } = await setup();
  const { pair, signingSeed, prekeySeed } = forward;
  const maxAge = 30 * 86400;
  const seal = (target: Parameters<typeof sealSessions>[1][number], at: number, exp = at + 1800) =>
    sealSessions(trust, [target], signingSeed, 'exhausted pool', at, exp, crypto.getRandomValues(new Uint8Array(16)));
  const initial = { pair, acknowledged: false };
  const opened = await seal(initial, now);
  const receiver = new Receiver(trust, pair, prekeySeed);
  assert.equal(await receiver.open(opened.wire, now), 'exhausted pool');
  const sender = new Sender(trust, pair, signingSeed);
  await sender.seal('open before age cutoff', now, now + 1800);

  const later = now + 25 * 3600;
  await updateRevocations([], later);
  const [state] = opened.states;
  assert.ok(state.prekeyExpiry < later);
  await assert.rejects(seal({ ...initial, state }, later, state.prekeyExpiry + maxAge + 1), /prekey expiry bound/);
  // The caller drops the saved state after a reset and still needs a valid bundle to open again.
  await assert.rejects(seal(initial, later), /validity interval/);
  const continued = await seal({ pair, state, acknowledged: true }, later);
  const entry = parseEnvelope(continued.wire);
  assert.deepEqual([entry.n, entry.hasSetup, base64url(entry.sessionId)], [1, false, state.sessionId]);
  assert.equal(await receiver.open(continued.wire, later), 'exhausted pool');

  const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
  const refill = { ...pair, prekey: await signPrekey(publicKey, 'one-time', later, later + 600, reply.signingSeed) };
  const fresh = await seal({ ...initial, pair: refill }, later);
  const freshEntry = parseEnvelope(fresh.wire);
  assert.deepEqual([freshEntry.n, freshEntry.hasSetup], [0, true]);
  assert.notEqual(fresh.states[0].sessionId, state.sessionId);
  assert.equal(await new Receiver(trust, refill, secretKey).open(fresh.wire, later), 'exhausted pool');
  await assert.rejects(sender.seal('at cutoff', now + maxAge, now + maxAge + 1), /validity window/);
});

test('pairwise envelopes reject malformed field names, encoding, times and size', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const exp = now + 1800;
  await assert.rejects(sender.seal('x'.repeat(210000), now, exp), /wire size/);
  await assert.rejects(sender.seal('\ud800', now, exp), /Invalid text payload/);
  const wire = await sender.seal('valid', now, exp);
  await assert.rejects(receiver.open(wire.replace('{', '{"v":1,'), now), /Duplicate JSON field/);
  await assert.rejects(receiver.open(alterHeader(wire, (h) => h.replace('{', '{"s\\u0075ite":2,')), now), /Duplicate JSON field/);
  await assert.rejects(receiver.open(alterHeader(wire, (h) => h.replace('{', '{"unexpected":0,')), now), /Unexpected JSON fields/);
  await assert.rejects(receiver.open(alterHeader(wire, (h) => h.replace('"epoch":1', '"epoch":1e0')), now), /integer JSON/);
  await assert.rejects(receiver.open(alterHeader(wire, (h) => h.replace('"n":0', '"n":1000')), now), /message limit/);
  const encoded = JSON.parse(wire);
  await assert.rejects(receiver.open(JSON.stringify({ ...encoded, s: encoded.s + '=' }), now), /base64url/);
  await assert.rejects(receiver.open(wire, exp), EnvelopeError);
  const overlong = ' '.repeat(524288 - wire.length + 1) + wire;
  await assert.rejects(receiver.open(overlong, now), /wire size/);
  assert.equal(await receiver.open(wire, now), 'valid');
});

test('room send and envelope parsing reject 128 recipients', async () => {
  const { trust, forward, now } = await setup();
  const expiresAt = now + 1800;
  await assert.rejects(sealRoom(trust, Array(128).fill(forward.pair), forward.signingSeed, 'oversized roster', now, expiresAt,
    new Uint8Array(16)), /requires 1 to 127 recipients/);
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const wire = await sender.seal('one recipient', now, expiresAt);
  const oversized = alterHeader(wire, (text) => {
    const header = JSON.parse(text);
    header.recipients = Array(128).fill(header.recipients[0]);
    return JSON.stringify(header);
  });
  assert.throws(() => parseEnvelope(oversized), /requires 1 to 127 recipients/);
});

test('only authenticated future envelopes matching the session are eligible for retry', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const wire = await sender.seal('valid', now, now + 1800);
  const early = now - 301;
  const signature = parseEnvelope(wire).signature;
  signature[0] ^= 1;
  const forged = JSON.stringify({ ...JSON.parse(wire), s: base64url(signature) });
  await assert.rejects(receiver.open(forged, early),
    (error: Error) => error instanceof EnvelopeError && error.message === 'Invalid envelope signature');

  const mismatched = alterHeader(wire, (original) => {
    const header = JSON.parse(original);
    const id = Buffer.from(header.recipients[0].session_id, 'base64url');
    id[0] ^= 1;
    header.recipients[0].session_id = base64url(id);
    return JSON.stringify(header);
  });
  await assert.rejects(receiver.open(resign(mismatched, forward.signingSeed), early),
    (error: Error) => error instanceof EnvelopeError && error.message === 'Envelope does not match the pairwise session');
  await assert.rejects(receiver.open(wire, early), FutureEnvelopeError);
  assert.equal(await receiver.open(wire, early + 1), 'valid');
  await assert.rejects(receiver.open(wire, early),
    (error: Error) => error instanceof EnvelopeError && error.message === 'Replayed envelope');
  const reusedIndex = alterHeader(wire, (original) => {
    const header = JSON.parse(original);
    const id = Buffer.from(header.msg_id, 'base64url');
    id[0] ^= 1;
    header.msg_id = base64url(id);
    return JSON.stringify(header);
  });
  await assert.rejects(receiver.open(resign(reusedIndex, forward.signingSeed), early),
    (error: Error) => error instanceof EnvelopeError && error.message === 'Replayed envelope index');
});

test('pairwise treats a signed low-order KEM ciphertext as a permanent rejection', async () => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const wire = await sender.seal('valid', now, now + 1800);
  const entry = parseEnvelope(wire);
  assert.ok(entry.hasSetup);
  const { senderCertHash, recipientCertHash, prekeyId, kemCiphertext, openedAt } = entry;
  kemCiphertext.fill(0, kemCiphertext.length - 32);
  const id = await sessionId(forward.pair, senderCertHash, recipientCertHash, prekeyId, kemCiphertext, openedAt);
  const altered = alterHeader(wire, (original) => {
    const header = JSON.parse(original);
    header.recipients[0].kem_ct = base64url(kemCiphertext);
    header.recipients[0].session_id = base64url(id);
    return JSON.stringify(header);
  });
  await assert.rejects(receiver.open(resign(altered, forward.signingSeed), now),
    (error: Error) => error instanceof EnvelopeError && error.message === 'Invalid KEM ciphertext');
  assert.equal(await receiver.open(wire, now), 'valid');
});

test('pairwise rejects mismatched credentials, stale and newly revoked trust', async () => {
  const { trust, forward, reply, now, updateRevocations } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  await assert.rejects(new Sender(trust, forward.pair, reply.signingSeed).seal('wrong signer', now, now + 1800), /does not match sender/);
  const one = await sender.seal('current', now, now + 5000);
  await assert.rejects(new Receiver(trust, forward.pair, reply.prekeySeed).open(one, now),
    (error: Error) => !(error instanceof EnvelopeError) && /does not match recipient/.test(error.message));
  await assert.rejects(new Receiver(trust, reply.pair, reply.prekeySeed).open(one, now), /does not match the pair/);
  assert.equal(await receiver.open(one, now), 'current');
  const two = await sender.seal('waiting', now, now + 5000);
  await assert.rejects(sender.seal('stale', now + 3300, now + 5000), /revocation|cutoff/i);
  await assert.rejects(receiver.open(two, now + 3300), /revocation|cutoff/i);
  await updateRevocations([forward.pair.recipient.instanceId], now + 3300);
  await assert.rejects(sender.seal('revoked', now + 3300, now + 5000), /denied|revoked/i);
  await assert.rejects(receiver.open(two, now + 3300), /denied|revoked/i);
});

test('pairwise uses the signed opening time for delayed setup and applies strict prekeys', async () => {
  const { trust, forward, reply, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const wire = await sender.seal('before expiry', now, now + 1800);
  assert.equal(await receiver.open(wire, now + 600), 'before expiry');
  const next = await sender.seal('same session', now + 600, now + 1800);
  assert.equal(await receiver.open(next, now + 600), 'same session');
  await assert.rejects(new Sender(trust, forward.pair, forward.signingSeed).seal('late setup', now + 600, now + 1800), /validity interval/);

  const fallback = generateKeyPair(XWING_SUITE);
  const prekey = await signPrekey(fallback.publicKey, 'fallback', now - 1, now + 600, reply.signingSeed);
  const pair = { ...forward.pair, prekey };
  await assert.rejects(new Sender(trust, pair, forward.signingSeed).seal('strict', now, now + 1800), /one-time prekey/);
  const nonStrict = new Sender(trust, { ...pair, strict: false }, forward.signingSeed);
  const fallbackWire = await nonStrict.seal('fallback', now, now + 1800);
  await assert.rejects(new Receiver(trust, pair, fallback.secretKey).open(fallbackWire, now), /one-time prekey/);
  assert.equal(await new Receiver(trust, { ...pair, strict: false }, fallback.secretKey).open(fallbackWire, now), 'fallback');
});

test('pairwise operations abort before advancing the ratchet when trust changes', async () => {
  const { trust, forward, now, updateRevocations } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const verify = trust.verify.bind(trust);
  let checksRemaining = 2;
  trust.verify = async (...args) => {
    const verified = await verify(...args);
    if (--checksRemaining === 0) await updateRevocations([], now);
    return verified;
  };

  await assert.rejects(sender.seal('aborted', now, now + 1800), /Trust changed/);
  const wire = await sender.seal('retry', now, now + 1800);
  const header = JSON.parse(Buffer.from(JSON.parse(wire).h, 'base64url').toString('utf8'));
  assert.equal(header.recipients[0].n, 0);
  checksRemaining = 2;
  await assert.rejects(receiver.open(wire, now), /Trust changed/);
  assert.equal(await receiver.open(wire, now), 'retry');
});

test('authenticated malformed payloads consume their keys only under unchanged trust', async (t) => {
  const { trust, forward, now, updateRevocations } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const exp = now + 1800;
  const valid = await sender.seal('untouched skipped key', now, exp);
  const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  const corruptPadding = t.mock.method(crypto.subtle, 'encrypt', (...args: Parameters<typeof encrypt>) => {
    const [, , data] = args;
    if (data instanceof Uint8Array && data.length >= 1024) data[data.length - 1] = 1;
    return encrypt(...args);
  });
  const delayed = await sender.seal('delayed malformed payload', now, exp);
  const opening = await sender.seal('malformed payload opens session', now, exp);
  corruptPadding.mock.restore();

  const decrypt = crypto.subtle.decrypt.bind(crypto.subtle);
  const refreshTrust = t.mock.method(crypto.subtle, 'decrypt', async (...args: Parameters<typeof decrypt>) => {
    const plaintext = await decrypt(...args);
    if (plaintext.byteLength >= 1024) await updateRevocations([], now);
    return plaintext;
  });
  await assert.rejects(receiver.open(opening, now),
    (error: Error) => !(error instanceof EnvelopeError) && /Trust changed/.test(error.message));
  refreshTrust.mock.restore();

  const invalidPadding = (error: Error) => error instanceof PayloadError && /payload padding/.test(String(error.cause));
  await assert.rejects(receiver.open(opening, now), invalidPadding);
  const restored = new Receiver(trust, forward.pair, JSON.parse(JSON.stringify(receiver.snapshot())));
  await assert.rejects(restored.open(opening, now), { message: 'Replayed envelope' });
  await assert.rejects(restored.open(delayed, now), invalidPadding);
  await assert.rejects(restored.open(delayed, now), { message: 'Replayed envelope' });
  assert.equal(await restored.open(valid, now), 'untouched skipped key');
  assert.equal(await restored.open(await sender.seal('next', now, exp), now), 'next');
});

test('authenticated invalid payload structures are rejected and consumed', async (t) => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  const depth65 = '['.repeat(65) + 'null' + ']'.repeat(65);
  for (const [raw, reason] of [
    ['{"type":"application/a2a+json","body":{},"attachments":[]}', 'Unsupported payload type'],
    ['{"type":"text/plain","body":[0.5],"attachments":[]}', 'Invalid text payload'],
    ['{"type":"application/json","body":false,"attachments":[],"extra":true}', 'Unexpected JSON fields'],
    ['{"type":"application/json","body":false,"attachments":["unexpected"]}', 'Invalid payload attachments'],
    ['{"type":"text/plain","body":"","attachments":[0,0,0]}', 'Invalid payload attachments'],
    ['{"type":"text/plain","body":"","attachments":{}}', 'Invalid payload attachments'],
    ['{"type":"text/plain","body":"","attachments":[{"name":"private.bin","data":"AB"}]}', 'Invalid payload attachments'],
    ['{"type":"text/plain","body":"","attachments":[{"name":"../private.bin","data":""}]}', 'Invalid payload attachments'],
    ['{"type":"text/plain","body":"","attachments":[{"name":"x","data":"","extra":true}]}', 'Invalid payload attachments'],
    ['{"type":"text/plain","body":"","attachments":[{"name":"x","data":"","data":"AA"}]}', 'Duplicate JSON field'],
    ['{"type":"text/plain","body":"","attachments":[{"name":"x","data":""},{"name":"x","data":"AA"}]}', 'Invalid payload attachments'],
    ['{"type":"application/json","body":{"a":1,"\\u0061":2},"attachments":[]}', 'Duplicate JSON field'],
    ['{"type":"application/json","body":9007199254740992e0,"attachments":[]}', 'Invalid JSON payload number'],
    [`{"type":"application/json","body":${depth65},"attachments":[]}`, 'JSON payload is nested too deeply'],
    ['{"type":"application/json","body":"\\uD800","attachments":[]}', 'Invalid Unicode in JSON payload'],
    [Buffer.from('{"type":"application/json","body":"\xff","attachments":[]}', 'latin1'), undefined],
    ['{"type":"application/json","body":"⚠ private invalid contents","attachments":', 'Invalid payload JSON'],
  ] as const) {
    const payload = typeof raw === 'string' ? utf8.encode(raw) : raw;
    const malformed = t.mock.method(crypto.subtle, 'encrypt', (...args: Parameters<typeof encrypt>) => {
      const [, , data] = args;
      if (data instanceof Uint8Array && data.length >= 1024) {
        data.fill(0);
        data.set(uint32(payload.length));
        data.set(payload, 4);
      }
      return encrypt(...args);
    });
    const wire = await sender.seal('text', now, now + 1800);
    malformed.mock.restore();
    await assert.rejects(receiver.openPayload(wire, now),
      (error: Error) => error instanceof PayloadError && error.cause instanceof TypeError
        && (reason === undefined || error.cause.message === reason));
    await assert.rejects(receiver.openPayload(wire, now), { message: 'Replayed envelope' });
  }
});
