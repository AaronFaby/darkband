import assert from 'node:assert/strict';
import test from 'node:test';
import { setupPairwise } from '../examples/handoff.ts';
import { sign } from '../src/crypto/mldsa.ts';
import { base64url, envelopeSignatureInput, parseEnvelope, uint32, utf8 } from '../src/crypto/pairwise-wire.ts';
import { EnvelopeError, FutureEnvelopeError, PayloadError, Receiver, Sender, sessionId } from '../src/crypto/pairwise.ts';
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
  const overlong = ' '.repeat(262144 - wire.length + 1) + wire;
  await assert.rejects(receiver.open(overlong, now), /wire size/);
  assert.equal(await receiver.open(wire, now), 'valid');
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
  const { senderCertHash, recipientCertHash, prekeyId, kemCiphertext, openedAt } = parseEnvelope(wire);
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

  for (const malformed of [opening, delayed]) {
    await assert.rejects(receiver.open(malformed, now),
      (error: Error) => error instanceof PayloadError && /payload padding/.test(String(error.cause)));
    await assert.rejects(receiver.open(malformed, now), { message: 'Replayed envelope' });
  }
  assert.equal(await receiver.open(valid, now), 'untouched skipped key');
  assert.equal(await receiver.open(await sender.seal('next', now, exp), now), 'next');
});

test('authenticated invalid payload structures are rejected and consumed', async (t) => {
  const { trust, forward, now } = await setup();
  const sender = new Sender(trust, forward.pair, forward.signingSeed);
  const receiver = new Receiver(trust, forward.pair, forward.prekeySeed);
  const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  for (const [fields, reason] of [
    [{ type: 'application/json' }, 'Invalid text payload'],
    [{ extra: true }, 'Unexpected JSON fields'],
    [{ attachments: ['unexpected'] }, 'Invalid text payload'],
  ] as const) {
    const payload = utf8.encode(JSON.stringify({ type: 'text/plain', body: 'text', attachments: [], ...fields }));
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
    await assert.rejects(receiver.open(wire, now),
      (error: Error) => error instanceof PayloadError && error.cause instanceof Error && error.cause.message === reason);
    await assert.rejects(receiver.open(wire, now), { message: 'Replayed envelope' });
  }
});
