import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { stdin } from 'node:process';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { pairFor, post } from '../cli/relay.ts';
import { nowSeconds, randomId } from '../cli/provision.ts';
import { sendMessage } from '../cli/send.ts';
import { openState, storeMetadata } from '../cli/state.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { Sender } from '../src/crypto/pairwise.ts';
import { MAX_WIRE_BYTES, parseEnvelope, parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { createDirectory, directoryCertificate, reviseDirectory, verifyDirectory } from '../src/directory.ts';
import { invite, signHostedRequest } from '../src/enrollment.ts';
import { decode, encode, issue, prove } from '../src/local.ts';
import { post as hostedPost, start as startHosted } from './fixtures/hosted-relay.mjs';
import { alias, cli, fixture, successful } from './fixtures/send.mjs';

function send(agent, flag, id, body) {
  return cli(agent.state, ['send', alias, flag, id, '--json'], body);
}

test('send preflights padded wire size and retries after recipient inbox refills the pool', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const pool = () => post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records: [] });
  const sendWithType = (flag, id, type, body) => cli(author.state, ['send', alias, flag, id, '--type', type, '--json'], body);
  const privateMarker = 'private-input-marker';
  for (const [type, body, error] of [
    ['application/json', '', /JSON/i],
    ['application/json', `{"pr":"${privateMarker}",}`, /JSON/i],
    ['application/json', `"${privateMarker}" null`, /JSON/i],
    ['application/json', `{"${privateMarker}":1,"${privateMarker}":2}`, /duplicate JSON/i],
    ['application/json', Buffer.concat([Buffer.from(`"${privateMarker}`), Buffer.from([0xff, 0x22])]), /UTF-8/i],
    ['application/json', JSON.stringify(privateMarker + 'x'.repeat(200 * 1024)), /wire size limit/],
    ['application/a2a+json', `"${privateMarker}"`, /unsupported input type/i],
  ]) {
    const refused = await sendWithType('--request-id', 'invalid-input', type, body);
    assert.equal(refused.code, 1);
    assert.equal(refused.stdout, '');
    assert.match(refused.stderr, error);
    assert.ok(!refused.stderr.includes(privateMarker));
    assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);
    assert.equal((await pool()).available, 8);
  }
  const payloadOverhead = 4 + JSON.stringify({ type: 'text/plain', body: '', attachments: [] }).length;
  const maximumText = 'x'.repeat(186 * 1024 - payloadOverhead);
  for (const oversized of ['x'.repeat(200 * 1024), maximumText + 'x', '\0'.repeat(36 * 1024)]) {
    const refused = await send(author, '--request-id', 'oversized', oversized);
    assert.equal(refused.code, 1);
    assert.equal(refused.stdout, '');
    assert.match(refused.stderr, /wire size limit/);
    assert.equal(author.db.prepare('SELECT 1 FROM sends').get(), undefined);
    assert.equal((await pool()).available, 8);
  }
  const limit = JSON.parse(successful(await sendWithType('--request-id', 'maximum', 'text/plain', maximumText)));
  assert.equal(limit.status, 'accepted');
  const { wire } = await post(reviewer.context, 'pull', { after: 0 });
  assert.ok(wire.length <= MAX_WIRE_BYTES);
  assert.equal(parseEnvelope(wire).ciphertext.length, 186 * 1024 + 16);
  assert.equal((await pool()).available, 7);

  for (let i = 0; i < 7; i++) assert.ok((await post(author.context, 'claim', { id: randomId() })).record);
  const request = 'pending-send';
  const body = ['Send after the recipient refills its pool.', true];
  const input = JSON.stringify(body) + '\n';
  const pending = await sendWithType('--request-id', request, 'application/json', input);
  assert.equal(pending.code, 1);
  assert.match(pending.stderr, /--retry pending-send/);
  const { message_id: messageId, digest, wire: savedWire, receipt } = author.db.prepare(
    'SELECT message_id, digest, wire, receipt FROM sends WHERE request_id = ?',
  ).get(request);
  assert.equal(digest, createHash('sha256').update('application/json\0').update(input).digest('hex'));
  assert.equal(savedWire, null);
  assert.equal(receipt, null);
  assert.deepEqual(JSON.parse(pending.stdout), { status: 'pending', request_id: request, msg_id: messageId });
  assert.equal((await pool()).available, 0);

  const first = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(first.body, maximumText);
  assert.equal((await pool()).available, 8);
  const retried = JSON.parse(successful(await sendWithType('--retry', request, 'application/json', input)));
  assert.equal(retried.status, 'accepted');
  assert.equal(retried.msg_id, messageId);
  const delivered = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(delivered.msg_id, messageId);
  assert.equal(delivered.type, 'application/json');
  assert.deepEqual(delivered.body, body);

  const plainReceipt = successful(await cli(author.state, ['send', alias, '--type', 'application/json'], 'false'));
  assert.match(plainReceipt, /^Accepted [\w-]+ at sequence 3\n$/);
  assert.equal(JSON.parse(successful(await cli(reviewer.state, ['inbox']))).body, false);
});

test('retries replace a stale wire once, recover a receipt, and stop on an expired claim', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const historical = nowSeconds() - 320;
  const expiresAt = nowSeconds() + 900;
  const publish = (records) => post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records });

  async function publishKey(expiry) {
    const { publicKey } = generateKeyPair(XWING_SUITE);
    const record = encode(await signPrekey(publicKey, 'one-time', historical, expiry, reviewer.seed));
    await publish([record]);
    return record;
  }

  async function saveWire(request, body, timestamp, prekey) {
    const msg = randomId();
    const claim = await post(author.context, 'claim', { id: msg });
    if (prekey) assert.equal(claim.record, prekey);
    const pair = pairFor(author.context, 0, 1, decode(claim.record));
    const wire = await new Sender(author.context.room.trust, pair, author.seed).seal(body, timestamp, expiresAt, decode(msg));
    const digest = createHash('sha256').update('text/plain\0').update(body).digest('hex');
    author.db.prepare('INSERT INTO sends (request_id,room_id,digest,message_id,expires_at,wire) VALUES (?, ?, ?, ?, ?, ?)')
      .run(request, author.context.room.id, digest, msg, expiresAt, wire);
    return { msg, wire };
  }

  const body = 'Recover a staged send.';
  const claimDeadline = nowSeconds() + 5;
  const expiringKey = await publishKey(claimDeadline);
  const expired = await saveWire('expired', body, nowSeconds(), expiringKey);
  const committedKey = await publishKey(expiresAt);
  const committedTimestamp = nowSeconds() - 296;
  const committed = await saveWire('committed', body, committedTimestamp, committedKey);
  const queued = await post(author.context, 'send', { wire: committed.wire });
  assert.equal(queued.seq, 1);

  const historicalKey = await publishKey(expiresAt);
  const stale = await saveWire('stale', body, historical, historicalKey);
  await assert.rejects(post(author.context, 'send', { wire: stale.wire }), { status: 400, code: 'stale_envelope_timestamp' });
  const results = await Promise.all([send(author, '--retry', 'stale', body), send(author, '--retry', 'stale', body)]);
  const receipts = results.map((result) => JSON.parse(successful(result)));
  assert.deepEqual(receipts[0], receipts[1]);
  assert.equal(receipts[0].msg_id, stale.msg);
  assert.equal(receipts[0].seq, 2);
  const updated = author.db.prepare("SELECT wire FROM sends WHERE request_id = 'stale'").get().wire;
  assert.notEqual(updated, stale.wire);
  assert.ok(parseEnvelope(updated).ts > historical);
  assert.deepEqual(parseEnvelope(updated).prekeyId, parseEnvelope(stale.wire).prekeyId);
  assert.deepEqual(await post(reviewer.context, 'pull', { after: 1 }), { seq: 2, wire: updated });
  assert.deepEqual(await post(reviewer.context, 'pull', { after: 2 }), {});

  const deadline = Math.max(claimDeadline, committedTimestamp + 301);
  await setTimeout(Math.max(0, deadline * 1000 - Date.now() + 50));
  const receipt = JSON.parse(successful(await send(author, '--retry', 'committed', body)));
  assert.equal(receipt.seq, queued.seq);
  assert.equal(receipt.msg_id, committed.msg);
  assert.equal(author.db.prepare("SELECT wire FROM sends WHERE request_id = 'committed'").get().wire, committed.wire);

  const pool = await publish([]);
  const refused = await send(author, '--retry', 'expired', body);
  assert.equal(refused.code, 1);
  assert.equal(refused.stdout, '');
  assert.match(refused.stderr, /claim expired.*new request ID/);
  assert.equal(author.db.prepare("SELECT wire FROM sends WHERE request_id = 'expired'").get().wire, expired.wire);
  assert.deepEqual(await publish([]), pool);
  assert.deepEqual(await post(reviewer.context, 'pull', { after: 2 }), {});
});

for (const [scenario, operation] of [
  ['refreshes recipient trust when revocation lands before claim', 'claim'],
  ['refreshes recipient trust when revocation lands before send', 'send'],
  ['recovers a prior receipt after a directory conflict', 'directory_conflict'],
  ['rejects an invalid claim without sealing', 'invalid_claim'],
]) {
  test(`hosted send ${scenario}`, { timeout: 30000 }, async (t) => {
    const root = await mkdtemp(join(tmpdir(), 'darkband-send-race-'));
    const [master, admin, revoker, ...peers] = Array.from({ length: 6 }, () => generateSigningKeyPair());
    const masterHash = createHash('sha256').update(master.publicKey).digest('hex');
    let server;
    let db;
    t.after(async () => {
      try { await server?.stop(); }
      finally {
        db?.close();
        await rm(root, { recursive: true, force: true });
      }
    });
    server = await startHosted(root, masterHash);
    const { origin } = server;
    const now = nowSeconds();
    const grants = peers.map(() => ({
      master: encode(master.publicKey), relay: origin, agentId: randomId(), instanceId: randomId(), nonce: randomId(),
      expiresAt: now + 3600,
    }));
    const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, now));
    const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, now);
    const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
    const initial = await createDirectory(manifest, authority, now);
    const room = await verifyDirectory(initial, masterHash, now);
    const revoked = await reviseDirectory(initial, authority, 'revoke', 2, now);
    const enrollments = proofs.map((proof, own) => ({
      hosted: true, proof, seed: encode(peers[own].privateSeed), alias, masterHash, installed: directoryCertificate(initial, own),
    }));
    for (const [index, grant] of grants.entries()) {
      const body = JSON.stringify({ invite: invite(grant, master.privateSeed), proof: proofs[index] });
      const auth = await signHostedRequest('enroll', body, peers[index].privateSeed, now);
      assert.deepEqual(await hostedPost(origin, '/v1/hosted/enroll', { auth, body }), [200, { status: 'pending' }]);
    }
    const publish = (directory) => hostedPost(origin, '/v1/hosted/publish', { directory });
    assert.deepEqual(await publish(initial), [200, { ok: true, version: 1 }]);
    for (const own of [1, 2]) {
      const { publicKey } = generateKeyPair(XWING_SUITE);
      const record = encode(await signPrekey(publicKey, 'one-time', now, now + 3600, peers[own].privateSeed));
      const context = { room, manifest, enrollment: enrollments[own], own };
      assert.deepEqual(await post(context, 'publish', { manifest, records: [record] }), { ok: true, available: 1 });
    }

    db = openState(root);
    const [enrollment] = enrollments;
    storeMetadata(db, 'hosted:enrollment', enrollment);
    db.prepare('INSERT INTO rooms (id, alias, manifest) VALUES (?, ?, ?)').run(room.id, alias, JSON.stringify(manifest));
    const outputs = [];
    t.mock.method(console, 'log', (line) => outputs.push(JSON.parse(line)));
    t.mock.method(stdin, Symbol.asyncIterator, async function* () { yield Buffer.from('Handoff after revocation'); });
    const originalFetch = globalThis.fetch;
    const steps = [];
    let revised = false;
    t.mock.method(globalThis, 'fetch', async (url, init) => {
      const action = url.split('/').at(-1);
      if (action === 'publish') return originalFetch(url, init);
      if (action === operation && !revised) {
        assert.deepEqual(await publish(revoked), [200, { ok: true, version: 2 }]);
        revised = true;
      }
      let reply = await originalFetch(url, init);
      const input = JSON.parse(JSON.parse(init.body).body);
      const wireRecipients = input.wire && parseEnvelopes(input.wire).map(({ recipientInstance }) => encode(recipientInstance));
      if (action === 'send' && operation === 'directory_conflict' && !revised) {
        assert.equal(reply.status, 200);
        assert.equal((await reply.json()).seq, 1);
        assert.deepEqual(await publish(revoked), [200, { ok: true, version: 2 }]);
        revised = true;
        reply = Response.json({ error: 'directory_changed' }, { status: 409 });
      }
      if (action === 'claim' && operation === 'invalid_claim') {
        assert.equal(reply.status, 200);
        const { records } = await reply.json();
        reply = Response.json({ records: records.reverse() });
      }
      steps.push([action, reply.status, wireRecipients]);
      if (action === 'send' && reply.status === 409 && operation === 'send') {
        assert.deepEqual(await reply.clone().json(), { error: 'recipients_changed' });
      }
      return reply;
    });
    if (operation === 'invalid_claim') {
      await assert.rejects(sendMessage(db, enrollment, alias, 'race', undefined, true), /Invalid claimed prekey recipient/);
      assert.deepEqual(steps, [['directory', 200, undefined], ['claim', 200, undefined]]);
      assert.equal(db.prepare('SELECT wire FROM sends').get().wire, null);
      assert.deepEqual(outputs, []);
      return;
    }

    assert.equal(await sendMessage(db, enrollment, alias, 'race', undefined, true), true);
    const reviewer = grants[1].instanceId;
    const tester = grants[2].instanceId;
    const alreadyAccepted = operation === 'directory_conflict';
    assert.deepEqual(steps, [
      ['directory', 200, undefined], ['claim', 200, undefined],
      ...(operation === 'claim' ? [] : [['send', 409, [reviewer, tester]]]),
      ['directory', 200, undefined],
      ...(alreadyAccepted ? [['send', 200, undefined]] : [['claim', 200, undefined], ['send', 200, [reviewer]]]),
    ]);
    const { message_id: messageId, wire } = db.prepare('SELECT message_id, wire FROM sends').get();
    assert.deepEqual(outputs, [{
      request_id: 'race', msg_id: messageId, seq: 1, status: 'accepted',
      recipients: [
        { instance_id: reviewer, status: 'queued' },
        alreadyAccepted ? { instance_id: tester, status: 'queued' } : { instance_id: tester, status: 'skipped', reason: 'revoked' },
      ],
    }]);
    assert.deepEqual(parseEnvelopes(wire).map(({ recipientInstance }) => encode(recipientInstance)),
      alreadyAccepted ? [reviewer, tester] : [reviewer]);
  });
}
