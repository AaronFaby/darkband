import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { test } from 'node:test';
import { setTimeout } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { pairFor, post, refill } from '../cli/relay.ts';
import { nowSeconds, randomId } from '../cli/provision.ts';
import { directory, openState, storeMetadata } from '../cli/state.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { Sender } from '../src/crypto/pairwise.ts';
import { MAX_WIRE_BYTES, parseEnvelope } from '../src/crypto/pairwise-wire.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { decode, encode, issue, prove, verifyRoom } from '../src/local.ts';

const source = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));
const relayScript = fileURLToPath(new URL('../relay/serve.mjs', import.meta.url));
const alias = 'handoff';

function cli(state, args, input = '') {
  return new Promise((resolve) => {
    const child = execFile(process.execPath, [source, ...args, '--state-dir', state], { timeout: 10000 },
      (error, stdout, stderr) => resolve({ code: error ? error.code ?? error.signal : 0, stdout, stderr }));
    child.stdin.end(input);
  });
}

async function fixture(t) {
  const root = await mkdtemp(join(tmpdir(), 'darkband-send-'));
  const child = spawn(process.execPath, [relayScript, '--port', '0', '--data-dir', join(root, 'relay')], {
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const exit = once(child, 'exit');
  const databases = [];
  t.after(async () => {
    child.kill('SIGTERM');
    try { await exit; }
    finally {
      for (const db of databases) db.close();
      await rm(root, { recursive: true, force: true });
    }
  });
  const lines = createInterface({ input: child.stdout });
  let relay;
  try {
    const [line] = await Promise.race([
      once(lines, 'line', { signal: AbortSignal.timeout(10000) }),
      exit.then(() => { throw new Error('Relay exited before starting'); }),
    ]);
    relay = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:\d+)$/.exec(line)?.[1];
    assert.ok(relay, line);
  } finally {
    lines.close();
  }

  const [master, admin, revoker, ...peers] = Array.from({ length: 5 }, () => generateSigningKeyPair());
  const issuedAt = nowSeconds() - 600;
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay, agentId: randomId(), instanceId: randomId(), nonce: randomId(),
    expiresAt: issuedAt + 3600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, issuedAt));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, issuedAt);
  const room = await verifyRoom(manifest, nowSeconds());
  const agents = peers.map(({ privateSeed: seed }, own) => {
    const state = directory(join(root, String(own)), true, true);
    const db = openState(state);
    databases.push(db);
    const enrollment = { seed: encode(seed), proof: proofs[own] };
    storeMetadata(db, 'enrollment', enrollment);
    db.prepare('INSERT INTO rooms (id, alias, manifest) VALUES (?, ?, ?)').run(room.id, alias, JSON.stringify(manifest));
    return { state, db, context: { room, manifest, enrollment, own }, seed };
  });
  await refill(agents[1].db, agents[1].context);
  return agents;
}

function successful(result) {
  assert.equal(result.code, 0, result.stderr);
  return result.stdout;
}

function send(agent, flag, id, body) {
  return cli(agent.state, ['send', alias, flag, id, '--json'], body);
}

test('send preflights padded wire size and retries after recipient inbox refills the pool', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const pool = () => post(reviewer.context, 'publish', { manifest: reviewer.context.manifest, records: [] });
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
  const limit = JSON.parse(successful(await send(author, '--request-id', 'maximum', maximumText)));
  assert.equal(limit.status, 'accepted');
  const { wire } = await post(reviewer.context, 'pull', { after: 0 });
  assert.ok(wire.length <= MAX_WIRE_BYTES);
  assert.equal(parseEnvelope(wire).ciphertext.length, 186 * 1024 + 16);
  assert.equal((await pool()).available, 7);

  for (let i = 0; i < 7; i++) assert.ok((await post(author.context, 'claim', { id: randomId() })).record);
  const request = 'pending-send';
  const text = 'Send after the recipient refills its pool.\n';
  const pending = await send(author, '--request-id', request, text);
  assert.equal(pending.code, 1);
  assert.match(pending.stderr, /--retry pending-send/);
  const { message_id: messageId, wire: savedWire, receipt } = author.db.prepare(
    'SELECT message_id, wire, receipt FROM sends WHERE request_id = ?',
  ).get(request);
  assert.equal(savedWire, null);
  assert.equal(receipt, null);
  assert.deepEqual(JSON.parse(pending.stdout), { status: 'pending', request_id: request, msg_id: messageId });
  assert.equal((await pool()).available, 0);

  const first = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(first.body, maximumText);
  assert.equal((await pool()).available, 8);
  const retried = JSON.parse(successful(await send(author, '--retry', request, text)));
  assert.equal(retried.status, 'accepted');
  assert.equal(retried.msg_id, messageId);
  const delivered = JSON.parse(successful(await cli(reviewer.state, ['inbox'])));
  assert.equal(delivered.msg_id, messageId);
  assert.equal(delivered.body, text);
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
