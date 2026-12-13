import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { currentHostedRoom } from '../cli/hosted-agent.ts';
import { initializeHosted, renewHosted } from '../cli/hosted-admin.ts';
import { RelayUnavailableError } from '../cli/http.ts';
import { inbox } from '../cli/inbox.ts';
import { pinRoom } from '../cli/provision.ts';
import { metadata, openState, readDocument, setMetadata } from '../cli/state.ts';
import { certificateMetadata, Trust } from '../src/crypto/identity.ts';
import { Sender } from '../src/crypto/pairwise.ts';
import { signPrekey, verifyPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { createDirectory, directoryCertificate, directoryDeadlines, directoryVersion, reviseDirectory, verifyDirectory } from '../src/directory.ts';
import { decode, encode, issueWithAdmin, prove } from '../src/local.ts';

const now = 1_780_000_000;
const origin = 'https://relay.example.com';
const seed = (byte) => new Uint8Array(32).fill(byte);
const adminDirectory = 'hosted:admin-directory';
const agentDirectory = 'hosted:accepted-directory';

async function setup(t, members) {
  const workspace = mkdtempSync(join(tmpdir(), 'darkband-lifecycle-'));
  const db = openState(workspace);
  t.after(() => {
    db.close();
    rmSync(workspace, { recursive: true, force: true });
  });
  t.mock.method(Date, 'now', () => now * 1000);
  t.mock.method(console, 'error', () => {});
  await initializeHosted(db, workspace, origin, join(workspace, 'grants'), members);
  const admin = metadata(db, 'hosted:admin');
  const grants = admin.invites.map(({ grant }) => grant);
  const proofs = grants.map((grant, index) => prove(grant, seed(index + 1), now));
  const manifest = await issueWithAdmin(decode(admin.adminCert), decode(admin.adminSeed), decode(admin.revokerSeed), grants, proofs, now);
  const initial = await createDirectory(manifest, admin, now);
  return { workspace, db, admin, proofs, initial };
}

function agent(db, admin, proofs, initial) {
  const enrollment = {
    hosted: true, alias: 'review', masterHash: admin.masterHash,
    seed: encode(seed(2)), proof: proofs[1], installed: directoryCertificate(initial, 1),
  };
  setMetadata(db, 'hosted:enrollment', enrollment);
  return enrollment;
}

test('a failed pre-approval renewal leaves its path available to the other member', async (t) => {
  const { workspace, db, admin, proofs, initial } = await setup(t);
  const path = join(workspace, 'renewal.json');
  await assert.rejects(renewHosted(db, 0, path), /Approve hosted enrollment first/);
  const key = `hosted:renewal:${path}`;
  assert.equal(metadata(db, key), undefined);
  assert.equal(metadata(db, key + ':target'), undefined);

  setMetadata(db, adminDirectory, initial);
  t.mock.method(globalThis, 'fetch', async (url, { body }) => {
    assert.equal(url, `${origin}/v1/hosted/publish`);
    const { directory } = JSON.parse(body);
    for (const lag of [1, 300]) {
      const room = await verifyDirectory(directory, admin.masterHash, now - lag, initial);
      const { chain, agentId, instanceId } = room.peers[1];
      await room.trust.verify(chain, agentId, instanceId, now - lag);
    }
    return Response.json({ ok: true, version: directoryVersion(directory) });
  });
  await renewHosted(db, 1, path);
  await renewHosted(db, 1, path);
  await assert.rejects(renewHosted(db, 0, path), /belongs to another instance/);
  const document = readDocument(path);
  assert.equal(document.instance_id, proofs[1].grant.instanceId);
  assert.equal(document.certificate, directoryCertificate(document.directory, 1));
  assert.equal(metadata(db, key).target, 1);
  assert.equal(directoryVersion(metadata(db, adminDirectory)), 2);
});

async function setupInbox(t) {
  const { workspace, db, admin, proofs, initial } = await setup(t);
  const { expiresAt } = certificateMetadata(decode(directoryCertificate(initial, 0)));
  const before = expiresAt - 1;
  const previous = await reviseDirectory(initial, admin, 'renew', 1, before);
  const enrollment = agent(db, admin, proofs, previous);
  const previousRoom = await verifyDirectory(previous, admin.masterHash, before, initial);
  pinRoom(db, previousRoom, previous.manifest, enrollment.alias);
  const renewed = await reviseDirectory(previous, admin, 'renew', 0, expiresAt);
  const newRoom = await verifyDirectory(renewed, admin.masterHash, expiresAt, previous);
  return { workspace, db, admin, enrollment, before, expiresAt, previous, previousRoom, renewed, newRoom };
}

function captureOutput(t) {
  const originalWrite = process.stdout.write;
  const messages = [];
  t.mock.method(process.stdout, 'write', function (data, ...args) {
    if (typeof data !== 'string' || !data.startsWith('{"record_type":"message"')) return originalWrite.call(this, data, ...args);
    messages.push(JSON.parse(data).body);
    queueMicrotask(args.at(-1));
    return true;
  });
  return messages;
}

for (const scenario of ['renewed certificate', 'old certificate', 'temporary expiry']) {
  test(`one-shot inbox handles a mid-batch sender expiry with ${scenario}`, async (t) => {
    const { workspace, db, enrollment, before, expiresAt, previous, previousRoom, renewed, newRoom } = await setupInbox(t);
    const rooms = [previousRoom, scenario === 'renewed certificate' ? newRoom : previousRoom];
    const deliveries = await Promise.all(rooms.map(async (room, index) => {
      const prekey = generateKeyPair(XWING_SUITE, seed(index + 3));
      const record = await signPrekey(prekey.publicKey, 'one-time', before, before + 600, seed(2));
      const { keyId } = await verifyPrekey(record, room.keys[1], before);
      const key = encode(keyId);
      db.prepare('INSERT INTO prekeys (room_id, key_id, record, seed, expires_at, published) VALUES (?, ?, ?, ?, ?, 1)')
        .run(room.id, key, encode(record), prekey.secretKey, before + 600);
      const wire = await new Sender(room.trust, {
        room: decode(room.id), epoch: 1, strict: true, sender: room.peers[0], recipient: room.peers[1], prekey: record,
      }, seed(1)).seal(`Delivery ${index + 1}`, room === newRoom ? expiresAt : before, before + 300);
      return { key, wire };
    }));
    let current = before;
    Date.now.mock.mockImplementation(() => current * 1000);
    let renewalAvailable = scenario !== 'temporary expiry';
    let directories = 0;
    const acks = [];
    const published = [];
    t.mock.method(globalThis, 'fetch', async (url, { body }) => {
      const operation = url.slice(url.lastIndexOf('/') + 1);
      const input = JSON.parse(JSON.parse(body).body);
      if (operation === 'directory') {
        directories++;
        return Response.json({ directory: current < expiresAt || !renewalAvailable ? previous : renewed });
      }
      if (operation === 'pull') {
        const next = deliveries[input.after];
        return Response.json(next ? { seq: input.after + 1, wire: next.wire } : {});
      }
      if (operation === 'ack') {
        acks.push(input.seq);
        current = expiresAt;
        return Response.json({ ok: true });
      }
      if (operation === 'session-ack') return Response.json({ ok: true });
      assert.equal(operation, 'publish');
      for (const record of input.records) {
        published.push(await verifyPrekey(decode(record), newRoom.keys[1], expiresAt - 300));
      }
      return Response.json({ ok: true, available: input.records.length });
    });
    const messages = captureOutput(t);

    if (!renewalAvailable) {
      await assert.rejects(inbox(db, workspace, enrollment, false), RelayUnavailableError);
      assert.deepEqual(messages, ['Delivery 1']);
      assert.deepEqual(acks, [1]);
      assert.equal(directories, 2);
      assert.equal(db.prepare('SELECT cursor FROM rooms').get().cursor, 1);
      assert.equal(db.prepare('SELECT key_id FROM prekeys').get().key_id, deliveries[1].key);
      assert.equal(db.prepare('SELECT COUNT(*) AS count FROM pending_output').get().count, 0);
      renewalAvailable = true;
    }

    await inbox(db, workspace, enrollment, false);
    assert.deepEqual(messages, ['Delivery 1', 'Delivery 2']);
    assert.deepEqual(acks, scenario === 'temporary expiry' ? [1, 1, 2] : [1, 2]);
    assert.equal(directories, scenario === 'temporary expiry' ? 3 : 2);
    assert.equal(directoryVersion(metadata(db, agentDirectory)), directoryVersion(renewed));
    assert.equal(published.length, 100);
  });
}

test('following inbox preserves pending output until the expired sender renews', { timeout: 30000 }, async (t) => {
  const { workspace, db, enrollment, expiresAt, previous, previousRoom, renewed } = await setupInbox(t);
  const line = JSON.stringify({ record_type: 'message', sender_instance: encode(previousRoom.peers[0].instanceId), body: 'Staged message' });
  db.prepare('INSERT INTO pending_output VALUES (?, ?, ?)').run(previousRoom.id, 1, line);
  Date.now.mock.mockImplementation(() => expiresAt * 1000);
  const messages = captureOutput(t);
  const acks = [];
  let directories = 0;
  t.mock.method(globalThis, 'fetch', async (url, { body }) => {
    const operation = url.slice(url.lastIndexOf('/') + 1);
    if (operation === 'directory') {
      directories++;
      if (directories === 3) {
        assert.equal(db.prepare('SELECT line FROM pending_output').get().line, line);
        assert.equal(db.prepare('SELECT cursor FROM rooms').get().cursor, 0);
        assert.deepEqual(acks, []);
        assert.deepEqual(messages, []);
      }
      return Response.json({ directory: directories < 3 ? previous : renewed });
    }
    if (operation === 'ack') {
      acks.push(JSON.parse(JSON.parse(body).body).seq);
      return Response.json({ ok: true });
    }
    if (operation === 'pull') return Response.json({});
    assert.equal(operation, 'publish');
    return Response.json({ error: 'test_finished' }, { status: 403 });
  });

  await assert.rejects(inbox(db, workspace, enrollment, true), /test_finished/);
  assert.deepEqual(messages, ['Staged message']);
  assert.deepEqual(acks, [1]);
  assert.equal(directories, 3);
  assert.equal(db.prepare('SELECT cursor FROM rooms').get().cursor, 1);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM pending_output').get().count, 0);
});

for (const closeDuring of ['pull', 'wait']) {
  test(`following inbox backs off when its socket closes during ${closeDuring}`, { timeout: 15000 }, async (t) => {
    const { workspace, db, admin, proofs, initial } = await setup(t);
    const enrollment = agent(db, admin, proofs, initial);
    const room = await verifyDirectory(initial, admin.masterHash, now);
    pinRoom(db, room, initial.manifest, enrollment.alias);
    let socket;
    let disconnectedAt;
    let retryDelay;
    const originalWebSocket = globalThis.WebSocket;
    globalThis.WebSocket = class extends EventTarget {
      static OPEN = 1;
      readyState = 0;
      protocol = 'darkband.v1';
      constructor() {
        super();
        socket = this;
        setImmediate(() => {
          this.readyState = 1;
          this.dispatchEvent(new Event('open'));
        });
      }
      close() {
        if (this.readyState === 3) return;
        this.readyState = 3;
        this.dispatchEvent(new Event('close'));
      }
    };
    t.after(() => { globalThis.WebSocket = originalWebSocket; });
    const disconnect = () => {
      disconnectedAt = performance.now();
      socket.close();
    };
    t.mock.method(globalThis, 'fetch', async (url) => {
      const operation = url.slice(url.lastIndexOf('/') + 1);
      if (operation === 'directory') {
        if (!socket) return Response.json({ directory: initial });
        retryDelay = performance.now() - disconnectedAt;
        return Response.json({ error: 'test_finished' }, { status: 403 });
      }
      if (operation === 'pull') {
        if (closeDuring === 'pull') disconnect();
        return Response.json({});
      }
      assert.equal(operation, 'publish');
      if (closeDuring === 'wait') setImmediate(disconnect);
      return Response.json({ ok: true, available: 100 });
    });

    await assert.rejects(inbox(db, workspace, enrollment, true), /test_finished/);
    assert.ok(retryDelay >= 4900, `Inbox retried ${retryDelay} ms after disconnect`);
  });
}

test('inbox confirms and reports an unaddressed relay delivery from another peer', async (t) => {
  const { workspace, db, admin, proofs, initial } = await setup(t, 3);
  const enrollment = agent(db, admin, proofs, initial);
  const room = await verifyDirectory(initial, admin.masterHash, now);
  pinRoom(db, room, initial.manifest, enrollment.alias);
  const deliveries = await Promise.all(room.peers.slice(0, 2).map(async (sender, index) => {
    const prekey = generateKeyPair(XWING_SUITE, seed(index + 4));
    const record = await signPrekey(prekey.publicKey, 'one-time', now, now + 600, seed(3));
    const wire = await new Sender(room.trust, {
      room: decode(room.id), epoch: 1, strict: true, sender, recipient: room.peers[2], prekey: record,
    }, seed(index + 1)).seal('Message for the tester', now, now + 300);
    return { seq: index + 1, wire };
  }));
  const pulls = [];
  const acks = [];
  t.mock.method(globalThis, 'fetch', async (url, { body }) => {
    const operation = url.slice(url.lastIndexOf('/') + 1);
    const input = JSON.parse(JSON.parse(body).body);
    if (operation === 'directory') return Response.json({ directory: initial });
    if (operation === 'pull') {
      pulls.push(input.after);
      return Response.json(deliveries[input.after] ?? {});
    }
    if (operation === 'ack') {
      acks.push(input.seq);
      return Response.json({ ok: true });
    }
    assert.equal(operation, 'publish');
    return Response.json({ ok: true, available: 100 });
  });
  const messages = captureOutput(t);
  console.error.mock.resetCalls();
  await inbox(db, workspace, enrollment, false);
  assert.deepEqual(pulls, [0, 0, 1, 1, 2]);
  assert.deepEqual(acks, [1, 2]);
  assert.deepEqual(messages, []);
  assert.deepEqual(console.error.mock.calls.map(({ arguments: args }) => args), [['Relay delivered an unaddressed message at sequence 1']]);
  assert.equal(db.prepare('SELECT cursor FROM rooms').get().cursor, 2);
});

test('crossing the list cutoff during agent authorization produces a retryable error', async (t) => {
  const { db, admin, proofs, initial } = await setup(t);
  const enrollment = agent(db, admin, proofs, initial);
  const cutoff = directoryDeadlines(initial).list - 300;
  Date.now.mock.mockImplementation(() => (cutoff - 1) * 1000);
  t.mock.method(globalThis, 'fetch', async () => Response.json({ directory: initial }));
  const originalVerify = Trust.prototype.verify;
  t.mock.method(Trust.prototype, 'verify', function (chain, agentId, instanceId, at) {
    return originalVerify.call(this, chain, agentId, instanceId, at === cutoff - 1 ? cutoff : at);
  });
  await assert.rejects(currentHostedRoom(db, enrollment), RelayUnavailableError);

  Trust.prototype.verify.mock.mockImplementation(async function (chain, agentId, instanceId, at) {
    const verified = await originalVerify.call(this, chain, agentId, instanceId, at);
    if (at === cutoff - 1) Date.now.mock.mockImplementation(() => cutoff * 1000);
    return verified;
  });
  await assert.rejects(currentHostedRoom(db, enrollment), RelayUnavailableError);
});
