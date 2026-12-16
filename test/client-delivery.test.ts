import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { registerHooks } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { stdout } from 'node:process';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import type { HostedEnrollment } from '../cli/hosted-agent.ts';
import { inbox } from '../cli/inbox.ts';
import { fingerprint, nowSeconds, pinRoom, randomId } from '../cli/provision.ts';
import { discoverHostedRooms, listedProject, pinHostedProject, resolveHostedRoot } from '../cli/relay.ts';
import { sendPayload, messageStatus } from '../cli/send.ts';
import { directory, openState, storeMetadata } from '../cli/state.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import type { ReceiveState } from '../src/crypto/pairwise.ts';
import { parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { signPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { createDirectory, directoryCertificate, reviseDirectory, verifyDirectory } from '../src/directory.ts';
import { invite, signHostedRequest } from '../src/enrollment.ts';
import { authenticate, encode, issue, prove, type Grant } from '../src/local.ts';
import { changeRoom, createRoom, verifyMembership } from '../src/membership.ts';
import { createClient } from '../web/native/messages.ts';
import type { InboxRecord, MessageState, Receipt } from '../web/native/room-state.ts';
// @ts-expect-error Reuse the untyped SQLite Durable Object fixture.
import { sqliteRoomContext } from './fixtures/sqlite-room.mjs';

const relay = 'https://relay.example';
const alias = 'main';
const firstRequest = 'shared-request';
const textType = 'text/plain';

type DeliveryState = { cursor: number; next?: number; pending?: number };
type Observer = (record: InboxRecord) => void;
type Client = {
  send(room: string, requestId: string, text: string, retry?: true): Promise<Receipt>;
  status(room: string, requestId: string): Promise<{ recipients: { status: string }[] }>;
  savedWire(room: string, requestId: string): string | undefined;
  deliveryState(room: string): DeliveryState;
  receive(observe: Observer): Promise<void>;
  reopen(): void;
};
type RoomOperation = { room: string; operation: string; payload: { wire?: string; seq?: number; after?: number } };
type Intercept = (request: RoomOperation, forward: () => Promise<Response>) => Promise<Response>;

async function hosted(t: TestContext, browser: boolean) {
  const hooks = registerHooks({ resolve(specifier, context, next) {
    if (specifier !== 'cloudflare:workers') return next(specifier, context);
    const mock = 'export class DurableObject { constructor(ctx) { this.ctx = ctx; } }';
    return { url: `data:text/javascript,${encodeURIComponent(mock)}`, shortCircuit: true };
  } });
  t.after(() => hooks.deregister());
  // @ts-expect-error The Worker entry point is JavaScript.
  const { Room, default: worker } = await import('../relay/worker.mjs');
  const [master, admin, revoker, ...peers] = Array.from({ length: 6 }, () => generateSigningKeyPair());
  const masterHash = fingerprint(master.publicKey);
  const rooms = new Map<string, InstanceType<typeof Room>>();
  const env = { DARKBAND_MASTER_SHA256: masterHash, ROOMS: { getByName(name: string) {
    if (!rooms.has(name)) {
      const db = new DatabaseSync(':memory:');
      t.after(() => db.close());
      rooms.set(name, new Room(sqliteRoomContext(db), env));
    }
    return rooms.get(name);
  } } };
  const transport = { intercept: undefined as Intercept | undefined };
  t.mock.method(globalThis, 'fetch', async (input: string | URL, init?: RequestInit) => {
    const url = new URL(input);
    assert.equal(url.origin, relay);
    const forward = () => worker.fetch(new Request(url, init), env) as Promise<Response>;
    const [, , room, operation] = url.pathname.split('/');
    if (!transport.intercept || room === 'hosted') return forward();
    const payload = JSON.parse(JSON.parse(String(init?.body)).body);
    return transport.intercept({ room, operation, payload }, forward);
  });
  const now = nowSeconds();
  const grants: Grant[] = peers.map(() => ({
    master: encode(master.publicKey), relay, agentId: randomId(), instanceId: randomId(), nonce: randomId(),
    expiresAt: now + 3600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, now));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, now, 0, undefined, browser);
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const initial = await createDirectory(manifest, authority, now);
  let current = initial;
  const post = async (path: string, input: object) => {
    const response = await fetch(relay + path, { method: 'POST', body: JSON.stringify(input) });
    const output: unknown = await response.json();
    assert.equal(response.status, 200, JSON.stringify(output));
    return output;
  };
  for (const [index, proof] of proofs.entries()) {
    const body = JSON.stringify({ invite: invite(grants[index], master.privateSeed), proof });
    const auth = await signHostedRequest('enroll', body, peers[index].privateSeed, now);
    assert.deepEqual(await post('/v1/hosted/enroll', { auth, body }), { status: 'pending' });
  }
  assert.deepEqual(await post('/v1/hosted/publish', { directory: initial }), { ok: true, version: 1 });
  const root = await verifyDirectory(initial, masterHash, now);
  const roomPost = async (room: string, actor: number, operation: string, input: object) => {
    const path = `/v1/${room}/${operation}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, grants[actor].instanceId, peers[actor].privateSeed, nowSeconds());
    return post(path, { auth, body });
  };
  const publishThirdPeer = async (room: string) => {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    secretKey.fill(0);
    const record = encode(await signPrekey(publicKey, 'one-time', now, now + 3600, peers[2].privateSeed));
    assert.deepEqual(await roomPost(room, 2, 'publish', { manifest, records: [record] }), { ok: true, available: 1 });
  };
  const revoke = async () => {
    current = await reviseDirectory(initial, authority, 'revoke', 2, nowSeconds());
    assert.deepEqual(await post('/v1/hosted/publish', { directory: current }), { ok: true, version: 2 });
  };

  function browserClient(index: number) {
    let saved: { messages?: MessageState } = {};
    const open = () => {
      const state = structuredClone(saved);
      let prior = initial;
      return createClient({
        fingerprint: fingerprint(peers[index].publicKey), instance: grants[index].instanceId, seed: peers[index].privateSeed,
        state, signal: new AbortController().signal, save: async () => { saved = structuredClone(state); },
        refresh: async () => {
          const candidate = current;
          const room = await verifyDirectory(candidate, masterHash, nowSeconds(), prior, proofs[index]);
          prior = candidate;
          return { room, own: index, directory: candidate };
        },
      });
    };
    let action = open();
    return {
      send: async (_room, requestId, text, retry) => await action('send', { alias, requestId, type: textType, text, retry }) as Receipt,
      status: async (_room, requestId) => await action('status', { alias, requestId }) as Awaited<ReturnType<Client['status']>>,
      savedWire: (_room, requestId) => saved.messages?.sends[':' + requestId]?.wire,
      deliveryState: () => ({ cursor: saved.messages?.cursor ?? 0, pending: saved.messages?.pending?.seq,
        next: Object.values(saved.messages?.incoming[grants[0].instanceId] ?? {})[0]?.next }),
      receive: async (observe) => {
        let ack: string | undefined;
        for (;;) {
          const result = await action('inbox', { ack }) as { record: InboxRecord; ack: string } | { record: null };
          if (!result.record) break;
          observe(result.record);
          ack = result.ack;
        }
      },
      reopen: () => { action = open(); },
      warm: () => action('rooms', {}),
    } satisfies Client & { warm(): Promise<unknown> };
  }

  async function cliClient(index: number, location: string) {
    const workspace = directory(join(location, String(index)), true, true);
    let db = openState(workspace);
    const saved = new DatabaseSync(join(workspace, 'state.sqlite'), { readOnly: true });
    t.after(() => { saved.close(); db.close(); });
    const enrollment: HostedEnrollment = { hosted: true, masterHash, alias, seed: encode(peers[index].privateSeed),
      proof: proofs[index], installed: directoryCertificate(initial, index) };
    storeMetadata(db, 'hosted:enrollment', enrollment);
    const context = await resolveHostedRoot(db, enrollment);
    pinRoom(db, context.room, manifest, alias, context.assertCurrent);
    const roomId = (alias: string) => String(saved.prepare('SELECT id FROM rooms WHERE alias = ?').get(alias)?.id);
    return {
      send: async (room, requestId, text, retry) => {
        const receipt = await sendPayload(db, enrollment, room, requestId, retry === true, textType, text, []);
        assert.equal(receipt.status, 'accepted');
        return receipt;
      },
      status: (room, requestId) => messageStatus(db, enrollment, room, requestId),
      savedWire: (room, requestId) => saved.prepare('SELECT wire FROM sends WHERE room_id = ? AND request_id = ?')
        .get(roomId(room), requestId)?.wire as string | undefined,
      deliveryState: (room) => {
        const id = roomId(room);
        const state = saved.prepare('SELECT state FROM incoming_sessions WHERE room_id = ? AND sender_id = ?')
          .get(id, grants[0].instanceId)?.state;
        return {
          cursor: Number(saved.prepare('SELECT cursor FROM rooms WHERE id = ?').get(id)?.cursor),
          pending: saved.prepare('SELECT seq FROM pending_output WHERE room_id = ?').get(id)?.seq as number | undefined,
          next: typeof state === 'string' ? (JSON.parse(state) as ReceiveState).next : undefined,
        };
      },
      receive: async (observe) => {
        const write = t.mock.method(stdout, 'write', (line: string, done: (error: null) => void) => {
          observe(JSON.parse(line));
          done(null);
          return true;
        });
        try { await inbox(db, workspace, enrollment, false); }
        finally { write.mock.restore(); }
      },
      reopen: () => { db.close(); db = openState(workspace); },
      pinProject: async (id: string) => {
        const context = await resolveHostedRoot(db, enrollment);
        const project = listedProject(await discoverHostedRooms(context), id);
        pinHostedProject(db, context, project, 'project');
      },
    } satisfies Client & { pinProject(id: string): Promise<void> };
  }
  return { root, peers, grants, browserClient, cliClient, publishThirdPeer, revoke, roomPost, transport };
}

async function deliveryScenarios(t: TestContext, fixture: Awaited<ReturnType<typeof hosted>>, sender: Client, receiver: Client,
  room: string, id: string, epoch = 1, received: InboxRecord[] = []) {
  const { grants, transport } = fixture;
  const firstText = 'Open a session and recover the lost receipt';
  const messages = () => received.filter(({ room_id }) => room_id === id);
  const receive = () => receiver.receive((record) => { received.push(record); });
  const send = (request: string, text: string) => sender.send(room, request, text);
  const snapshot = () => receiver.deliveryState(room);
  const recipient = grants[1].instanceId;
  const queued = grants.slice(1).map(({ instanceId }) => ({ instance_id: instanceId, status: 'queued' }));
  const entry = (wire: string | undefined) => {
    assert.ok(wire);
    const parsed = parseEnvelopes(wire).find(({ recipientInstance }) => encode(recipientInstance) === recipient);
    assert.ok(parsed);
    assert.equal(encode(parsed.room), id);
    assert.equal(parsed.epoch, epoch);
    return parsed;
  };

  type Submission = { payload: RoomOperation['payload']; saved?: string; receipt: Pick<Receipt, 'seq' | 'msg_id'> };
  const loseFirstResponse = (requestId: string, attempts: Submission[]) => {
    transport.intercept = async (request, forward) => {
      if (request.room !== id || request.operation !== 'send') return forward();
      const saved = sender.savedWire(room, requestId);
      const response = await forward();
      attempts.push({ payload: request.payload, saved, receipt: await response.clone().json() });
      return attempts.length === 1 ? Response.json({}, { status: 503 }) : response;
    };
  };
  const submissions: Submission[] = [];
  loseFirstResponse(firstRequest, submissions);
  await assert.rejects(send(firstRequest, firstText));
  sender.reopen();
  const first = await sender.send(room, firstRequest, firstText, true);
  assert.equal(submissions.length, 2);
  assert.deepEqual(submissions[0], submissions[1]);
  assert.deepEqual(submissions[0].payload, { wire: submissions[0].saved });
  assert.deepEqual(first.recipients, queued);
  assert.deepEqual(submissions[0].receipt, { seq: first.seq, msg_id: first.msg_id,
    recipients: grants.slice(1).map(({ instanceId }) => ({ instance: instanceId, status: 'queued' })) });
  const opening = entry(submissions[0].payload.wire);
  assert.deepEqual([opening.hasSetup, opening.n], [true, 0]);

  const acks: { operation: string; durable: DeliveryState }[] = [];
  transport.intercept = async (request, forward) => {
    if (request.room !== id || !['session-ack', 'ack'].includes(request.operation)) return forward();
    acks.push({ operation: request.operation, durable: snapshot() });
    return request.operation === 'ack' && acks.length === 2 ? Response.json({}, { status: 503 }) : forward();
  };
  await assert.rejects(receive());
  assert.deepEqual(messages().map((record) => record.record_type === 'message' && record.body), [firstText]);
  assert.deepEqual(acks, [
    { operation: 'session-ack', durable: { cursor: 0, next: 1, pending: first.seq } },
    { operation: 'ack', durable: { cursor: first.seq, next: 1, pending: undefined } },
  ]);
  assert.equal((await sender.status(room, firstRequest)).recipients[0].status, 'pulled');
  receiver.reopen();
  await receive();
  assert.equal(messages().length, 1);
  assert.deepEqual(acks.slice(2), [acks[1]]);
  assert.equal((await sender.status(room, firstRequest)).recipients[0].status, 'acknowledged');
  transport.intercept = undefined;

  const resumed = await send('compact', 'Resume the same session');
  const compact = entry(sender.savedWire(room, 'compact'));
  assert.deepEqual([compact.hasSetup, compact.n, compact.sessionId], [false, 1, opening.sessionId]);
  await receive();
  const resumedRecord = messages().at(-1);
  assert.ok(resumedRecord?.record_type === 'message');
  assert.deepEqual([resumedRecord.body, resumedRecord.msg_id, resumedRecord.seq], ['Resume the same session', resumed.msg_id, resumed.seq]);

  const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  const corrupt = t.mock.method(crypto.subtle, 'encrypt', (algorithm: AlgorithmIdentifier, key: CryptoKey, data: BufferSource) => {
    if (data.byteLength < 1024) return encrypt(algorithm, key, data);
    const bytes = Buffer.from(data as Uint8Array);
    bytes[bytes.length - 1] = 1;
    return encrypt(algorithm, key, bytes);
  });
  let rejected: Receipt;
  try { rejected = await send('reject', 'Authenticated payload with invalid padding'); }
  finally { corrupt.mock.restore(); }
  let pulls = 0;
  const rejectAcks: DeliveryState[] = [];
  transport.intercept = async (request, forward) => {
    if (request.room === id && request.operation === 'pull' && request.payload.after === resumed.seq && ++pulls === 2) {
      return Response.json({ seq: rejected.seq, wire: 'different wire' });
    }
    if (request.room === id && request.operation === 'ack' && request.payload.seq === rejected.seq) rejectAcks.push(snapshot());
    return forward();
  };
  await assert.rejects(receive());
  assert.equal(pulls, 2);
  assert.deepEqual(snapshot(), { cursor: resumed.seq, next: 2, pending: undefined });
  assert.deepEqual(rejectAcks, []);
  await receive();
  assert.equal(pulls, 4);
  assert.equal(messages().length, 2);
  assert.deepEqual(rejectAcks, [{ cursor: rejected.seq, next: 3, pending: undefined }]);
  transport.intercept = undefined;

  const lostRequest = 'accepted-before-revocation';
  const lostText = 'Recover the receipt after a recipient is revoked';
  const revocationAttempts: Submission[] = [];
  return { first, async beforeRevocation() {
    loseFirstResponse(lostRequest, revocationAttempts);
    await assert.rejects(send(lostRequest, lostText));
    transport.intercept = undefined;
    assert.equal(revocationAttempts.length, 1);
  }, async afterRevocation() {
    const accepted = revocationAttempts[0];
    assert.ok(accepted.payload.wire);
    assert.deepEqual(parseEnvelopes(accepted.payload.wire).map(({ recipientInstance }) => encode(recipientInstance)),
      queued.map(({ instance_id }) => instance_id));
    const digest = createHash('sha256').update(accepted.payload.wire).digest('base64url');
    sender.reopen();
    loseFirstResponse(lostRequest, revocationAttempts);
    const recovered = await sender.send(room, lostRequest, lostText, true);
    transport.intercept = undefined;
    assert.equal(revocationAttempts.length, 2);
    assert.deepEqual(revocationAttempts[1].payload, { id: accepted.receipt.msg_id, digest });
    assert.deepEqual(revocationAttempts[1].receipt, accepted.receipt);
    assert.deepEqual(recovered, { request_id: lostRequest, msg_id: accepted.receipt.msg_id, seq: accepted.receipt.seq,
      status: 'accepted', recipients: queued });

    const text = 'Deliver only to the remaining trusted recipient';
    const receipt = await send('after-revocation', text);
    assert.deepEqual(receipt.recipients, [
      { instance_id: recipient, status: 'queued' },
      { instance_id: grants[2].instanceId, status: 'skipped', reason: 'revoked' },
    ]);
    const wire = sender.savedWire(room, 'after-revocation');
    assert.ok(wire);
    assert.deepEqual(parseEnvelopes(wire).map(({ recipientInstance }) => encode(recipientInstance)), [recipient]);
    await receive();
    assert.deepEqual(messages().slice(2).map((record) => {
      assert.equal(record.record_type, 'message');
      return [record.body, record.msg_id, record.seq];
    }), [[lostText, recovered.msg_id, recovered.seq], [text, receipt.msg_id, receipt.seq]]);
  } };
}

test('native browser client preserves delivery behavior', { timeout: 120_000 }, async (t) => {
  Object.defineProperty(globalThis, 'location', { value: { origin: relay }, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, 'location'); });
  const fixture = await hosted(t, true);
  const author = fixture.browserClient(0);
  const reviewer = fixture.browserClient(1);
  await fixture.publishThirdPeer(fixture.root.id);
  await reviewer.warm();
  const scenarios = await deliveryScenarios(t, fixture, author, reviewer, alias, fixture.root.id);
  await scenarios.beforeRevocation();
  await fixture.revoke();
  await scenarios.afterRevocation();
});

test('CLI preserves delivery behavior and scopes request IDs across original and project rooms', { timeout: 120_000 }, async (t) => {
  const location = await mkdtemp(join(tmpdir(), 'darkband-delivery-'));
  t.after(() => rm(location, { recursive: true, force: true }));
  const fixture = await hosted(t, false);
  const [author, reviewer] = await Promise.all([fixture.cliClient(0, location), fixture.cliClient(1, location)]);
  const opening = await createRoom(fixture.root, 0, [0, 1, 2], fixture.peers[0].privateSeed);
  const log = await changeRoom(fixture.root, opening, 0, 'promote', 1, fixture.peers[0].privateSeed);
  const project = await verifyMembership(fixture.root, log);
  assert.deepEqual(await fixture.roomPost(fixture.root.id, 0, 'membership', { log: opening }), { ok: true, id: project.id, epoch: 1 });
  assert.deepEqual(await fixture.roomPost(fixture.root.id, 0, 'membership', { log }), { ok: true, id: project.id, epoch: 2 });
  await Promise.all([author.pinProject(project.id), reviewer.pinProject(project.id)]);
  await fixture.publishThirdPeer(fixture.root.id);
  await fixture.publishThirdPeer(project.id);
  await reviewer.receive(() => assert.fail('Expected an empty inbox'));
  const received: InboxRecord[] = [];
  const original = await deliveryScenarios(t, fixture, author, reviewer, alias, fixture.root.id, 1, received);
  const scoped = await deliveryScenarios(t, fixture, author, reviewer, 'project', project.id, 2, received);
  assert.equal(original.first.request_id, scoped.first.request_id);
  assert.notEqual(original.first.msg_id, scoped.first.msg_id);
  await original.beforeRevocation();
  await scoped.beforeRevocation();
  await fixture.revoke();
  await original.afterRevocation();
  await scoped.afterRevocation();
});
