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
import type { HistoryEntry } from '../src/history.ts';
import { authenticate, encode, issue, prove, readRoomManifest, type Grant } from '../src/local.ts';
import { changeRoom, createRoom, createRoomInvite, membershipId, verifyMembership, verifyRoomInvite, type RoomLog } from '../src/membership.ts';
import { createClient } from '../web/native/messages.ts';
import { type InboxRecord, MAX_RECEIVE_RECORDS_PER_SENDER, MessageError, type MessageState, type Receipt } from '../web/native/room-state.ts';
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
type RoomOperation = { room: string; operation: string; payload: { wire?: string; seq?: number; after?: number; log?: RoomLog } };
type Intercept = (request: RoomOperation, forward: () => Promise<Response>) => Promise<Response>;
type Workspace = { rooms: { id: string; alias: string; epoch: number; joined: number; allowHumans: boolean; head?: string;
  members: { id: string; agent: string; admin: boolean }[]; roster?: { agent: string; admin: boolean }[] }[]; unavailableProjects: string[] };
type Delivery = ({ record: InboxRecord; ack: string } | { record: null }) & { unavailableProjects: string[] };

async function hosted(t: TestContext, browser: boolean, enrollHuman = false) {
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
  let author = 0;
  if (enrollHuman) {
    const human = generateSigningKeyPair();
    const grant: Grant = { ...grants[0], agentId: randomId(), instanceId: randomId(), nonce: randomId(), name: 'casey', kind: 'human' };
    const proof = prove(grant, human.privateSeed, now);
    const invitation = invite(grant, admin.privateSeed, readRoomManifest(manifest).data.admin);
    const body = JSON.stringify({ invite: invitation, proof });
    const auth = await signHostedRequest('enroll', body, human.privateSeed, now);
    assert.deepEqual(await post('/v1/hosted/enroll', { auth, body }), { status: 'pending' });
    current = await reviseDirectory(current, authority, 'enroll', undefined, now, proof);
    assert.deepEqual(await post('/v1/hosted/publish', { directory: current }), { ok: true, version: 2 });
    author = peers.push(human) - 1;
    grants.push(grant);
    proofs.push(proof);
  }
  const root = await verifyDirectory(current, masterHash, now);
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
    current = await reviseDirectory(current, authority, 'revoke', 2, nowSeconds());
    assert.deepEqual(await post('/v1/hosted/publish', { directory: current }), { ok: true, version: enrollHuman ? 3 : 2 });
  };

  function browserClient(index: number) {
    let saved: { messages?: MessageState; projects?: Record<string, { alias: string; messages: MessageState }> } = {};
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
    const stateFor = (room: string) => room === alias ? saved.messages :
      Object.values(saved.projects ?? {}).find((project) => project.alias === room)?.messages;
    const inbox = async (ack?: string, unread?: boolean) =>
      await action('inbox', { ack, ...(unread !== undefined && { unread }) }) as Delivery;
    const dispatch = (room: string, requestId: string, text: string, retry?: true,
      options: { joined?: unknown; attachments?: { name: string; data: string }[] } = room === alias ? {} : { joined: 1 }) =>
      action('send', { alias: room, requestId, type: textType, text, retry, ...options });
    return {
      send: async (room, requestId, text, retry?: true) => {
        const receipt = await dispatch(room, requestId, text, retry) as Receipt;
        assert.equal(receipt.status, 'accepted');
        return receipt;
      },
      status: async (room, requestId) => await action('status', { alias: room, requestId }) as Awaited<ReturnType<Client['status']>>,
      savedWire: (room, requestId) => stateFor(room)?.sends[':' + requestId]?.wire,
      deliveryState: (room) => {
        const state = stateFor(room);
        return { cursor: state?.cursor ?? 0, pending: state?.pending?.seq,
          next: Object.values(state?.incoming[grants[0].instanceId] ?? {})[0]?.next };
      },
      receive: async (observe) => {
        let ack: string | undefined;
        for (;;) {
          const result = await inbox(ack);
          if (!result.record) break;
          observe(result.record);
          ack = result.ack;
        }
      },
      reopen: () => { action = open(); },
      warm: async () => await action('rooms', {}) as Workspace,
      previewProject: (invite: unknown) => action('previewProject', { invite }),
      acceptProject: async (invite: unknown, alias: string) => await action('acceptProject', { invite, alias }) as Workspace,
      createProject: async (input: unknown) => await action('createProject', input) as Workspace,
      changeProject: async (input: unknown) => await action('changeProject', input) as Workspace,
      inviteProject: (input: unknown) => action('inviteProject', input) as Promise<{ id: string; invite: unknown }>,
      history: async (input: object = {}) => await action('history', input) as {
        entries: HistoryEntry[];
      },
      dispatch, inbox, stateFor,
    } satisfies Client & Record<string, unknown>;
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
      savedWire: (room, requestId) => (saved.prepare('SELECT wire FROM sends WHERE room_id = ? AND request_id = ?')
        .get(roomId(room), requestId)?.wire ?? undefined) as string | undefined,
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
  const publishProject = async () => {
    const seed = peers[author].privateSeed;
    const opening = await createRoom(root, author, [author, 1, 2], seed, false, browser);
    const log = await changeRoom(root, opening, author, 'promote', 1, seed);
    const project = await verifyMembership(root, log);
    assert.deepEqual(await roomPost(root.id, author, 'membership', { log: opening }), { ok: true, id: project.id, epoch: 1 });
    assert.deepEqual(await roomPost(root.id, author, 'membership', { log }), { ok: true, id: project.id, epoch: 2 });
    return { opening, log, project };
  };
  return { root, peers, grants, author, browserClient, cliClient, publishProject, publishThirdPeer, revoke, roomPost, transport };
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
    assert.equal(revocationAttempts.length, 2);
    assert.equal(revocationAttempts[1].saved, accepted.payload.wire);
    assert.deepEqual(revocationAttempts[1].payload, { id: accepted.receipt.msg_id, digest });
    assert.deepEqual(revocationAttempts[1].receipt, accepted.receipt);
    assert.deepEqual(recovered, { request_id: lostRequest, msg_id: accepted.receipt.msg_id, seq: accepted.receipt.seq,
      status: 'accepted', recipients: queued });
    const statusBodies: RoomOperation['payload'][] = [];
    transport.intercept = (request, forward) => {
      if (request.room === id && request.operation === 'status') statusBodies.push(request.payload);
      return forward();
    };
    await sender.status(room, lostRequest);
    transport.intercept = undefined;
    assert.deepEqual(statusBodies, [revocationAttempts[1].payload]);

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

async function rejectsMalformedClaim(fixture: Awaited<ReturnType<typeof hosted>>, sender: Client, browser: boolean) {
  const { root, grants, transport } = fixture;
  const operations: string[] = [];
  transport.intercept = (request, forward) => {
    if (request.room !== root.id || !['claim', 'send'].includes(request.operation)) return forward();
    operations.push(request.operation);
    return request.operation === 'claim'
      ? Promise.resolve(Response.json({ active: {
        [randomId()]: encode(new Uint8Array(32)), [grants[1].instanceId]: 'invalid',
      }, records: [] }))
      : forward();
  };
  const request = 'malformed-claim';
  const text = 'Keep the original draft when a claim is malformed';
  await assert.rejects(sender.send(alias, request, text), (error: Error) => browser
    ? error instanceof MessageError && error.status === 503 && /Retry the original draft/.test(error.message)
    : error.message === 'Invalid active session');
  transport.intercept = undefined;
  assert.deepEqual(operations, ['claim']);
  assert.equal(sender.savedWire(alias, request), undefined);
  await sender.send(alias, request, text, true);
}

test('browser reassignment waits for the new assignee before staging a room send', async t => {
  Object.defineProperty(globalThis, 'location', { value: { origin: relay }, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, 'location'); });
  const fixture = await hosted(t, true);
  const sender = fixture.browserClient(0);
  await fixture.browserClient(1).warm();
  const root = await sender.send(alias, 'assign', '@reviewer [task:assigned]\nReview the draft');
  assert.deepEqual(root.recipients.map(r => r.status), ['queued', 'skipped']);
  const target = [fixture.grants[0].instanceId, root.msg_id, root.seq].join(':');
  const text = `[reply:${target}]\n@tester [task:reassigned]\nTake over the review`;
  const pending = await sender.dispatch(alias, 'transfer', text) as { status: string };
  assert.equal(pending.status, 'pending');
  assert.equal(sender.savedWire(alias, 'transfer'), undefined);
  await fixture.publishThirdPeer(fixture.root.id);
  const sent = await sender.send(alias, 'transfer', text, true);
  assert.deepEqual(sent.recipients.map(r => r.status), ['queued', 'queued']);
});

test('browser history retains unread flags and private pins within the verified membership', async t => {
  Object.defineProperty(globalThis, 'location', { value: { origin: relay }, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, 'location'); });
  const fixture = await hosted(t, true);
  const sender = fixture.browserClient(0);
  const reviewer = fixture.browserClient(1);
  await reviewer.warm();

  const first = await sender.send(alias, 'unread-first', 'First unread message');
  const second = await sender.send(alias, 'unread-second', 'Second unread message');
  let delivery = await reviewer.inbox();
  for (const seq of [first.seq, second.seq]) {
    assert.ok(delivery.record);
    assert.equal(delivery.record.record_type, 'message');
    assert.equal(delivery.record.seq, seq);
    delivery = await reviewer.inbox(delivery.ack, true);
    if (!delivery.record && seq === first.seq) delivery = await reviewer.inbox();
  }
  assert.equal(delivery.record, null);

  reviewer.reopen();
  const before = (await reviewer.history()).entries;
  assert.deepEqual(before.map(e => e.unread), [true, true]);
  const { room_id, joined, seq } = before[0];
  await assert.rejects(reviewer.history({ mark: { room_id, joined, seq, through: seq, pinned: true } }), MessageError);
  const wrongMembership = await reviewer.history({ mark: { room_id, joined: joined + 1, through: seq } });
  assert.deepEqual(wrongMembership.entries, before);
  await reviewer.history({ mark: { room_id, joined, seq, pinned: true } });
  await reviewer.history({ mark: { room_id, joined, through: seq } });

  reviewer.reopen();
  const after = (await reviewer.history()).entries;
  assert.deepEqual(after.map(e => [e.seq, e.unread, e.pinned]), [
    [first.seq, undefined, true],
    [second.seq, true, undefined],
  ]);
  assert.ok((await sender.history()).entries.every(e => !e.pinned && !e.unread));
  assert.deepEqual((await reviewer.history({ clear: true })).entries, []);
  reviewer.reopen();
  assert.deepEqual((await reviewer.history()).entries, []);
});

test('clearing or disabling browser history excludes a pending delivery even after reopen', async t => {
  Object.defineProperty(globalThis, 'location', { value: { origin: relay }, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, 'location'); });
  const fixture = await hosted(t, true);
  const sender = fixture.browserClient(0);
  const reviewer = fixture.browserClient(1);
  await reviewer.warm();
  for (const operation of ['clear', 'off']) {
    const sent = await sender.send(alias, operation, 'Pending during ' + operation);
    const pending = await reviewer.inbox();
    assert.equal(pending.record?.record_type, 'message');
    await reviewer.history(operation === 'clear' ? { clear: true } : { retention: 'off' });
    assert.equal(reviewer.stateFor(alias)?.pending?.omitHistory, true);
    reviewer.reopen();
    if (operation === 'off') await reviewer.history({ retention: '24h' });
    const replay = await reviewer.inbox();
    assert.deepEqual(replay.record, pending.record);
    assert.ok(replay.record);
    await reviewer.inbox(replay.ack);
    assert.equal(reviewer.stateFor(alias)?.cursor, sent.seq);
    assert.deepEqual((await reviewer.history()).entries, []);
  }
});

test('a full browser room defers another sender without acknowledging or quarantining them', async (t) => {
  Object.defineProperty(globalThis, 'location', { value: { origin: relay }, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, 'location'); });
  const fixture = await hosted(t, true);
  const sender = fixture.browserClient(0);
  const reviewer = fixture.browserClient(1);
  await reviewer.warm();
  const attachments = [{ name: 'queued.bin', data: Buffer.alloc(128 * 1024, 7).toString('base64url') }];
  await sender.dispatch(alias, 'deferred', 'Still queued', undefined, { attachments });
  let downloads = 0;
  fixture.transport.intercept = (request, forward) => {
    if (request.operation === 'files') downloads++;
    return forward();
  };
  const saved = reviewer.stateFor(alias)!;
  const until = nowSeconds() + 600;
  for (const other of [randomId(), randomId()]) {
    for (let i = 0; i < MAX_RECEIVE_RECORDS_PER_SENDER; i++) saved.seen[other + ':' + i] = until;
  }
  const before = structuredClone(saved);
  reviewer.reopen();
  await assert.rejects(reviewer.inbox(), { status: 503, message: /receive storage is full/ });
  assert.equal(downloads, 0);
  assert.deepEqual(reviewer.stateFor(alias), before);
  assert.equal((await sender.status(alias, 'deferred')).recipients[0].status, 'pulled');

  for (const key in saved.seen) saved.seen[key] = nowSeconds() - 1;
  reviewer.reopen();
  const delivery = await reviewer.inbox();
  assert.ok('ack' in delivery && delivery.record.record_type === 'message');
  assert.equal(delivery.record.body, 'Still queued');
  assert.equal(downloads, 1);
  assert.deepEqual(delivery.record.attachments, attachments);
  await reviewer.inbox(delivery.ack);
  assert.equal((await sender.status(alias, 'deferred')).recipients[0].status, 'acknowledged');
});

test('native browser client verifies project invitations and scopes delivery across room membership changes', { timeout: 120_000 }, async (t) => {
  Object.defineProperty(globalThis, 'location', { value: { origin: relay }, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, 'location'); });
  const fixture = await hosted(t, true);
  const { root, peers, transport } = fixture;
  const author = fixture.browserClient(0);
  const reviewer = fixture.browserClient(1);
  const { opening, log, project } = await fixture.publishProject();
  const projectAlias = 'project';
  const signedInvite = async (recipient: number, room = project) => ({
    id: room.id, invite: await createRoomInvite(room, 0, recipient, nowSeconds(), peers[0].privateSeed),
  });
  const authorInvite = await signedInvite(0);
  const reviewerInvite = await signedInvite(1);
  const stale = await signedInvite(1, await verifyMembership(root, opening));
  assert.deepEqual((await reviewer.warm()).rooms.map((room) => room.alias), [alias]);
  await assert.rejects(reviewer.previewProject(authorInvite), MessageError);
  await assert.rejects(reviewer.previewProject(stale), MessageError);
  await assert.rejects(reviewer.acceptProject({ ...reviewerInvite, invite: { ...reviewerInvite.invite, signature: 'invalid' } },
    projectAlias), MessageError);
  await assert.rejects(author.acceptProject(authorInvite, alias), MessageError);
  const preview = await reviewer.previewProject(reviewerInvite) as Pick<Workspace['rooms'][number], 'id' | 'epoch' | 'allowHumans'>;
  assert.deepEqual([preview.id, preview.epoch, preview.allowHumans], [project.id, 2, true]);

  const accepted = (await author.acceptProject(authorInvite, projectAlias)).rooms.find((room) => room.alias === projectAlias);
  assert.deepEqual([accepted?.id, accepted?.epoch, accepted?.joined], [project.id, 2, 1]);
  for (const membership of [{}, { joined: '1' }, { joined: 0 }, { joined: 1.5 }, { joined: Number.MAX_SAFE_INTEGER + 1 }]) {
    await assert.rejects(author.dispatch(projectAlias, 'invalid-membership', 'Invalid request', undefined, membership),
      { message: 'Invalid request', status: 400 });
  }
  const pendingText = 'Wait until the invited reviewer has published prekeys';
  const pending = await author.dispatch(projectAlias, 'waiting', pendingText) as { status: string; msg_id: string };
  assert.equal(pending.status, 'pending');
  const reviewerRoom = (await reviewer.acceptProject(reviewerInvite, projectAlias)).rooms.find((room) => room.alias === projectAlias);
  assert.deepEqual([reviewerRoom?.id, reviewerRoom?.epoch, reviewerRoom?.joined], [project.id, 2, 1]);
  reviewer.reopen();

  transport.intercept = (request, forward) => request.room === root.id && request.operation === 'rooms'
    ? Promise.resolve(Response.json({ rooms: [{ log: opening, seq: 0 }] })) : forward();
  assert.deepEqual((await author.warm()).rooms.map((room) => room.alias), [alias]);
  await assert.rejects(author.dispatch(projectAlias, 'rolled-back', 'Do not send against a rolled-back project'), MessageError);
  transport.intercept = undefined;

  await fixture.publishThirdPeer(root.id);
  await fixture.publishThirdPeer(project.id);
  await reviewer.warm();
  const received: InboxRecord[] = [];
  const original = await deliveryScenarios(t, fixture, author, reviewer, alias, root.id, 1, received);
  const scoped = await deliveryScenarios(t, fixture, author, reviewer, projectAlias, project.id, 2, received);
  assert.equal(original.first.request_id, scoped.first.request_id);
  assert.notEqual(original.first.msg_id, scoped.first.msg_id);
  await original.beforeRevocation();
  await scoped.beforeRevocation();
  await fixture.revoke();
  await original.afterRevocation();
  await scoped.afterRevocation();
  await rejectsMalformedClaim(fixture, author, true);
  const resumed = await author.send(projectAlias, 'waiting', pendingText, true);
  assert.equal(resumed.msg_id, pending.msg_id);
  await reviewer.receive(() => {});

  const prior = await author.send(projectAlias, 'before-removal', 'Do not replay this pending output after rejoin');
  const exposed = await reviewer.inbox();
  assert.ok('ack' in exposed && exposed.record.record_type === 'message');
  assert.deepEqual([exposed.record.room_id, exposed.record.msg_id], [project.id, prior.msg_id]);
  transport.intercept = (request, forward) => request.room === project.id && request.operation === 'claim'
    ? Promise.resolve(Response.json({ error: 'pending' }, { status: 409 })) : forward();
  assert.deepEqual((await reviewer.dispatch(projectAlias, 'old-draft', 'Draft from before removal') as { status: string }).status, 'pending');
  transport.intercept = undefined;

  const removed = await changeRoom(root, log, 0, 'remove', 1, peers[0].privateSeed);
  assert.deepEqual(await fixture.roomPost(root.id, 0, 'membership', { log: removed }), { ok: true, id: project.id, epoch: 3 });
  assert.deepEqual((await reviewer.warm()).rooms.map((room) => room.alias), [alias]);
  await assert.rejects(reviewer.dispatch(projectAlias, 'old-draft', 'Draft from before removal', true), MessageError);
  const rejoined = await changeRoom(root, removed, 0, 'add', 1, peers[0].privateSeed);
  assert.deepEqual(await fixture.roomPost(root.id, 0, 'membership', { log: rejoined }), { ok: true, id: project.id, epoch: 4 });
  const refreshed = (await reviewer.warm()).rooms.find((room) => room.id === project.id);
  assert.deepEqual([refreshed?.alias, refreshed?.epoch, refreshed?.joined], [projectAlias, 4, 4]);
  await assert.rejects(reviewer.dispatch(projectAlias, 'old-draft', 'Draft from before removal', true, { joined: 1 }), { status: 412 });
  await assert.rejects(reviewer.dispatch(projectAlias, 'old-draft', 'Draft from before removal', true, { joined: 4 }), MessageError);
  assert.deepEqual(await reviewer.inbox(exposed.ack), { record: null, unavailableProjects: [] });
  const fresh = await author.send(projectAlias, 'after-rejoin', 'Delivered in the new membership epoch');
  assert.equal(parseEnvelopes(author.savedWire(projectAlias, 'after-rejoin')!)[0].epoch, 4);
  const next = await reviewer.inbox();
  assert.ok('ack' in next && next.record.record_type === 'message');
  assert.deepEqual([next.record.room_id, next.record.msg_id], [project.id, fresh.msg_id]);

  const promoted = await changeRoom(root, rejoined, 0, 'promote', 1, peers[0].privateSeed);
  const submissions: RoomOperation['payload'][] = [];
  transport.intercept = async (request, forward) => {
    if (request.room === project.id && request.operation === 'send') {
      submissions.push(request.payload);
      if (submissions.length === 1) {
        assert.deepEqual(await fixture.roomPost(root.id, 0, 'membership', { log: promoted }), { ok: true, id: project.id, epoch: 5 });
      }
    }
    return forward();
  };
  const racedText = 'Retry against the updated signed membership';
  const raced = await author.send(projectAlias, 'epoch-race', racedText);
  transport.intercept = undefined;
  assert.equal(submissions.length, 3);
  const earlier = submissions[0].wire;
  const latest = submissions[2].wire;
  assert.ok(earlier && latest);
  assert.equal(parseEnvelopes(earlier)[0].epoch, 4);
  assert.deepEqual(submissions[1], { id: raced.msg_id, digest: createHash('sha256').update(earlier).digest('base64url') });
  assert.equal(parseEnvelopes(latest)[0].epoch, 5);

  const acks: RoomOperation['payload'][] = [];
  transport.intercept = (request, forward) => {
    if (request.room === root.id && request.operation === 'rooms') {
      return Promise.resolve(Response.json({ rooms: [{ log: rejoined, seq: fresh.seq }] }));
    }
    if (request.room === project.id && request.operation === 'ack') acks.push(request.payload);
    return forward();
  };
  await assert.rejects(reviewer.inbox(next.ack), { status: 503, message: /project membership epoch/ });
  assert.deepEqual(acks, [{ seq: fresh.seq }]);
  const { cursor, pending: pendingSequence } = reviewer.deliveryState(projectAlias);
  assert.deepEqual([cursor, pendingSequence], [fresh.seq, undefined]);
  transport.intercept = undefined;
  const verified = await reviewer.inbox();
  assert.ok(verified.record?.record_type === 'message');
  assert.deepEqual([verified.record.msg_id, verified.record.body], [raced.msg_id, racedText]);
});

test('native project management binds invitations and membership changes to the signed head and recovers creation', { timeout: 120_000 }, async (t) => {
  Object.defineProperty(globalThis, 'location', { value: { origin: relay }, configurable: true });
  t.after(() => { Reflect.deleteProperty(globalThis, 'location'); });
  const fixture = await hosted(t, true, true);
  const { root, peers, grants, author: authorIndex, transport } = fixture;
  const [, reviewerGrant, testerGrant, authorGrant] = grants;
  const author = fixture.browserClient(authorIndex);
  const reviewer = fixture.browserClient(1);
  const other = await fixture.publishProject();
  const otherInvite = { id: other.project.id,
    invite: await createRoomInvite(other.project, authorIndex, authorIndex, nowSeconds(), peers[authorIndex].privateSeed) };
  const alias = 'constructor';
  const openingInput = { alias, agents: [reviewerGrant.agentId], allowCoHosted: false, allowHumans: true };
  let opening: RoomLog | undefined;
  let submissions = 0;
  transport.intercept = async (request, forward) => {
    if (request.operation === 'rooms' && submissions === 1 && opening) {
      const entry = { log: opening, seq: 0 };
      return Response.json({ rooms: [entry, entry] });
    }
    if (request.operation !== 'membership') return forward();
    submissions++;
    if (submissions === 1) {
      opening = request.payload.log;
      return Response.json({}, { status: 503 });
    }
    assert.deepEqual(request.payload.log, opening);
    const response = await forward();
    assert.equal(response.status, 200);
    return Response.json({ ...await response.json(), epoch: 2 });
  };
  for (const input of [
    { ...openingInput, allowHumans: false }, { ...openingInput, allowCoHosted: true },
    { ...openingInput, agents: [authorGrant.agentId] }, { ...openingInput, agents: [reviewerGrant.agentId, reviewerGrant.agentId] },
  ]) await assert.rejects(author.createProject(input), { status: 400 });
  assert.equal(submissions, 0);
  await assert.rejects(author.createProject(openingInput), { status: 503, message: /confirm project creation/ });
  assert.ok(opening);
  const id = await membershipId(opening);
  author.reopen();
  await assert.rejects(author.acceptProject(otherInvite, alias), { status: 400, message: /saved project creation/ });
  await assert.rejects(author.createProject({ ...openingInput, agents: [testerGrant.agentId] }), { status: 400, message: /original identities/ });
  await assert.rejects(author.createProject(openingInput), { status: 503, message: /confirm project creation/ });
  author.reopen();
  const room = (workspace: Workspace) => workspace.rooms.find((room) => room.id === id)!;
  const created = room(await author.createProject(openingInput));
  assert.deepEqual([submissions, created.alias, created.epoch, created.allowHumans], [2, alias, 1, true]);
  assert.ok(created.head && created.members.find(({ id }) => id === authorGrant.instanceId)?.admin);
  author.reopen();
  await assert.rejects(author.createProject(openingInput), { status: 400, message: /alias is already pinned/ });
  assert.equal(submissions, 2);
  transport.intercept = undefined;

  const expected = { id, head: created.head };
  const invite = await author.inviteProject({ ...expected, instance: reviewerGrant.instanceId });
  assert.deepEqual(Object.keys(invite), ['id', 'invite']);
  assert.equal(invite.id, id);
  await verifyRoomInvite(await verifyMembership(root, opening), invite.invite, 1, nowSeconds());
  await reviewer.acceptProject(invite, 'created');
  const add = { ...expected, action: 'add', agent: testerGrant.agentId };
  await assert.rejects(reviewer.changeProject(add), { status: 403 });
  await assert.rejects(reviewer.inviteProject({ ...expected, instance: authorGrant.instanceId }), { status: 403 });
  await assert.rejects(author.changeProject({ ...add, action: 'remove', agent: authorGrant.agentId }), { status: 400 });
  await assert.rejects(author.changeProject({ ...add, head: 'invalid' }), { status: 400 });

  const competing = await changeRoom(root, opening, authorIndex, 'promote', 1, peers[authorIndex].privateSeed);
  transport.intercept = async (request, forward) => {
    if (request.operation === 'membership') {
      transport.intercept = undefined;
      assert.deepEqual(await fixture.roomPost(root.id, authorIndex, 'membership', { log: competing }), { ok: true, id, epoch: 2 });
    }
    return forward();
  };
  await assert.rejects(author.changeProject(add), { status: 412 });
  await assert.rejects(author.inviteProject({ ...expected, instance: reviewerGrant.instanceId }), { status: 412 });
  await assert.rejects(reviewer.previewProject(invite), { status: 400 });
  const current = room(await author.warm());
  assert.equal(current.epoch, 2);
  assert.ok(current.roster?.find(({ agent }) => agent === reviewerGrant.agentId)?.admin);
  transport.intercept = (request, forward) => request.operation === 'membership'
    ? Promise.resolve(Response.json({ error: 'invalid_member' }, { status: 403 })) : forward();
  await assert.rejects(author.changeProject({ ...add, head: current.head }), { status: 409, message: /no longer eligible/ });
  transport.intercept = undefined;
  const added = room(await author.changeProject({ ...add, head: current.head }));
  assert.equal(added.epoch, 3);
  const demoted = room(await author.changeProject({ id, head: added.head, action: 'demote', agent: reviewerGrant.agentId }));
  assert.equal(demoted.roster?.find(({ agent }) => agent === reviewerGrant.agentId)?.admin, false);
  await fixture.revoke();
  const revoked = room(await author.warm());
  assert.ok(revoked.roster?.some(({ agent }) => agent === testerGrant.agentId));
  assert.ok(!revoked.members.some(({ id }) => id === testerGrant.instanceId));
  await assert.rejects(author.inviteProject({ id, head: revoked.head, instance: testerGrant.instanceId }), { status: 503 });
  const removed = room(await author.changeProject({ id, head: revoked.head, action: 'remove', agent: testerGrant.agentId }));
  assert.equal(removed.epoch, 5);
  assert.ok(!removed.roster?.some(({ agent }) => agent === testerGrant.agentId));

  const unrelatedInput = { ...openingInput, alias: 'unrelated' };
  const reusableInput = { ...openingInput, alias: 'reusable' };
  let commit = false;
  let committed: RoomLog | undefined;
  transport.intercept = async (request, forward) => {
    if (request.operation !== 'membership') return forward();
    if (commit) {
      committed = request.payload.log;
      assert.equal((await forward()).status, 200);
    }
    return Response.json({}, { status: 503 });
  };
  await assert.rejects(author.createProject(unrelatedInput), { status: 503, message: /confirm project creation/ });
  commit = true;
  await assert.rejects(author.createProject(reusableInput), { status: 503, message: /confirm project creation/ });
  assert.ok(committed);
  transport.intercept = undefined;
  const committedRoom = await verifyMembership(root, committed);
  const selfInvite = await createRoomInvite(committedRoom, authorIndex, authorIndex, nowSeconds(), peers[authorIndex].privateSeed);
  author.reopen();
  const recovered = await author.acceptProject({ id: committedRoom.id, invite: selfInvite }, 'recovered');
  assert.equal(recovered.rooms.find(({ id }) => id === committedRoom.id)?.alias, 'recovered');
  author.reopen();
  await assert.rejects(author.createProject({ ...unrelatedInput, agents: [grants[0].agentId] }),
    { status: 400, message: /original identities/ });
  const reused = await author.acceptProject(otherInvite, reusableInput.alias);
  assert.equal(reused.rooms.find(({ id }) => id === other.project.id)?.alias, reusableInput.alias);

  const { rooms } = await fixture.roomPost(root.id, authorIndex, 'rooms', {}) as { rooms: { log: RoomLog; seq: number }[] };
  const listed = await Promise.all(rooms.map(async (entry) => [await membershipId(entry.log), entry] as const));
  let omitted = [id];
  transport.intercept = (request, forward) => request.operation === 'rooms'
    ? Promise.resolve(Response.json({ rooms: listed.filter(([id]) => !omitted.includes(id)).map(([, entry]) => entry) })) : forward();
  assert.deepEqual((await author.warm()).unavailableProjects, [id]);
  omitted = [other.project.id];
  assert.deepEqual((await author.inbox()).unavailableProjects, omitted);
  omitted.push(id);
  assert.deepEqual((await author.inbox()).unavailableProjects, [...omitted].sort());
  omitted = [];
  assert.deepEqual((await author.inbox()).unavailableProjects, []);
});

test('CLI preserves delivery behavior and scopes request IDs across original and project rooms', { timeout: 120_000 }, async (t) => {
  const location = await mkdtemp(join(tmpdir(), 'darkband-delivery-'));
  t.after(() => rm(location, { recursive: true, force: true }));
  const fixture = await hosted(t, false);
  const [author, reviewer] = await Promise.all([fixture.cliClient(0, location), fixture.cliClient(1, location)]);
  const { project } = await fixture.publishProject();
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
  await rejectsMalformedClaim(fixture, author, false);
});
