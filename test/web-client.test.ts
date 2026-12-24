import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import type { HostedEnrollment } from '../cli/hosted-agent.ts';
import { fingerprint, nowSeconds, pinRoom, randomId } from '../cli/provision.ts';
import { discoverHostedRooms, listedProject, pinHostedProject, post, refill, resolveHostedRoot } from '../cli/relay.ts';
import { directory, openState, storeMetadata } from '../cli/state.ts';
import { createWebClient, WebClientError } from '../cli/web-client.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { createDirectory, directoryCertificate, reviseDirectory } from '../src/directory.ts';
import { invite, signHostedRequest } from '../src/enrollment.ts';
import type { HistoryEntry } from '../src/history.ts';
import { encode, issue, prove, readRoomManifest, type Grant } from '../src/local.ts';
import { createRoom, verifyMembership } from '../src/membership.ts';
// @ts-expect-error Reuse the untyped hosted relay fixture.
import { post as hostedPost, start as startHosted } from './fixtures/hosted-relay.mjs';
// @ts-expect-error Reuse the untyped CLI integration fixture.
import { alias, cli, fixture, successful } from './fixtures/send.mjs';

type Delivery = {
  record: { msg_id: string; type: string; body: unknown; attachments?: unknown; sender_kind: string; sender_instance: string } | null;
  ack?: string;
};

test('local web presence is read-only and does not move the room cursor', async (t) => {
  const [author, reviewer] = await fixture(t);
  const client = createWebClient(reviewer.db, reviewer.context.enrollment);
  const cursor = () => reviewer.db.prepare('SELECT cursor FROM rooms WHERE alias = ?').get(alias)?.cursor;
  const before = cursor();
  await assert.rejects(client('presence', { alias, state: 'busy' }), WebClientError);
  await assert.rejects(client('presence', { alias: 'invalid alias' }), {
    constructor: WebClientError, message: 'Invalid request', status: 400,
  });
  assert.deepEqual(await client('presence', { alias }), { room_id: author.context.room.id, reports: [] });
  const context = { ...author.context, refreshedAt: nowSeconds() };
  assert.deepEqual(await post(context, 'presence', { state: 'available', epoch: 1 }), { ok: true });
  const result = await client('presence', { alias }) as { reports: { name: string; state: string }[] };
  assert.deepEqual(result.reports.map(({ name, state }) => [name, state]), [['author', 'available']]);
  assert.equal(cursor(), before);
});

test('web inbox replays staged records until confirmed and recovers a lost relay acknowledgment', { timeout: 90_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const send = createWebClient(author.db, author.context.enrollment);
  const receive = () => createWebClient(reviewer.db, reviewer.context.enrollment);
  const requestId = 'browser-message';
  const draft = {
    alias, requestId, type: 'application/json', text: '{"answer":42}',
    attachments: [{ name: 'data.bin', data: 'AP8' }],
  };
  const staged = () => reviewer.db.prepare('SELECT seq FROM pending_output').get()?.seq;
  const cursor = () => reviewer.db.prepare('SELECT cursor FROM rooms').get()?.cursor;
  const status = async () => await send('status', { alias, requestId }) as {
    recipients: { status: string }[]; expires_at: number;
  };
  const rooms = await send('rooms', {}) as { self: string; rooms: { alias: string; members: { name: string; id: string }[] }[] };
  assert.equal(rooms.self, author.context.enrollment.proof.grant.instanceId);
  assert.equal(rooms.rooms[0].alias, alias);
  assert.deepEqual(rooms.rooms[0].members.map(({ name }) => name), ['author', 'reviewer']);
  assert.equal(rooms.rooms[0].members[1].id, reviewer.context.enrollment.proof.grant.instanceId);
  await assert.rejects(send('send', { ...draft, attachments: [{ path: '/not-an-attachment' }] }), WebClientError);
  await assert.rejects(send('send', { ...draft, attachments: [{ name: '../data.bin', data: 'AP8' }] }), WebClientError);
  const beforeSend = nowSeconds();
  const acceptance = await send('send', { ...draft, ttl: 300 }) as { status: string; msg_id: string };
  assert.equal(acceptance.status, 'accepted');
  assert.deepEqual(await send('send', { ...draft, retry: true }), acceptance);
  await assert.rejects(send('send', { ...draft, text: '{"answer":0}', retry: true }), WebClientError);
  assert.ok((await status()).expires_at >= beforeSend + 300);

  const history = async (input = {}) => await receive()('history', input) as {
    entries: HistoryEntry[];
  };
  const sent = await send('history', {}) as { entries: { outgoing: boolean; attachments: unknown }[] };
  assert.equal(sent.entries.length, 1);
  assert.equal(sent.entries[0].outgoing, true);
  assert.deepEqual(sent.entries[0].attachments, draft.attachments);
  assert.deepEqual(await send('idle', { minutes: 5 }), { minutes: 5 });
  assert.equal((await send('rooms', {}) as { idleMinutes: number }).idleMinutes, 5);
  await assert.rejects(send('idle', { minutes: 0 }), WebClientError);
  await assert.rejects(send('history', { retention: 'never' }), WebClientError);
  const initial = receive();
  const first = await initial('inbox', {}) as Delivery;
  assert.ok(first.ack);
  assert.equal(first.record?.msg_id, acceptance.msg_id);
  assert.equal(first.record?.type, draft.type);
  assert.deepEqual(first.record?.body, { answer: 42 });
  assert.deepEqual(first.record?.attachments, draft.attachments);
  assert.equal(staged(), 1);
  assert.equal(cursor(), 0);
  assert.equal((await status()).recipients[0].status, 'pulled');

  assert.deepEqual((await history()).entries, []);
  const reopened = receive();
  const replayed = await reopened('inbox', { ack: first.ack }) as Delivery;
  assert.deepEqual(replayed.record, first.record);
  assert.ok(replayed.ack);
  assert.notEqual(replayed.ack, first.ack);
  assert.deepEqual(await reopened('inbox', { ack: first.ack }), replayed);
  assert.equal(cursor(), 0);

  const fetchRelay = globalThis.fetch;
  const lose = t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const response = await fetchRelay(url, init);
    if (!url.endsWith('/ack')) return response;
    assert.equal(response.status, 200);
    await response.body?.cancel();
    return Response.json({}, { status: 503 });
  });
  try {
    await assert.rejects(reopened('inbox', { ack: replayed.ack, unread: true }), { status: 503 });
  } finally {
    lose.mock.restore();
  }
  assert.equal(staged(), undefined);
  assert.equal(cursor(), 1);

  const { entries: [saved] } = await history();
  assert.deepEqual(saved.attachments, draft.attachments);
  assert.equal(saved.unread, true);
  const { room_id, joined, seq } = saved;
  await assert.rejects(history({ mark: { room_id, joined, seq, pinned: 'yes' } }), WebClientError);
  const wrongMembership = await history({ mark: { room_id, joined: joined + 1, seq, pinned: true } });
  assert.deepEqual(wrongMembership.entries, [saved]);
  await history({ mark: { room_id, joined, seq, pinned: true } });
  assert.equal((await history()).entries[0].pinned, true);
  await history({ mark: { room_id, joined, through: seq } });
  const { entries: [read] } = await history();
  assert.equal(read.unread, undefined);
  assert.equal(read.pinned, true);
  const second = await send('send', { ...draft, requestId: 'next-browser-message' }) as { msg_id: string };
  const next = await reopened('inbox', { ack: replayed.ack }) as Delivery;
  assert.ok(next.ack);
  assert.equal(next.record?.msg_id, second.msg_id);
  assert.equal(cursor(), 1);
  assert.deepEqual(await reopened('inbox', { ack: replayed.ack }), next);
  await reopened('history', { retention: 'off' });
  await reopened('history', { retention: '24h' });
  assert.deepEqual(await reopened('inbox', { ack: next.ack }), { record: null });
  assert.deepEqual((await history()).entries, []);
  assert.equal(staged(), undefined);
  assert.equal(cursor(), 2);
  assert.equal((await status()).recipients[0].status, 'acknowledged');
});

test('web uses verified hosted project pins and blocks replay of a revoked sender', { timeout: 120_000 }, async (t) => {
  const path = await mkdtemp(join(tmpdir(), 'darkband-web-hosted-'));
  const [master, admin, revoker, ...peers] = Array.from({ length: 6 }, generateSigningKeyPair);
  const masterHash = fingerprint(master.publicKey);
  let stop: (() => Promise<void>) | undefined;
  t.after(async () => {
    try { await stop?.(); }
    finally { await rm(path, { recursive: true, force: true }); }
  });
  const server = await startHosted(join(path, 'relay'), masterHash);
  stop = server.stop;
  const relay: string = server.origin;
  const now = nowSeconds();
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay, agentId: randomId(), instanceId: randomId(), nonce: randomId(), expiresAt: now + 3600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, now));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, now, 0, undefined, true);
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const initial = await createDirectory(manifest, authority, now);
  for (const [index, grant] of grants.entries()) {
    const body = JSON.stringify({ invite: invite(grant, master.privateSeed), proof: proofs[index] });
    const auth = await signHostedRequest('enroll', body, peers[index].privateSeed, now);
    assert.deepEqual(await hostedPost(relay, '/v1/hosted/enroll', { auth, body }), [200, { status: 'pending' }]);
  }
  const publish = (value: typeof initial) => hostedPost(relay, '/v1/hosted/publish', { directory: value });
  assert.deepEqual(await publish(initial), [200, { ok: true, version: 1 }]);

  const enroll = async (index: number, snapshot = initial) => {
    const workspace = directory(join(path, String(index)), true, true);
    const db = openState(workspace);
    t.after(() => db.close());
    const enrollment: HostedEnrollment = {
      hosted: true, masterHash, alias, seed: encode(peers[index].privateSeed), proof: proofs[index],
      installed: directoryCertificate(snapshot, index),
    };
    storeMetadata(db, 'hosted:enrollment', enrollment);
    const root = await resolveHostedRoot(db, enrollment);
    pinRoom(db, root.room, root.manifest, alias, root.assertCurrent);
    return { db, root, workspace, action: createWebClient(db, enrollment) };
  };
  const author = await enroll(0);
  const reviewer = await enroll(1);
  const log = await createRoom(author.root.room, 0, [0, 1], peers[0].privateSeed);
  const project = await verifyMembership(author.root.room, log);
  assert.deepEqual(await post(author.root, 'membership', { log }), { ok: true, id: project.id, epoch: 1 });
  const list = async () => (await reviewer.action('rooms', {}) as {
    rooms: { alias: string; members: { name: string; admin: boolean }[] }[];
  }).rooms;
  assert.deepEqual((await list()).map((room) => room.alias), [alias]);
  for (const peer of [author, reviewer]) {
    const verified = listedProject(await discoverHostedRooms(peer.root), project.id);
    const context = pinHostedProject(peer.db, peer.root, verified, 'project');
    if (peer === reviewer) await refill(peer.db, context);
  }
  const members = (await list()).find((room) => room.alias === 'project')?.members;
  assert.deepEqual(members?.map(({ name, admin }) => ({ name, admin })),
    [{ name: 'reviewer', admin: false }, { name: 'author', admin: true }]);
  const request = { alias: 'project', requestId: 'hosted-browser', type: 'text/plain', text: 'hello' };
  const projectReceipt = await author.action('send', request) as { status: string; msg_id: string };
  assert.equal(projectReceipt.status, 'accepted');
  const pending = await reviewer.action('inbox', {}) as Delivery;
  assert.equal(pending.record?.body, 'hello');
  assert.ok(pending.ack);

  await refill(reviewer.db, reviewer.root);
  const rootRequest = { ...request, alias, text: 'hello from the root room' };
  const rootReceipt = await author.action('send', rootRequest) as { status: string; msg_id: string };
  assert.equal(rootReceipt.status, 'accepted');
  assert.notEqual(rootReceipt.msg_id, projectReceipt.msg_id);
  for (const [draft, receipt] of [[request, projectReceipt], [rootRequest, rootReceipt]] as const) {
    assert.deepEqual(await author.action('send', { ...draft, retry: true }), receipt);
    const status = await author.action('status', { alias: draft.alias, requestId: draft.requestId }) as { msg_id: string };
    assert.equal(status.msg_id, receipt.msg_id);
  }

  const revoked = await reviseDirectory(initial, authority, 'revoke', 0, nowSeconds());
  assert.deepEqual(await publish(revoked), [200, { ok: true, version: 2 }]);
  assert.deepEqual(await reviewer.action('inbox', { ack: pending.ack }), { record: null });
  assert.equal(reviewer.db.prepare('SELECT seq FROM pending_output').get(), undefined);
  assert.deepEqual((await list()).find((room) => room.alias === 'project')?.members.map(({ name }) => name), ['reviewer']);

  const reviewerRevoked = await reviseDirectory(revoked, authority, 'revoke', 1, nowSeconds());
  assert.deepEqual(await publish(reviewerRevoked), [200, { ok: true, version: 3 }]);
  await assert.rejects(reviewer.action('rooms', {}), { status: 503 });
  await assert.rejects(reviewer.action('inbox', {}), { status: 503 });

  const humanKey = generateSigningKeyPair();
  const humanGrant: Grant = {
    ...grants[0], agentId: randomId(), instanceId: randomId(), nonce: randomId(), name: 'casey', kind: 'human',
  };
  const humanProof = prove(humanGrant, humanKey.privateSeed, nowSeconds());
  const humanInvite = invite(humanGrant, admin.privateSeed, readRoomManifest(manifest).data.admin);
  const body = JSON.stringify({ invite: humanInvite, proof: humanProof });
  const auth = await signHostedRequest('enroll', body, humanKey.privateSeed, nowSeconds());
  assert.deepEqual(await hostedPost(relay, '/v1/hosted/enroll', { auth, body }), [200, { status: 'pending' }]);
  const joined = await reviseDirectory(reviewerRevoked, authority, 'enroll', undefined, nowSeconds(), humanProof);
  assert.deepEqual(await publish(joined), [200, { ok: true, version: 4 }]);
  peers.push(humanKey);
  const humanIndex = proofs.push(humanProof) - 1;
  const agent = await enroll(2, joined);
  const human = await enroll(humanIndex, joined);
  const mixedLog = await createRoom(agent.root.room, agent.root.own, [agent.root.own, humanIndex], peers[2].privateSeed, false, true);
  const mixed = await verifyMembership(agent.root.room, mixedLog);
  assert.deepEqual(await post(agent.root, 'membership', { log: mixedLog }), { ok: true, id: mixed.id, epoch: 1 });
  for (const peer of [agent, human]) {
    const entry = listedProject(await discoverHostedRooms(peer.root), mixed.id);
    await refill(peer.db, pinHostedProject(peer.db, peer.root, entry, 'mixed'));
  }

  const roomList = await human.action('rooms', {}) as {
    self: string; relay: string; rooms: { alias: string; allowHumans: boolean; allowCoHosted: boolean;
      members: { name: string; kind: string; id: string }[] }[];
  };
  assert.equal(roomList.self, humanGrant.instanceId);
  assert.equal(roomList.relay, relay);
  const mixedRoom = roomList.rooms.find((room) => room.alias === 'mixed');
  assert.equal(mixedRoom?.allowHumans, true);
  assert.equal(mixedRoom.allowCoHosted, false);
  assert.deepEqual(mixedRoom.members.map(({ name, kind }) => ({ name, kind })), [
    { name: 'casey', kind: 'human' }, { name: 'tester', kind: 'agent' },
  ]);

  const cliBody = 'encrypted handoff from the CLI';
  const cliSend = JSON.parse(successful(await cli(agent.workspace, ['send', 'mixed', '--request-id', 'cli-to-web', '--json'], cliBody)));
  const fromAgent = await human.action('inbox', {}) as Delivery;
  assert.ok(fromAgent.ack);
  assert.equal(fromAgent.record?.msg_id, cliSend.msg_id);
  assert.equal(fromAgent.record?.sender_kind, 'agent');
  assert.equal(fromAgent.record?.sender_instance, grants[2].instanceId);
  assert.equal(fromAgent.record?.body, cliBody);

  const webBody = 'encrypted reply from the human inbox';
  const webSend = await human.action('send', { ...request, alias: 'mixed', requestId: 'web-to-cli', text: webBody }) as { msg_id: string };
  const fromHuman = JSON.parse(successful(await cli(agent.workspace, ['inbox'])));
  assert.equal(fromHuman.msg_id, webSend.msg_id);
  assert.equal(fromHuman.sender_kind, 'human');
  assert.equal(fromHuman.sender_instance, humanGrant.instanceId);
  assert.equal(fromHuman.body, webBody);
});
