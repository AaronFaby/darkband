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
import { encode, issue, prove } from '../src/local.ts';
import { createRoom, verifyMembership } from '../src/membership.ts';
// @ts-expect-error Reuse the untyped hosted relay fixture.
import { post as hostedPost, start as startHosted } from './fixtures/hosted-relay.mjs';
// @ts-expect-error Reuse the untyped CLI integration fixture.
import { alias, fixture } from './fixtures/send.mjs';

type Delivery = { record: { msg_id: string; type: string; body: unknown; attachments?: unknown } | null; ack?: string };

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
    await assert.rejects(reopened('inbox', { ack: replayed.ack }), { status: 503 });
  } finally {
    lose.mock.restore();
  }
  assert.equal(staged(), undefined);
  assert.equal(cursor(), 1);

  const second = await send('send', { ...draft, requestId: 'next-browser-message' }) as { msg_id: string };
  const next = await reopened('inbox', { ack: replayed.ack }) as Delivery;
  assert.ok(next.ack);
  assert.equal(next.record?.msg_id, second.msg_id);
  assert.equal(cursor(), 1);
  assert.deepEqual(await reopened('inbox', { ack: replayed.ack }), next);
  assert.deepEqual(await reopened('inbox', { ack: next.ack }), { record: null });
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
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, now);
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const initial = await createDirectory(manifest, authority, now);
  for (const [index, grant] of grants.entries()) {
    const body = JSON.stringify({ invite: invite(grant, master.privateSeed), proof: proofs[index] });
    const auth = await signHostedRequest('enroll', body, peers[index].privateSeed, now);
    assert.deepEqual(await hostedPost(relay, '/v1/hosted/enroll', { auth, body }), [200, { status: 'pending' }]);
  }
  const publish = (value: typeof initial) => hostedPost(relay, '/v1/hosted/publish', { directory: value });
  assert.deepEqual(await publish(initial), [200, { ok: true, version: 1 }]);

  const enroll = async (index: number) => {
    const workspace = directory(join(path, String(index)), true, true);
    const db = openState(workspace);
    t.after(() => db.close());
    const enrollment: HostedEnrollment = {
      hosted: true, masterHash, alias, seed: encode(peers[index].privateSeed), proof: proofs[index],
      installed: directoryCertificate(initial, index),
    };
    storeMetadata(db, 'hosted:enrollment', enrollment);
    const root = await resolveHostedRoot(db, enrollment);
    pinRoom(db, root.room, root.manifest, alias, root.assertCurrent);
    return { db, root, action: createWebClient(db, enrollment) };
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
});
