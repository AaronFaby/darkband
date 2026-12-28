import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { generateSigningKeyPair } from "../src/crypto/mldsa.ts";
import { Receiver, sealRoom } from "../src/crypto/pairwise.ts";
import { parseEnvelopes } from "../src/crypto/pairwise-wire.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { generateKeyPair, XWING_SUITE } from "../src/crypto/xwing.ts";
import { createDirectory, reviseDirectory, verifyDirectory } from "../src/directory.ts";
import { invite, signHostedRequest } from "../src/enrollment.ts";
import { authenticate, decode, encode, issue, prove } from "../src/local.ts";
import { changeRoom, createRoom, MAX_MEMBERSHIP_ENTRIES, verifyMembership } from "../src/membership.ts";
import { post, start } from "./fixtures/hosted-relay.mjs";
import { recordedOpening, unwrapRecorded } from "./fixtures/recorded.mjs";

const now = () => Math.floor(Date.now() / 1000);
const randomId = () => encode(crypto.getRandomValues(new Uint8Array(16)));

test("hosted project rooms isolate delivery and enforce signed roster transitions", { timeout: 60000 }, async (t) => {
  const profile = await mkdtemp(join(tmpdir(), "darkband-projects-"));
  const [master, admin, revoker, ...peers] = Array.from({ length: 7 }, () => generateSigningKeyPair());
  const pin = createHash("sha256").update(master.publicKey).digest("hex");
  const server = await start(profile, pin);
  t.after(async () => {
    await server.stop();
    await rm(profile, { recursive: true, force: true });
  });
  const { origin } = server;
  const issued = now() - 30;
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay: origin, agentId: randomId(), instanceId: randomId(), nonce: randomId(), expiresAt: issued + 600,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, issued));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, issued);
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const directory = await createDirectory(manifest, authority, issued);
  const root = await verifyDirectory(directory, pin, now());
  for (const [i, grant] of grants.entries()) {
    const body = JSON.stringify({ invite: invite(grant, master.privateSeed), proof: proofs[i] });
    const auth = await signHostedRequest("enroll", body, peers[i].privateSeed, now());
    assert.deepEqual(await post(origin, "/v1/hosted/enroll", { body, auth }), [200, { status: "pending" }]);
  }
  assert.deepEqual(await post(origin, "/v1/hosted/publish", { directory }), [200, { ok: true, version: 1 }]);

  async function call(actor, operation, input, room = root) {
    const path = `/v1/${room.id}/${operation}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, grants[actor].instanceId, peers[actor].privateSeed, now());
    return post(origin, path, { body, auth });
  }
  const list = (actor) => call(actor, "rooms", {});
  const membership = (actor, log) => call(actor, "membership", { log });
  const change = (log, actor, action, target) => changeRoom(root, log, actor, action, target, peers[actor].privateSeed);
  const first = await createRoom(root, 0, [0, 1, 2], peers[0].privateSeed);
  const firstRoom = await verifyMembership(root, first);
  const denied = [401, { error: "invalid_auth" }];
  const changed = [409, { error: "membership_changed" }];
  assert.deepEqual(await membership(0, Array(MAX_MEMBERSHIP_ENTRIES).fill(first[0])), changed);
  assert.deepEqual(await membership(0, Array(MAX_MEMBERSHIP_ENTRIES + 1).fill(first[0])), [400, { error: "invalid_membership" }]);
  assert.deepEqual(await membership(1, first), [403, { error: "invalid_membership_signer" }]);
  assert.deepEqual(await membership(0, first), [200, { ok: true, id: firstRoom.id, epoch: 1 }]);
  assert.deepEqual(await list(3), [200, { rooms: [] }]);
  assert.deepEqual(await call(3, "pull", { after: 0 }, firstRoom), denied);
  const promoted = await change(first, 0, "promote", 1);
  assert.deepEqual(await membership(0, promoted), [200, { ok: true, id: firstRoom.id, epoch: 2 }]);
  const room = await verifyMembership(root, promoted);
  const privateLog = await createRoom(root, 0, [0, 3], peers[0].privateSeed);
  const privateRoom = await verifyMembership(root, privateLog);
  assert.deepEqual(await membership(0, privateLog), [200, { ok: true, id: privateRoom.id, epoch: 1 }]);
  assert.deepEqual(await list(1), [200, { rooms: [{ log: promoted, seq: 0 }] }]);
  assert.deepEqual(await list(3), [200, { rooms: [{ log: privateLog, seq: 0 }] }]);

  const retainedSecrets = new Map();
  t.after(() => {
    for (const secret of retainedSecrets.values()) secret.fill(0);
  });
  async function key(owner, keepSecret = false) {
    const pair = generateKeyPair(XWING_SUITE);
    const record = encode(await signPrekey(pair.publicKey, "one-time", issued, issued + 600, peers[owner].privateSeed));
    if (keepSecret) retainedSecrets.set(record, pair.secretKey);
    else pair.secretKey.fill(0);
    return record;
  }
  const keys = await Promise.all([0, 1, 1, 1, 2, 2, 3].map((owner) => key(owner, owner === 2)));
  const publish = (owner, records, room) => call(owner, "publish", { manifest, records }, room);
  assert.deepEqual(await publish(0, [keys[0]], room), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await publish(1, keys.slice(1, 4), room), [200, { ok: true, available: 3 }]);
  assert.deepEqual(await publish(2, keys.slice(4, 6), room), [200, { ok: true, available: 2 }]);
  assert.deepEqual(await publish(3, [keys[6]], privateRoom), [200, { ok: true, available: 1 }]);
  const draft = async (actor, project, messageId = randomId(), planned = false) => {
    const { epoch } = project.membership;
    const exp = now() + 120;
    const [status, reply] = await call(actor, "claim", {
      id: messageId, epoch, ...(planned && { exp, sessions: [], reconcile: true }),
    }, project);
    assert.equal(status, 200, JSON.stringify(reply));
    const records = reply.records ?? [{ instance: grants[3].instanceId, record: reply.record }];
    const pairs = records.map(({ instance, record }) => ({
      room: decode(project.id), epoch, strict: true, sender: root.peers[actor],
      recipient: root.peers[grants.findIndex(({ instanceId }) => instance === instanceId)], prekey: decode(record),
    }));
    const wire = await sealRoom(project.trust, pairs, peers[actor].privateSeed, `project at epoch ${epoch}`, now(), exp, decode(messageId));
    return { wire, msg_id: messageId, records, pairs };
  };
  const fromRemoved = await draft(2, room);
  const retained = await draft(0, room);
  const stale = await draft(0, room, randomId(), true);
  const staleDigest = createHash("sha256").update(stale.wire).digest("base64url");
  assert.deepEqual(await call(0, "send", { id: stale.msg_id, digest: staleDigest }, room), [200, {}]);
  assert.deepEqual(await call(2, "send", { wire: fromRemoved.wire }, room), [200, { seq: 1, msg_id: fromRemoved.msg_id }]);
  const receipt = [200, { seq: 2, msg_id: retained.msg_id }];
  assert.deepEqual(await call(0, "send", { wire: retained.wire }, room), receipt);
  const isolated = await draft(0, privateRoom, retained.msg_id);
  assert.deepEqual(await call(0, "send", { wire: isolated.wire }, privateRoom), [200, { seq: 1, msg_id: retained.msg_id }]);
  assert.deepEqual(await list(1), [200, { rooms: [{ log: promoted, seq: 2 }] }]);
  assert.deepEqual(await list(2), [200, { rooms: [{ log: promoted, seq: 2 }] }]);
  assert.deepEqual(await list(3), [200, { rooms: [{ log: privateLog, seq: 1 }] }]);
  assert.deepEqual(await call(1, "pull", { after: 1 }, room), [200, { seq: 2, wire: retained.wire }]);
  assert.deepEqual(await call(1, "ack", { seq: 2 }, room), [200, { ok: true }]);
  const removedInstance = grants[2].instanceId;
  const removedPair = retained.pairs.find(({ recipient }) => encode(recipient.instanceId) === removedInstance);
  const removedPrekey = retainedSecrets.get(encode(removedPair.prekey));
  const removedReceiver = new Receiver(room.trust, removedPair, removedPrekey);
  assert.equal(await removedReceiver.open(retained.wire, now()), "project at epoch 2");
  const priorRatchet = removedReceiver.snapshot();

  const removals = await Promise.all([0, 1].map((actor) => change(promoted, actor, "remove", 2)));
  const attempts = await Promise.all(removals.map((log, actor) => membership(actor, log)));
  const winner = attempts.findIndex(([status]) => status === 200);
  assert.ok(winner >= 0);
  assert.deepEqual(attempts[winner], [200, { ok: true, id: room.id, epoch: 3 }]);
  assert.deepEqual(attempts[1 - winner], changed);
  const removed = removals[winner];
  const current = await verifyMembership(root, removed);
  assert.deepEqual(await list(2), [200, { rooms: [] }]);
  assert.deepEqual(await call(2, "pull", { after: 0 }, current), denied);
  assert.deepEqual(await call(1, "pull", { after: 0 }, current), [200, { seq: 1, wire: fromRemoved.wire }]);
  assert.deepEqual(await call(0, "claim", { id: stale.msg_id, epoch: 2 }, current), changed);
  assert.deepEqual(await call(0, "send", { wire: stale.wire }, current), changed);
  assert.deepEqual(await call(0, "send", { wire: retained.wire }, current), receipt);
  const digest = createHash("sha256").update(retained.wire).digest("base64url");
  const [status, delivery] = await call(0, "status", { id: retained.msg_id, digest }, current);
  assert.equal(status, 200);
  assert.deepEqual(delivery.recipients, [
    { instance_id: grants[1].instanceId, status: "acknowledged" },
    { instance_id: grants[2].instanceId, status: "queued" },
  ]);
  async function storedWire(seq) {
    const storage = join(profile, "darkband-room-v1");
    for (const file of await readdir(storage)) {
      if (!/^[0-9a-f]{64}\.sqlite$/.test(file)) continue;
      const db = new DatabaseSync(join(storage, file), { readOnly: true });
      try {
        if (db.prepare("SELECT room FROM project_state").get()?.room === room.id) {
          return db.prepare("SELECT wire FROM messages WHERE seq = ?").get(seq)?.wire;
        }
      } finally {
        db.close();
      }
    }
  }
  assert.equal(await storedWire(2), null, "The removed member was the last pending delivery");
  assert.deepEqual(await call(0, "claim", { id: randomId(), epoch: 3 }, current), [409, { error: "pending" }]);
  const freshKey = await key(1, true);
  assert.deepEqual(await publish(1, [freshKey], current), [200, { ok: true, available: 1 }]);
  const recovered = await draft(0, current, stale.msg_id, true);
  assert.ok(stale.records.every(({ record }) => record !== freshKey));
  assert.deepEqual(recovered.records, [{ instance: grants[1].instanceId, record: freshKey }]);
  const recoveredReceipt = [200, { seq: 3, msg_id: stale.msg_id, recipients: [{ instance: grants[1].instanceId, status: "queued" }] }];
  assert.deepEqual(await call(0, "send", { wire: recovered.wire }, current), recoveredReceipt);
  assert.deepEqual(await call(0, "send", { wire: recovered.wire }, current), recoveredReceipt);
  assert.deepEqual(await call(0, "send", { wire: retained.wire }, current), receipt);
  const laterDelivery = await call(1, "pull", { after: 2 }, current);
  assert.deepEqual(laterDelivery, [200, { seq: 3, wire: recovered.wire }]);
  const { wire: laterWire } = laterDelivery[1];
  const wraps = parseEnvelopes(laterWire);
  assert.equal(wraps.length, 1);
  const [survivingWrap] = wraps;
  assert.ok(survivingWrap.hasSetup);
  assert.deepEqual([survivingWrap.epoch, survivingWrap.n, encode(survivingWrap.recipientInstance)], [3, 0, grants[1].instanceId]);
  const survivingPrekey = retainedSecrets.get(freshKey);
  const survivor = new Receiver(current.trust, recovered.pairs[0], survivingPrekey);
  assert.equal(await survivor.open(laterWire, now()), "project at epoch 3");
  await assert.rejects(removedReceiver.open(laterWire, now()), /Envelope does not match the pair/);
  const survivingOpening = recordedOpening(survivingWrap, survivingPrekey);
  const wrongOpening = recordedOpening(survivingWrap, removedPrekey);
  const priorChain = decode(priorRatchet.chainKey);
  try {
    const contentKey = await unwrapRecorded(survivingWrap, survivingOpening.chain);
    contentKey.fill(0);
    await assert.rejects(unwrapRecorded(survivingWrap, wrongOpening.chain), { name: "OperationError" });
    await assert.rejects(unwrapRecorded(survivingWrap, priorChain), { name: "OperationError" });
  } finally {
    survivingOpening.shared.fill(0);
    survivingOpening.chain.fill(0);
    wrongOpening.shared.fill(0);
    wrongOpening.chain.fill(0);
    priorChain.fill(0);
  }
  assert.deepEqual(await call(1, "ack", { seq: 3 }, current), [200, { ok: true }]);
  assert.deepEqual(await call(3, "pull", { after: 0 }, privateRoom), [200, { seq: 1, wire: isolated.wire }]);
  const readded = await change(removed, 0, "add", 2);
  assert.deepEqual(await membership(0, readded), [200, { ok: true, id: room.id, epoch: 4 }]);
  assert.deepEqual(await list(2), [200, { rooms: [{ log: readded, seq: 0 }] }]);
  assert.deepEqual(await call(2, "pull", { after: 0 }, current), [200, {}]);

  const joined = await verifyMembership(root, readded);
  for (const member of [1, 2]) {
    assert.deepEqual(await publish(member, [await key(member)], joined), [200, { ok: true, available: 1 }]);
  }
  const prior = await draft(0, joined);
  assert.deepEqual(await call(0, "send", { wire: prior.wire }, joined), [200, { seq: 4, msg_id: prior.msg_id }]);
  assert.deepEqual(await call(1, "pull", { after: 3 }, joined), [200, { seq: 4, wire: prior.wire }]);
  assert.deepEqual(await call(1, "ack", { seq: 4 }, joined), [200, { ok: true }]);
  assert.equal(await storedWire(4), prior.wire);
  const removal = await change(readded, 0, "remove", 2);
  const rejoin = await change(removal, 0, "add", 2);
  assert.deepEqual(await membership(0, removal), [200, { ok: true, id: room.id, epoch: 5 }]);
  assert.deepEqual(await membership(0, rejoin), [200, { ok: true, id: room.id, epoch: 6 }]);
  assert.deepEqual(await list(2), [200, { rooms: [{ log: rejoin, seq: 0 }] }]);
  assert.deepEqual(await call(2, "pull", { after: 0 }, joined), [200, {}]);
  assert.equal(await storedWire(4), null);

  for (let i = 2; i < 12; i++) {
    const log = await createRoom(root, 0, [0, 1], peers[0].privateSeed);
    const project = await verifyMembership(root, log);
    assert.deepEqual(await membership(0, log), [200, { ok: true, id: project.id, epoch: 1 }]);
  }
  assert.equal((await list(0))[1].rooms.length, 12);
  assert.deepEqual(await membership(0, await createRoom(root, 0, [0, 1], peers[0].privateSeed)),
    [409, { error: "project_directory_full" }]);

  const add = await change(privateLog, 0, "add", 2);
  const promote = await change(rejoin, 0, "promote", 2);
  const invalidMember = [403, { error: "invalid_member" }];
  const revoked = await reviseDirectory(directory, authority, "revoke", 2, now());
  assert.deepEqual(await post(origin, "/v1/hosted/publish", { directory: revoked }), [200, { ok: true, version: 2 }]);
  assert.deepEqual(await membership(0, add), invalidMember);
  assert.deepEqual(await membership(0, promote), invalidMember);
});
