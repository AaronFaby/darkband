import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { certificateMetadata, CLOCK_SKEW, signAdmin, signInstance, signRevocations } from "../src/crypto/identity.ts";
import { generateSigningKeyPair, sign } from "../src/crypto/mldsa.ts";
import { parseEnvelopes } from "../src/crypto/pairwise-wire.ts";
import { Receiver, sealSessions } from "../src/crypto/pairwise.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { generateKeyPair, XWING_SUITE } from "../src/crypto/xwing.ts";
import { adminRotationSerial, createDirectory, deliveryRoom, directoryAdmin, directoryCertificate, directoryDeadlines, directoryInstanceCount, directoryMembers, directoryVersion, DIRECTORY_WIRE_LIMIT,
  refreshDirectory, reviseDirectory, verifyDirectory } from "../src/directory.ts";
import { invite, signHostedRequest } from "../src/enrollment.ts";
import { authenticate, decode, encode, issue, prove, readRoomManifest } from "../src/local.ts";
import { makeControl } from "../src/session-control.ts";
import { post, start } from "./fixtures/hosted-relay.mjs";

const now = () => Math.floor(Date.now() / 1000);
const id = () => encode(crypto.getRandomValues(new Uint8Array(16)));
const day = 86400;
const wireLimit = 512 * 1024;
const legacyDirectoryLimit = 2 * 1024 * 1024;
const benchmark = process.env.DARKBAND_CAPACITY_BENCHMARK === "1";
const directoryBody = (directory) => JSON.parse(Buffer.from(directory.body, "base64url").toString("utf8"));

test("workerd delivers cold and warm to 127 recipients and reopens a directory over 2 MiB", { timeout: 360000 }, async (t) => {
  const elapsedMs = {};
  let started = performance.now();
  function elapsed(stage) {
    const ended = performance.now();
    elapsedMs[stage] = Math.round(ended - started);
    started = ended;
  }
  const [master, admin, revoker] = Array.from({ length: 3 }, () => generateSigningKeyPair());
  const pin = createHash("sha256").update(master.publicKey).digest("hex");
  const monitor = "a5".repeat(32);
  const profile = await mkdtemp(join(tmpdir(), "darkband-hosted-capacity-"));
  let server;
  let socket;
  t.after(async () => {
    socket?.close();
    await server?.stop();
    await rm(profile, { recursive: true, force: true });
  });
  server = await start(profile, pin, "0", monitor);
  const { origin } = server;
  const issuedAt = now() - 60;
  const expiresAt = issuedAt + 2400;
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };

  function member(agentId = id(), name) {
    const key = generateSigningKeyPair();
    const grant = {
      master: encode(master.publicKey), relay: origin, agentId, instanceId: id(), nonce: id(), expiresAt,
      ...(name === undefined ? {} : { name }),
    };
    return { grant, key, proof: prove(grant, key.privateSeed, issuedAt) };
  }

  async function enroll({ grant, key, proof }, adminCert) {
    const body = JSON.stringify({ invite: invite(grant, adminCert ? admin.privateSeed : master.privateSeed, adminCert), proof });
    return post(origin, "/v1/hosted/enroll", { body, auth: await signHostedRequest("enroll", body, key.privateSeed, now()) });
  }

  const initial = Array.from({ length: 4 }, () => member());
  for (const joining of initial) assert.deepEqual(await enroll(joining), [200, { status: "pending" }]);
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed,
    initial.map(({ grant }) => grant), initial.map(({ proof }) => proof), issuedAt);
  const adminCert = readRoomManifest(manifest).data.admin;
  const adminRecord = decode(adminCert);
  let directory = await createDirectory(manifest, authority, issuedAt);
  async function publish(version) {
    assert.deepEqual(await post(origin, "/v1/hosted/publish", { directory }), [200, { ok: true, version }]);
  }
  await publish(1);

  let version = 1;
  async function addMembers(members) {
    for (const joining of members) {
      assert.deepEqual(await enroll(joining, adminCert), [200, { status: "pending" }]);
    }
    // Publish one signed snapshot for the batch so setup only verifies published directories.
    const body = directoryBody(directory);
    const enrolledAt = now();
    const validFrom = Math.max(enrolledAt - CLOCK_SKEW, certificateMetadata(adminRecord).validFrom);
    body.enrollments ??= [];
    for (const { grant, key, proof } of members) {
      const certificate = await signInstance(adminRecord, admin.privateSeed, {
        serial: decode(id()), validFrom, expiresAt: validFrom + 30 * day, publicKey: key.publicKey,
        agentId: decode(grant.agentId), instanceId: decode(grant.instanceId), kind: "agent", coHosted: false,
      });
      body.certificates.push([encode(certificate)]);
      body.enrollments.push({ proof, enrolledAt });
    }
    version += members.length;
    body.version = version;
    if (body.certificates.length > 80) body.checkpoint = body.certificates.map(() => []);
    body.list = encode(await signRevocations(decode(body.signer), revoker.privateSeed, {
      sequence: version, issuedAt: enrolledAt, nextUpdate: enrolledAt + day, deniedInstanceIds: [], revokedSerials: [],
    }));
    const bytes = Buffer.from(JSON.stringify(body));
    directory = { ...directory, body: encode(bytes), signature: encode(sign("asm/v1/directory", bytes, admin.privateSeed)) };
  }

  const named = Array.from({ length: 60 }, (_, i) => member(id(), `agent-${i}`));
  await addMembers(named.slice(0, 28));
  await publish(version);
  const renewalRoster = directory;
  await addMembers(named.slice(28));
  await publish(version);
  assert.deepEqual(await enroll(member(id(), "extra-agent"), adminCert), [409, { error: "directory_agent_limit" }]);
  const agents = [...initial, ...named];
  const siblings = agents.map(({ grant }) => member(grant.agentId));
  await addMembers(siblings);
  assert.equal(directoryBody(directory).checkpoint.length, 128);
  const directoryBytes = Buffer.byteLength(JSON.stringify({ directory }));
  assert.ok(directoryBytes > legacyDirectoryLimit && directoryBytes <= DIRECTORY_WIRE_LIMIT);
  elapsed("enrollAndBuildDirectory");
  await publish(version);
  elapsed("publishFullDirectory");
  assert.deepEqual(await enroll(member(agents.at(-1).grant.agentId), adminCert), [409, { error: "directory_instance_limit" }]);
  const room = await verifyDirectory(directory, pin, now());
  assert.equal(room.peers.length, 128);
  assert.equal(new Set(room.peers.map(({ agentId }) => encode(agentId))).size, 64);
  elapsed("verifyRosterAndInstanceLimit");
  const [sender, ...recipients] = [...agents, ...siblings];
  async function call({ grant, key }, action, input) {
    const path = `/v1/${room.id}/${action}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, grant.instanceId, key.privateSeed, now());
    return post(origin, path, { auth, body });
  }

  const prepared = [];
  for (const [i, recipient] of recipients.entries()) {
    const prekey = generateKeyPair(XWING_SUITE);
    const record = await signPrekey(prekey.publicKey, "one-time", issuedAt, expiresAt, recipient.key.privateSeed);
    assert.deepEqual(await call(recipient, "publish", { manifest, records: [encode(record)] }), [200, { ok: true, available: 1 }]);
    const pair = { room: decode(room.id), epoch: 1, strict: true, sender: room.peers[0], recipient: room.peers[i + 1], prekey: record };
    prepared.push({ recipient, pair, prekey, record });
  }
  elapsed("publishPrekeys");
  const msgId = id();
  assert.deepEqual(await call(sender, "claim", { id: msgId, sessions: [] }), [200, {
    records: prepared.map(({ recipient, record }) => ({ instance: recipient.grant.instanceId, record: encode(record) })),
  }]);
  elapsed("coldClaim");
  const message = "x".repeat(126 * 1024 - 100);
  const sentAt = now();
  const cold = await sealSessions(room.trust, prepared.map(({ pair }) => ({ pair, acknowledged: false })),
    sender.key.privateSeed, message, sentAt, sentAt + 600, decode(msgId));
  // Envelope JSON whitespace reaches adjacent sizes without changing the signed header or padded ciphertext.
  const wire = cold.wire.padEnd(wireLimit);
  const overflow = wire + " ";
  assert.equal(Buffer.byteLength(wire), wireLimit);
  assert.equal(Buffer.byteLength(overflow), wireLimit + 1);
  const entries = parseEnvelopes(wire);
  assert.equal(entries.length, 127);
  assert.ok(entries.every(({ hasSetup, n }) => hasSetup && n === 0));
  elapsed("coldSeal");

  const listening = recipients.at(-1);
  const path = `/v1/${room.id}/events`;
  const auth = await authenticate(path, "", listening.grant.instanceId, listening.key.privateSeed, now());
  socket = new WebSocket(origin.replace(/^http/, "ws") + path, ["darkband.v1", encode(Buffer.from(JSON.stringify(auth)))]);
  const notifications = [];
  socket.addEventListener("message", ({ data }) => notifications.push(data));
  await once(socket, "open", { signal: AbortSignal.timeout(10000) });
  const overLimitQuery = { id: msgId, digest: createHash("sha256").update(overflow).digest("base64url") };
  assert.deepEqual(await call(sender, "send", { wire: overflow }), [413, { error: "wire_too_large" }]);
  assert.deepEqual(await call(sender, "status", overLimitQuery), [404, { error: "unknown_message" }]);
  assert.deepEqual(await call(listening, "pull", { after: 0 }), [200, {}]);
  const pong = once(socket, "message", { signal: AbortSignal.timeout(10000) });
  socket.send("ping");
  assert.equal((await pong)[0].data, "pong");
  assert.deepEqual(notifications, ["pong"]);

  elapsed("oversizedWireAndNoWake");

  const wake = once(socket, "message", { signal: AbortSignal.timeout(10000) });
  const queued = recipients.map(({ grant }) => ({ instance: grant.instanceId, status: "queued" }));
  assert.deepEqual(await call(sender, "send", { wire }), [200, { seq: 1, msg_id: msgId, recipients: queued }]);
  assert.equal((await wake)[0].data, "wake");
  socket.close();
  elapsed("coldSendAndWake");

  async function receive(target, i, seq, expectedWire, expectedMessage) {
    const { recipient, pair, prekey } = target;
    const [status, { seq: pulled, wire: delivered }] = await call(recipient, "pull", { after: seq - 1 });
    assert.equal(status, 200);
    assert.equal(pulled, seq);
    assert.ok(delivered === expectedWire, `Expected complete wire for recipient ${i}`);
    const verified = await deliveryRoom(directory, room, delivered, now(), i + 1);
    const receiver = new Receiver(verified.trust,
      { ...pair, sender: verified.peers[0], recipient: verified.peers[i + 1] },
      target.receiveState ?? prekey.secretKey);
    assert.equal(await receiver.open(delivered, now()), expectedMessage);
    target.receiveState = receiver.snapshot();
  }

  async function receiveAll(deliver) {
    for (let first = 0; first < prepared.length; first += 8) {
      await Promise.all(prepared.slice(first, first + 8).map((target, i) => deliver(target, first + i)));
    }
  }

  await receiveAll(async (target, i) => {
    const { recipient } = target;
    await receive(target, i, 1, wire, message);
    const ackTime = now();
    target.ack = makeControl("ack", {
      room: room.id, sender: sender.grant.instanceId, recipient: recipient.grant.instanceId,
      session_id: target.receiveState.sessionId, iat: ackTime, exp: ackTime + 600,
    }, recipient.key.privateSeed);
    assert.deepEqual(await call(recipient, "session-ack", target.ack), [200, { ok: true }]);
    assert.deepEqual(await call(recipient, "ack", { seq: 1 }), [200, { ok: true }]);
  });
  elapsed("coldPullOpenAndAck");

  async function deliveryStatus(msgId, wire) {
    const query = { id: msgId, digest: createHash("sha256").update(wire).digest("base64url") };
    const [status, result] = await call(sender, "status", query);
    assert.equal(status, 200);
    assert.deepEqual(result.recipients, recipients.map(({ grant }) => ({
      instance_id: grant.instanceId, status: "acknowledged",
    })));
    return { query, result };
  }

  const coldStatus = await deliveryStatus(msgId, wire);
  const warmId = id();
  async function claimWarm(id, states) {
    const sessions = recipients.map(({ grant }, i) => ({
      instance: grant.instanceId, session_id: states[i].sessionId, next: states[i].next,
    }));
    assert.deepEqual(await call(sender, "claim", { id, sessions }), [200, {
      records: sessions.map(({ instance, session_id }, i) => ({ instance, session_id, ack: prepared[i].ack })),
    }]);
  }
  await claimWarm(warmId, cold.states);
  elapsed("warmClaimAndColdStatus");
  const warmMessage = "w" + message.slice(1);
  const warmAt = now();
  const warm = await sealSessions(room.trust, prepared.map(({ pair }, i) => ({
    pair, state: cold.states[i], acknowledged: true,
  })), sender.key.privateSeed, warmMessage, warmAt, warmAt + 600, decode(warmId));
  assert.ok(Buffer.byteLength(warm.wire) < Buffer.byteLength(cold.wire));
  const warmEntries = parseEnvelopes(warm.wire);
  assert.equal(warmEntries.length, 127);
  assert.ok(warmEntries.every(({ hasSetup, n }) => !hasSetup && n === 1));
  elapsed("warmSeal");
  assert.deepEqual(await call(sender, "send", { wire: warm.wire }), [200, { seq: 2, msg_id: warmId, recipients: queued }]);
  elapsed("warmSend");
  // Queue another message to include catch-up traffic in the concurrent receive phase.
  const catchupId = id();
  await claimWarm(catchupId, warm.states);
  const catchupAt = now();
  const catchupMessage = "Queued follow-up";
  const catchup = await sealSessions(room.trust, prepared.map(({ pair }, i) => ({
    pair, state: warm.states[i], acknowledged: true,
  })), sender.key.privateSeed, catchupMessage, catchupAt, catchupAt + 600, decode(catchupId));
  assert.deepEqual(await call(sender, "send", { wire: catchup.wire }),
    [200, { seq: 3, msg_id: catchupId, recipients: queued }]);
  elapsed("queueFollowup");
  await receiveAll(async (target, i) => {
    await receive(target, i, 2, warm.wire, warmMessage);
    assert.deepEqual(await call(target.recipient, "ack", { seq: 2 }), [200, { ok: true }]);
    await receive(target, i, 3, catchup.wire, catchupMessage);
    assert.deepEqual(await call(target.recipient, "ack", { seq: 3 }), [200, { ok: true }]);
  });
  const warmStatus = await deliveryStatus(warmId, warm.wire);
  const catchupStatus = await deliveryStatus(catchupId, catchup.wire);
  elapsed("warmAndFollowupPullOpenAndAck");

  await server.stop();
  elapsed("stopWorkerd");
  let storageStats;
  if (benchmark) {
    const storage = join(profile, "darkband-room-v1");
    const shard = (await readdir(storage)).find((file) => /^[0-9a-f]{64}\.sqlite$/.test(file));
    assert.ok(shard);
    using db = new DatabaseSync(join(storage, shard), { readOnly: true });
    const { messages, retainedWireBytes } = db.prepare(
      "SELECT COUNT(*) AS messages, COALESCE(SUM(length(CAST(wire AS BLOB))), 0) AS retainedWireBytes FROM messages",
    ).get();
    const { deliveries, acknowledgedDeliveries } = db.prepare(
      "SELECT COUNT(*) AS deliveries, SUM(acked) AS acknowledgedDeliveries FROM deliveries",
    ).get();
    const { sessions } = db.prepare("SELECT COUNT(*) AS sessions FROM sessions").get();
    const { page_count: pages } = db.prepare("PRAGMA page_count").get();
    const { page_size: pageBytes } = db.prepare("PRAGMA page_size").get();
    storageStats = { messages, retainedWireBytes, deliveries, acknowledgedDeliveries, sessions, databaseBytes: pages * pageBytes };
    assert.deepEqual({ messages, retainedWireBytes, deliveries, acknowledgedDeliveries, sessions }, {
      messages: 3, retainedWireBytes: 0, deliveries: recipients.length * 3,
      acknowledgedDeliveries: recipients.length * 3, sessions: recipients.length,
    });
    elapsed("inspectDatabase");
  }
  server = await start(profile, pin, new URL(origin).port, monitor);
  assert.deepEqual(await post(origin, "/v1/hosted/monitor", {}, { authorization: `Bearer ${monitor}` }), [200, { directory }]);
  assert.deepEqual(await call(recipients.at(-1), "pull", { after: 0 }), [200, {}]);
  assert.deepEqual(await call(sender, "status", coldStatus.query), [200, coldStatus.result]);
  assert.deepEqual(await call(sender, "status", warmStatus.query), [200, warmStatus.result]);
  assert.deepEqual(await call(sender, "status", catchupStatus.query), [200, catchupStatus.result]);
  elapsed("restartAndVerify");
  if (benchmark) {
    t.diagnostic(JSON.stringify({
      identities: 64, instances: 128, recipients: recipients.length, directoryBytes,
      payloadBytes: Buffer.byteLength(message), coldWireBytes: Buffer.byteLength(cold.wire),
      acceptedColdWireBytes: Buffer.byteLength(wire), warmWireBytes: Buffer.byteLength(warm.wire),
      followupWireBytes: Buffer.byteLength(catchup.wire),
      elapsedMs, storage: storageStats,
    }));
  }

  await t.test("revocation frees slots at capacity without recycling directory indexes", async () => {
    const sibling = member(sender.grant.agentId);
    const replacement = member(id(), "replacement");
    const approve = joining => reviseDirectory(directory, authority, "enroll", undefined, now(), joining.proof);
    await assert.rejects(approve(sibling), /instance roster is full/);
    directory = await reviseDirectory(directory, authority, "revoke", 127, now());
    await publish(++version);
    await assert.rejects(approve(replacement), /agent roster is full/);
    assert.deepEqual(await enroll(sibling, adminCert), [200, { status: "pending" }]);
    directory = await approve(sibling);
    await publish(++version);
    assert.equal(directoryInstanceCount(directory), 128);
    directory = await reviseDirectory(directory, authority, "revoke-agent", 63, now());
    await publish(++version);
    assert.deepEqual(await enroll(member(id(), "agent-59"), adminCert), [409, { error: "agent_name_conflict" }]);
    assert.deepEqual(await enroll(replacement, adminCert), [200, { status: "pending" }]);
    directory = await approve(replacement);
    await publish(++version);
    assert.equal(directoryInstanceCount(directory), 128);
    const roster = directoryMembers(directory);
    assert.equal(roster.length, 130);
    assert.equal(roster[127].grant.instanceId, siblings.at(-1).grant.instanceId);
    assert.equal(roster[129].grant.instanceId, replacement.grant.instanceId);
    const updated = await verifyDirectory(directory, pin, now(), renewalRoster);
    assert.deepEqual(updated.trust.revocations.deniedInstanceIds.map(encode).sort(),
      [agents[63], siblings[63]].map(({ grant }) => grant.instanceId).sort());
  });

  await t.test("32 instances renew beyond the legacy cap and fit the publication and renewal limits", { skip: benchmark }, async () => {
    const firstIssue = directoryDeadlines(renewalRoster).issuedAt;
    let current = renewalRoster;
    let pinned;
    for (let cycle = 1; cycle <= 13; cycle++) {
      const at = firstIssue + 26 * day * cycle;
      const next = await reviseDirectory(current, authority, "renew-due", undefined, at);
      assert.equal(directoryVersion(next), directoryVersion(current) + 32);
      const retained = directoryBody(next);
      assert.equal(retained.certificates.flat().length, Math.min(cycle + 1, 5) * 32);
      if (cycle === 2) {
        assert.ok(retained.checkpoint.every((entries) => entries.length === 0));
        pinned = next;
      }
      if (cycle > 4) assert.ok(retained.checkpoint.every((entries) => entries.length === cycle - 4));
      assert.ok(Buffer.byteLength(JSON.stringify({ directory: next })) <= legacyDirectoryLimit);
      current = next;
    }
    const { issuedAt: finalIssue, signer, admin: adminExpiry } = directoryDeadlines(current);
    assert.equal(signer, adminExpiry);
    const verified = await verifyDirectory(current, pin, finalIssue, pinned);
    assert.equal(verified.peers.length, 32);
    for (const { chain } of verified.peers) {
      assert.equal(certificateMetadata(chain.instance).expiresAt, adminExpiry);
    }
    const allRevoked = directoryBody(current);
    allRevoked.version++;
    allRevoked.revokedAgents = agents.slice(0, 32).map(({ grant }) => grant.agentId);
    allRevoked.list = encode(await signRevocations(decode(allRevoked.signer), revoker.privateSeed, {
      sequence: allRevoked.version, issuedAt: finalIssue, nextUpdate: finalIssue + day,
      deniedInstanceIds: verified.peers.map(({ instanceId }) => instanceId),
      revokedSerials: allRevoked.certificates.flat().map((record) => certificateMetadata(decode(record))),
    }));
    const serialized = Buffer.from(JSON.stringify({
      room: allRevoked.room, version: allRevoked.version, signer: allRevoked.signer, list: allRevoked.list,
      certificates: allRevoked.certificates, enrollments: allRevoked.enrollments,
      revokedAgents: allRevoked.revokedAgents, checkpoint: allRevoked.checkpoint,
    }));
    const revoked = { ...current, body: encode(serialized), signature: encode(sign("asm/v1/directory", serialized, admin.privateSeed)) };
    const delegated = await refreshDirectory(revoked, authority.revokerSeed, pin, finalIssue + 1);
    const publication = JSON.stringify({ directory: delegated });
    const document = JSON.stringify({ instance_id: sender.grant.instanceId, certificate: directoryCertificate(delegated, 0), directory: delegated }) + "\n";
    assert.ok(Buffer.byteLength(publication) <= legacyDirectoryLimit);
    assert.ok(Buffer.byteLength(document) <= legacyDirectoryLimit);

    let signing = authority;
    for (let cycle = 14; cycle <= 39; cycle++) {
      const at = firstIssue + 26 * day * cycle;
      if (at + 4 * day >= directoryDeadlines(current).admin) {
        const nextAdmin = generateSigningKeyPair();
        const publicKey = nextAdmin.publicKey;
        const serial = await adminRotationSerial(room.id, directoryAdmin(current), encode(publicKey));
        const activatedAt = Math.min(at, directoryDeadlines(current).admin - CLOCK_SKEW);
        signing = { ...authority, adminSeed: encode(nextAdmin.privateSeed), adminCert: encode(await signAdmin(master.privateSeed, {
          publicKey, serial, validFrom: activatedAt - CLOCK_SKEW, expiresAt: activatedAt + 365 * day,
        })) };
        current = await reviseDirectory(current, signing, "rotate-admin", undefined, activatedAt);
        assert.ok(Buffer.byteLength(JSON.stringify({ directory: current })) <= legacyDirectoryLimit);
      }
      current = await reviseDirectory(current, signing, "renew-due", undefined, at);
      const wire = JSON.stringify({ instance_id: sender.grant.instanceId, certificate: directoryCertificate(current, 0), directory: current }) + "\n";
      assert.ok(Buffer.byteLength(wire) <= legacyDirectoryLimit);
    }
    const continued = await verifyDirectory(current, pin, directoryDeadlines(current).issuedAt, pinned);
    assert.equal(continued.peers.length, 32);
    assert.equal(current.manifest.body, renewalRoster.manifest.body);
  });
});
