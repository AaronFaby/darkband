import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { certificateMetadata, CLOCK_SKEW, signAdmin, signInstance, signRevocations } from "../src/crypto/identity.ts";
import { generateSigningKeyPair, sign } from "../src/crypto/mldsa.ts";
import { parseEnvelopes } from "../src/crypto/pairwise-wire.ts";
import { Receiver, sealRoom } from "../src/crypto/pairwise.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { generateKeyPair, XWING_SUITE } from "../src/crypto/xwing.ts";
import { adminRotationSerial, createDirectory, deliveryRoom, directoryAdmin, directoryCertificate, directoryDeadlines, directoryVersion,
  refreshDirectory, reviseDirectory, verifyDirectory } from "../src/directory.ts";
import { invite, signHostedRequest } from "../src/enrollment.ts";
import { authenticate, decode, encode, issue, prove, readRoomManifest } from "../src/local.ts";
import { post, start } from "./fixtures/hosted-relay.mjs";

const now = () => Math.floor(Date.now() / 1000);
const id = () => encode(crypto.getRandomValues(new Uint8Array(16)));
const day = 86400;
const wireLimit = 2 * 1024 * 1024;
const directoryBody = (directory) => JSON.parse(Buffer.from(directory.body, "base64url").toString("utf8"));

test("workerd delivers to 31 recipients and reopens an 80-certificate directory", { timeout: 360000 }, async (t) => {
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
  let directory = await createDirectory(manifest, authority, issuedAt);
  async function publish(version) {
    assert.deepEqual(await post(origin, "/v1/hosted/publish", { directory }), [200, { ok: true, version }]);
  }
  await publish(1);

  async function addMembers(members, version) {
    for (const joining of members) {
      assert.deepEqual(await enroll(joining, adminCert), [200, { status: "pending" }]);
      directory = await reviseDirectory(directory, authority, "enroll", undefined, now(), joining.proof);
    }
    await publish(version);
  }

  const named = Array.from({ length: 12 }, (_, i) => member(id(), `agent-${i}`));
  await addMembers(named, 13);
  assert.deepEqual(await enroll(member(id(), "extra-agent"), adminCert), [409, { error: "directory_agent_limit" }]);
  const agents = [...initial, ...named];
  const siblings = agents.map(({ grant }) => member(grant.agentId));
  await addMembers(siblings, 29);
  assert.deepEqual(await enroll(member(agents.at(-1).grant.agentId), adminCert), [409, { error: "directory_instance_limit" }]);

  const fullRoster = directory;
  const room = await verifyDirectory(directory, pin, now());
  assert.equal(room.peers.length, 32);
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
  const msgId = id();
  assert.deepEqual(await call(sender, "claim", { id: msgId, sessions: [] }), [200, {
    records: prepared.map(({ recipient, record }) => ({ instance: recipient.grant.instanceId, record: encode(record) })),
  }]);
  const message = "x".repeat(125 * 1024);
  const sentAt = now();
  const sealed = await sealRoom(room.trust, prepared.map(({ pair }) => pair), sender.key.privateSeed, message, sentAt, sentAt + 600, decode(msgId));
  // Envelope JSON whitespace reaches adjacent sizes without changing the signed header or padded ciphertext.
  const wire = sealed.padEnd(262144);
  const overflow = wire + " ";
  assert.equal(Buffer.byteLength(wire), 262144);
  assert.equal(Buffer.byteLength(overflow), 262145);
  const entries = parseEnvelopes(wire);
  assert.equal(entries.length, 31);
  assert.ok(entries.every(({ hasSetup, n }) => hasSetup && n === 0));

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

  const wake = once(socket, "message", { signal: AbortSignal.timeout(10000) });
  assert.deepEqual(await call(sender, "send", { wire }), [200, {
    seq: 1, msg_id: msgId, recipients: recipients.map(({ grant }) => ({ instance: grant.instanceId, status: "queued" })),
  }]);
  assert.equal((await wake)[0].data, "wake");
  socket.close();
  for (const [i, { recipient, pair, prekey }] of prepared.entries()) {
    const pull = await call(recipient, "pull", { after: 0 });
    assert.deepEqual(pull, [200, { seq: 1, wire }]);
    const delivered = pull[1].wire;
    const verified = await deliveryRoom(directory, room, delivered, now(), i + 1);
    assert.equal(await new Receiver(verified.trust, pair, prekey.secretKey).open(delivered, now()), message);
    assert.deepEqual(await call(recipient, "ack", { seq: 1 }), [200, { ok: true }]);
  }
  const statusQuery = { id: msgId, digest: createHash("sha256").update(wire).digest("base64url") };
  const [status, result] = await call(sender, "status", statusQuery);
  assert.equal(status, 200);
  assert.deepEqual(result.recipients, recipients.map(({ grant }) => ({ instance_id: grant.instanceId, status: "acknowledged" })));

  // Publish all 48 renewal revisions in one snapshot to exercise the large request without replaying intermediate revisions.
  const body = directoryBody(directory);
  const serials = [adminCert, body.signer, ...body.certificates.flat()].map((record) =>
    Buffer.from(certificateMetadata(decode(record)).serial).toString("hex"));
  let serial = BigInt(`0x${serials.sort().at(-1)}`);
  const { agentId, instanceId, chain } = room.peers[0];
  const validFrom = directoryDeadlines(directory).issuedAt - CLOCK_SKEW;
  const certificateExpiry = validFrom + 30 * day;
  for (let i = 0; i < 48; i++) {
    const certificate = await signInstance(chain.admin, admin.privateSeed, {
      serial: Buffer.from((++serial).toString(16).padStart(32, "0"), "hex"),
      validFrom, expiresAt: certificateExpiry, publicKey: sender.key.publicKey, agentId, instanceId, kind: "agent", coHosted: false,
    });
    body.certificates[0].push(encode(certificate));
  }
  const renewedAt = now();
  body.version = 77;
  body.list = encode(await signRevocations(decode(body.signer), revoker.privateSeed, {
    sequence: body.version, issuedAt: renewedAt, nextUpdate: renewedAt + day, deniedInstanceIds: [], revokedSerials: [],
  }));
  const bytes = Buffer.from(JSON.stringify(body));
  directory = { ...directory, body: encode(bytes), signature: encode(sign("asm/v1/directory", bytes, admin.privateSeed)) };
  assert.equal(body.certificates.flat().length, 80);
  assert.ok(Buffer.byteLength(JSON.stringify({ directory })) > 1024 * 1024);
  await publish(77);
  await server.stop();
  server = await start(profile, pin, new URL(origin).port, monitor);
  assert.deepEqual(await post(origin, "/v1/hosted/monitor", {}, { authorization: `Bearer ${monitor}` }), [200, { directory }]);
  assert.deepEqual(await call(recipients.at(-1), "pull", { after: 0 }), [200, {}]);
  assert.deepEqual(await call(sender, "status", statusQuery), [200, result]);

  await t.test("all 32 instances renew beyond the legacy cap and fit the publication and renewal limits", async () => {
    const firstIssue = directoryDeadlines(fullRoster).issuedAt;
    let current = fullRoster;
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
      assert.ok(Buffer.byteLength(JSON.stringify({ directory: next })) <= wireLimit);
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
    allRevoked.revokedAgents = agents.map(({ grant }) => grant.agentId);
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
    assert.ok(Buffer.byteLength(publication) <= wireLimit);
    assert.ok(Buffer.byteLength(document) <= wireLimit);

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
        assert.ok(Buffer.byteLength(JSON.stringify({ directory: current })) <= wireLimit);
      }
      current = await reviseDirectory(current, signing, "renew-due", undefined, at);
      const wire = JSON.stringify({ instance_id: sender.grant.instanceId, certificate: directoryCertificate(current, 0), directory: current }) + "\n";
      assert.ok(Buffer.byteLength(wire) <= wireLimit);
    }
    const continued = await verifyDirectory(current, pin, directoryDeadlines(current).issuedAt, pinned);
    assert.equal(continued.peers.length, 32);
    assert.equal(current.manifest.body, fullRoster.manifest.body);
  });
});
