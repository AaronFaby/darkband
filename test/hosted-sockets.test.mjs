import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { CLOCK_SKEW, signRevocations } from "../src/crypto/identity.ts";
import { generateSigningKeyPair, sign } from "../src/crypto/mldsa.ts";
import { envelopeSignatureInput, parseEnvelopes, utf8 } from "../src/crypto/pairwise-wire.ts";
import { Receiver, sealRoom } from "../src/crypto/pairwise.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { generateKeyPair, XWING_SUITE } from "../src/crypto/xwing.ts";
import { createDirectory, deliveryRoom, reviseDirectory, verifyDirectory } from "../src/directory.ts";
import { invite, signHostedRequest } from "../src/enrollment.ts";
import { authenticate, decode, encode, issue, prove, readRoomManifest } from "../src/local.ts";
import { makeControl } from "../src/session-control.ts";
import { post, start } from "./fixtures/hosted-relay.mjs";

const now = () => Math.floor(Date.now() / 1000);
const id = () => encode(crypto.getRandomValues(new Uint8Array(16)));
function awaitEvent(socket, type, timeout = 12000) {
  const error = new Error(`No WebSocket ${type} event`);
  return once(socket, type, { signal: AbortSignal.timeout(timeout) }).then(([event]) => event, () => { throw error; });
}

function changeWrap(wire, index, field, value, key) {
  const envelope = JSON.parse(wire);
  const header = JSON.parse(Buffer.from(envelope.h, "base64url").toString("utf8"));
  header.recipients[index][field] = value;
  const bytes = utf8.encode(JSON.stringify(header));
  envelope.h = encode(bytes);
  envelope.s = encode(sign("asm/v1/envelope", envelopeSignatureInput(bytes, decode(envelope.c)), key));
  return JSON.stringify(envelope);
}

test("hosted group commits one wire, tracks each ACK and wakes authenticated sockets", { timeout: 65000 }, async (t) => {
  const [master, admin, revoker] = Array.from({ length: 3 }, () => generateSigningKeyPair());
  const pin = createHash("sha256").update(master.publicKey).digest("hex");
  const monitor = "a5".repeat(32);
  const profile = await mkdtemp(join(tmpdir(), "darkband-hosted-socket-test-"));
  const sockets = [];
  let server;
  t.after(async () => {
    for (const socket of sockets) socket.close();
    await server?.stop();
    await rm(profile, { recursive: true, force: true });
  });
  server = await start(profile, pin, "0", monitor);
  const { origin } = server;
  const enrolledAt = now() - 60;
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const [author, reviewer, editor, observer, spare] = Array.from({ length: 5 }, () => {
    const key = generateSigningKeyPair();
    const grant = {
      master: encode(master.publicKey), relay: origin,
      agentId: id(), instanceId: id(), nonce: id(), expiresAt: enrolledAt + 1200,
    };
    return { key, grant, invite: invite(grant, master.privateSeed), proof: prove(grant, key.privateSeed, enrolledAt) };
  });
  const members = [author, reviewer, editor, observer];
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed,
    members.map(({ grant }) => grant), members.map(({ proof }) => proof), enrolledAt);
  const directory = await createDirectory(manifest, authority, enrolledAt);
  const room = await verifyDirectory(directory, pin, now());
  const hosted = (action, input, headers) => post(origin, `/v1/hosted/${action}`, input, headers);
  const monitorCall = (token, input = {}) => hosted("monitor", input, token ? { authorization: `Bearer ${token}` } : undefined);
  async function signedHosted(action, input, key) {
    const body = JSON.stringify(input);
    return hosted(action, { body, auth: await signHostedRequest(action, body, key.privateSeed, now()) });
  }
  async function call(member, action, input) {
    const path = `/v1/${room.id}/${action}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, member.grant.instanceId, member.key.privateSeed, now());
    return post(origin, path, { auth, body });
  }
  async function publish(directory, version) {
    assert.deepEqual(await hosted("publish", { directory }), [200, { ok: true, version }]);
  }
  const invites = members.map((member) => member.invite);
  const adminCert = readRoomManifest(manifest).data.admin;
  const enroll = ({ invite, proof, key }) => signedHosted("enroll", { invite, proof }, key);
  assert.deepEqual(await monitorCall(), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await monitorCall("9".repeat(64)), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await monitorCall(monitor), [404, { error: "unknown_room" }]);
  assert.deepEqual(await signedHosted("deny", { invites: [...invites.slice(0, 3), spare.invite], target: 3, adminCert }, admin),
    [200, { ok: true }]);
  assert.deepEqual(await enroll(spare), [403, { error: "enrollment_denied" }]);
  for (const member of members) assert.deepEqual(await enroll(member), [200, { status: "pending" }]);
  assert.deepEqual(await signedHosted("pending", { invites, adminCert }, admin), [200, { proofs: members.map(({ proof }) => proof) }]);
  await publish(directory, 1);
  assert.deepEqual(await monitorCall(monitor, { room: room.id }), [400, { error: "invalid_request" }]);
  assert.deepEqual(await monitorCall(monitor), [200, { directory }]);

  const path = `/v1/${room.id}/events`;
  const wsUrl = origin.replace(/^http/, "ws") + path;
  const protocols = async ({ grant, key }, signedPath = path, time = now()) => [
    "darkband.v1", encode(utf8.encode(JSON.stringify(await authenticate(signedPath, "", grant.instanceId, key.privateSeed, time)))),
  ];
  async function openSocket(protocolList) {
    const socket = new WebSocket(wsUrl, protocolList);
    sockets.push(socket);
    await awaitEvent(socket, "open");
    assert.equal(socket.protocol, "darkband.v1");
    return socket;
  }
  async function rejectSocket(protocolList) {
    const socket = new WebSocket(wsUrl, protocolList);
    sockets.push(socket);
    assert.equal((await awaitEvent(socket, "error")).type, "error");
  }
  assert.equal((await fetch(origin + path)).status, 426);
  await rejectSocket(["darkband.v1"]);
  await rejectSocket(await protocols(author, `/v1/${room.id}/pull`));
  await rejectSocket(await protocols(author, path, now() - CLOCK_SKEW - 1));

  const originalProtocols = await protocols(reviewer);
  const reviewSocket = await openSocket(originalProtocols);
  await rejectSocket(originalProtocols);
  const editSocket = await openSocket(await protocols(editor));
  const observeSocket = await openSocket(await protocols(observer));
  const authorSocket = await openSocket(await protocols(author));
  const unexpected = [];
  authorSocket.addEventListener("message", ({ data }) => unexpected.push(data));
  const pong = awaitEvent(reviewSocket, "message");
  reviewSocket.send("ping");
  assert.equal((await pong).data, "pong");

  const recipients = [reviewer, editor, observer];
  const keys = await Promise.all(recipients.map(async ({ key }) => {
    const prekey = generateKeyPair(XWING_SUITE);
    return { prekey, record: await signPrekey(prekey.publicKey, "one-time", enrolledAt, enrolledAt + 1200, key.privateSeed) };
  }));
  const publishKey = (index) => call(recipients[index], "publish", { manifest, records: [encode(keys[index].record)] });
  assert.deepEqual(await publishKey(0), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await call(author, "claim", { id: id() }), [409, { error: "pending" }]);
  await Promise.all([1, 2].map(async (index) => assert.deepEqual(await publishKey(index), [200, { ok: true, available: 1 }])));
  const msgId = id();
  const claim = [200, { records: recipients.map(({ grant }, i) => ({ instance: grant.instanceId, record: encode(keys[i].record) })) }];
  assert.deepEqual(await call(author, "claim", { id: msgId }), claim);
  assert.deepEqual(await call(author, "claim", { id: msgId }), claim);
  const pairs = keys.map(({ record }, i) => ({
    room: decode(room.id), epoch: 1, strict: true, sender: room.peers[0], recipient: room.peers[i + 1], prekey: record,
  }));
  const message = "one encrypted body for three recipients";
  const seal = (pairs) => sealRoom(room.trust, pairs, author.key.privateSeed, message, now(), now() + 600, decode(msgId));
  assert.deepEqual(await call(author, "send", { wire: await seal(pairs.slice(0, 2)) }), [409, { error: "recipients_changed" }]);
  const wire = await seal(pairs);
  assert.deepEqual(await call(author, "send", { wire: changeWrap(wire, 2, "session_id", encode(new Uint8Array(32)), author.key.privateSeed) }),
    [400, { error: "invalid_session_id" }]);
  assert.deepEqual(await call(author, "send", { wire: changeWrap(wire, 2, "instance", spare.grant.instanceId, author.key.privateSeed) }),
    [409, { error: "recipients_changed" }]);

  // Let the room go idle past the hibernation window before sending the valid wire.
  await delay(11000);
  const observerNotifications = [];
  observeSocket.addEventListener("message", ({ data }) => observerNotifications.push(data));
  const wakes = Promise.all([reviewSocket, editSocket, observeSocket].map((socket) => awaitEvent(socket, "message")));
  const receipt = [200, { seq: 1, msg_id: msgId }];
  assert.deepEqual(await call(author, "send", { wire }), receipt);
  assert.deepEqual((await wakes).map(({ data }) => data), ["wake", "wake", "wake"]);
  assert.deepEqual(await call(author, "send", { wire }), receipt);
  const retryPong = awaitEvent(observeSocket, "message");
  observeSocket.send("ping");
  assert.equal((await retryPong).data, "pong");
  assert.deepEqual(observerNotifications, ["wake", "pong"]);
  assert.deepEqual(unexpected, []);
  assert.deepEqual(await call(author, "pull", { after: 0 }), [200, {}]);
  assert.deepEqual(await call(editor, "ack", { seq: 1 }), [404, { error: "unknown_delivery" }]);
  const pulled = [200, { seq: 1, wire }];
  for (const [index, member] of recipients.entries()) {
    assert.deepEqual(await call(member, "pull", { after: 0 }), pulled);
    const authenticated = await deliveryRoom(directory, room, wire, now(), index + 1);
    const pair = { ...pairs[index], sender: authenticated.peers[0], recipient: authenticated.peers[index + 1] };
    assert.equal(await new Receiver(authenticated.trust, pair, keys[index].prekey.secretKey).open(wire, now()), message);
    assert.deepEqual(await call(member, "ack", { seq: 1 }), [200, { ok: true }]);
    assert.deepEqual(await call(member, "pull", { after: 0 }), [200, {}]);
  }
  const sessionId = encode(parseEnvelopes(wire)[0].sessionId);
  const ack = makeControl("ack", {
    room: room.id, sender: author.grant.instanceId, recipient: reviewer.grant.instanceId, session_id: sessionId,
    iat: now(), exp: now() + 600,
  }, reviewer.key.privateSeed);
  const ackWake = awaitEvent(authorSocket, "message");
  assert.deepEqual(await call(reviewer, "session-ack", ack), [200, { ok: true }]);
  assert.equal((await ackWake).data, "wake");

  const renewClose = awaitEvent(reviewSocket, "close");
  const renewed = await reviseDirectory(directory, authority, "renew", 1, now());
  await publish(renewed, 2);
  assert.equal((await renewClose).code, 1008);
  const reopened = await openSocket(await protocols(reviewer));
  const revokeClose = awaitEvent(observeSocket, "close");
  const revoked = await reviseDirectory(renewed, authority, "revoke", 3, now());
  await publish(revoked, 3);
  assert.equal((await revokeClose).code, 1008);
  await rejectSocket(await protocols(observer));
  const digest = createHash("sha256").update(wire).digest("base64url");
  assert.deepEqual(await call(author, "send", { id: msgId, digest }), receipt);
  assert.deepEqual(await call(author, "send", { id: id(), digest }), [200, {}]);
  assert.deepEqual(await call(observer, "send", { id: msgId, digest }), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await call(author, "claim", { id: msgId }), [200, { records: claim[1].records.slice(0, 2) }]);
  const [reviewSession, editSession] = parseEnvelopes(wire).map(({ recipientInstance, sessionId }) => ({
    instance: encode(recipientInstance), session_id: encode(sessionId),
  }));
  assert.deepEqual(await call(author, "claim", { id: id(), sessions: [
    { ...reviewSession, next: 1 }, { ...editSession, next: 1 },
  ] }), [200, { records: [{ ...reviewSession, ack }, editSession] }]);

  const cutoffClose = Promise.all([reopened, authorSocket].map((socket) => awaitEvent(socket, "close", 25000)));
  const shortened = await reviseDirectory(revoked, authority, "refresh", undefined, now());
  const body = JSON.parse(Buffer.from(shortened.body, "base64url").toString("utf8"));
  const current = await verifyDirectory(shortened, pin, now());
  const issuedAt = now();
  const revocations = current.trust.revocations;
  body.list = encode(await signRevocations(decode(body.signer), revoker.privateSeed, {
    sequence: 4, issuedAt, nextUpdate: issuedAt + CLOCK_SKEW + 6,
    deniedInstanceIds: revocations.deniedInstanceIds, revokedSerials: revocations.revokedSerials,
  }));
  const bytes = utf8.encode(JSON.stringify(body));
  const expiring = { ...shortened, body: encode(bytes), signature: encode(sign("asm/v1/directory", bytes, admin.privateSeed)) };
  await publish(expiring, 4);
  assert.deepEqual((await cutoffClose).map(({ code }) => code), [1008, 1008]);
  assert.deepEqual(await call(reviewer, "pull", { after: 1 }), [403, { error: "stale_directory" }]);
  assert.deepEqual(await monitorCall(monitor), [200, { directory: expiring }]);
});
