import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { certificateMetadata, signAdmin } from "../src/crypto/identity.ts";
import { generateSigningKeyPair } from "../src/crypto/mldsa.ts";
import { Receiver, sealSessions } from "../src/crypto/pairwise.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { generateKeyPair, XWING_SUITE } from "../src/crypto/xwing.ts";
import { createDirectory, deliveryRoom, reviseDirectory, verifyDirectory } from "../src/directory.ts";
import { invite, signHostedRequest } from "../src/enrollment.ts";
import { authenticate, decode, encode, issue, prove, readRoomManifest } from "../src/local.ts";
import { makeControl } from "../src/session-control.ts";

import { post, start } from "./fixtures/hosted-relay.mjs";

const now = () => Math.floor(Date.now() / 1000);
const randomId = () => encode(crypto.getRandomValues(new Uint8Array(16)));

test("hosted enrollment is pinned, single-use and published atomically with directory state", { timeout: 30000 }, async (t) => {
  const [master, outsider, admin, revoker] = Array.from({ length: 4 }, () => generateSigningKeyPair());
  const pin = createHash("sha256").update(master.publicKey).digest("hex");
  const profile = await mkdtemp(join(tmpdir(), "darkband-hosted-relay-test-"));
  let server;
  t.after(async () => {
    await server?.stop();
    await rm(profile, { recursive: true, force: true });
  });
  server = await start(profile, pin);
  const { origin } = server;
  const enrolledAt = now() - 60;
  function member(organization = master, relay = origin) {
    const key = generateSigningKeyPair();
    const grant = {
      master: encode(organization.publicKey), relay, agentId: randomId(), instanceId: randomId(),
      nonce: randomId(), expiresAt: enrolledAt + 1200,
    };
    return { key, grant, invite: invite(grant, organization.privateSeed), proof: prove(grant, key.privateSeed, enrolledAt) };
  }
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  async function snapshot(organization, members, fallbackDays = 0, retention) {
    const manifest = await issue(organization.privateSeed, admin.privateSeed, revoker.privateSeed,
      members.map(({ grant }) => grant), members.map(({ proof }) => proof), enrolledAt, fallbackDays, retention);
    return createDirectory(manifest, authority, enrolledAt);
  }
  const hosted = (action, input) => post(origin, `/v1/hosted/${action}`, input);
  assert.deepEqual(await post(origin, "/v1/hosted/monitor", {}, { authorization: `Bearer ${"a".repeat(64)}` }),
    [401, { error: "invalid_auth" }]);
  async function signed(action, input, key, ts = now()) {
    const body = JSON.stringify(input);
    return { body, auth: await signHostedRequest(action, body, key.privateSeed, ts) };
  }
  async function memberCall(action, { key, invite, proof }) {
    return hosted(action, await signed(action, action === "enroll" ? { invite, proof } : { proof }, key));
  }
  const enroll = (member) => memberCall("enroll", member);
  const unauthorized = [401, { error: "invalid_auth" }];
  const replay = [401, { error: "replay" }];

  const [author, reviewer, spare, denied, neverClaimed] = Array.from({ length: 5 }, () => member());
  const invites = [author.invite, reviewer.invite];
  const invalid = { ...author.invite, grant: { ...author.grant, nonce: randomId() } };
  assert.deepEqual(await enroll({ ...author, invite: invalid }), [400, { error: "invalid_invite" }]);
  assert.deepEqual(await enroll(member(outsider)), [400, { error: "invalid_invite" }]);
  const otherOrigin = origin.endsWith(":8787") ? "http://127.0.0.1:8788" : "http://127.0.0.1:8787";
  assert.deepEqual(await enroll(member(master, otherOrigin)), [403, { error: "invalid_origin" }]);
  assert.deepEqual(await enroll({ ...author, proof: reviewer.proof }), [400, { error: "grant_mismatch" }]);

  const outsiderSnapshot = await snapshot(outsider, [member(outsider), member(outsider)]);
  assert.deepEqual(await hosted("publish", { directory: outsiderSnapshot }), [400, { error: "invalid_directory" }]);
  const initialDirectory = await snapshot(master, [author, reviewer]);
  const adminCert = readRoomManifest(initialDirectory.manifest).data.admin;
  const pending = { invites, adminCert };
  const denial = { invites: [author.invite, denied.invite], adminCert, target: 1 };
  const adminCall = async (action, input) => hosted(action, await signed(action, input, admin));
  for (const [action, valid] of [["pending", pending], ["deny", denial]]) {
    const { adminCert: _, ...inviteOnly } = valid;
    assert.deepEqual(await hosted(action, inviteOnly), unauthorized);
    assert.deepEqual(await hosted(action, await signed(action, inviteOnly, admin)), unauthorized);
    const invalidSignature = await signed(action, valid, admin);
    invalidSignature.auth.signature = "bad";
    assert.deepEqual(await hosted(action, invalidSignature), unauthorized);
    assert.deepEqual(await hosted(action, await signed(action, valid, author.key)), unauthorized);
    const outsiderCert = readRoomManifest(outsiderSnapshot.manifest).data.admin;
    assert.deepEqual(await adminCall(action, { ...valid, adminCert: outsiderCert }), unauthorized);
    assert.deepEqual(await hosted(action, await signed(action, valid, admin, now() - 301)), unauthorized);
    assert.deepEqual(await hosted(action, await signed(action, valid, admin, now() + 600)), unauthorized);
  }
  const expiredCert = encode(await signAdmin(master.privateSeed, {
    publicKey: admin.publicKey, serial: decode(randomId()), validFrom: enrolledAt - 1, expiresAt: enrolledAt,
  }));
  assert.deepEqual(await adminCall("pending", { ...pending, adminCert: expiredCert }), unauthorized);
  assert.deepEqual(await adminCall("pending", { ...pending, invites: [author.invite, author.invite] }),
    [400, { error: "invalid_invites" }]);
  const signedDenial = await signed("deny", denial, admin);
  assert.deepEqual(await hosted("deny", { ...signedDenial, body: JSON.stringify({ ...denial, target: 0 }) }), unauthorized);
  assert.deepEqual(await hosted("deny", await signed("pending", denial, admin)), unauthorized);
  const initial = await verifyDirectory(initialDirectory, pin, now());
  async function roomCall(member, action, input, room = initial) {
    const path = `/v1/${room.id}/${action}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, member.grant.instanceId, member.key.privateSeed, now());
    return post(origin, path, { auth, body });
  }
  const publication = { manifest: initialDirectory.manifest, records: [] };
  assert.deepEqual(await roomCall(author, "publish", publication), [404, { error: "unknown_room" }]);

  const claimant = generateSigningKeyPair();
  const rival = { ...spare, key: claimant, proof: prove(spare.grant, claimant.privateSeed, enrolledAt) };
  const attempts = await Promise.all([enroll(spare), enroll(rival)]);
  assert.deepEqual(attempts.map(([status]) => status).sort(), [200, 409]);
  const winner = attempts[0][0] === 200 ? spare : rival;
  assert.deepEqual(await enroll(winner), [200, { status: "pending" }]);
  const incomplete = await snapshot(master, [winner, neverClaimed]);
  assert.deepEqual(await hosted("publish", { directory: incomplete }), [409, { error: "missing_enrollment_proof" }]);
  assert.deepEqual(await hosted("deny", signedDenial), [200, { ok: true }]);
  assert.deepEqual(await hosted("deny", signedDenial), replay);
  assert.deepEqual(await enroll(denied), [403, { error: "enrollment_denied" }]);

  assert.deepEqual(await enroll(author), [200, { status: "pending" }]);
  const signedPending = await signed("pending", pending, admin);
  const pendingResponses = await Promise.all([hosted("pending", signedPending), hosted("pending", signedPending)]);
  pendingResponses.sort(([a], [b]) => a - b);
  assert.deepEqual(pendingResponses, [[200, { proofs: [author.proof, null] }], replay]);
  assert.deepEqual(await enroll(reviewer), [200, { status: "pending" }]);
  assert.deepEqual(await adminCall("pending", pending), [200, { proofs: [author.proof, reviewer.proof] }]);
  const approved = [200, { ok: true, version: 1 }];
  assert.deepEqual(await Promise.all([initialDirectory, initialDirectory].map((directory) => hosted("publish", { directory }))),
    [approved, approved]);
  assert.deepEqual(await enroll(author), [200, { status: "approved", directory: initialDirectory }]);
  assert.deepEqual(await hosted("enroll", { invite: author.invite, proof: author.proof }), unauthorized);
  assert.deepEqual(await hosted("directory", { proof: reviewer.proof }), unauthorized);
  assert.deepEqual(await hosted("directory", await signed("directory", { proof: reviewer.proof }, author.key)), unauthorized);
  assert.deepEqual(await hosted("directory", await signed("enroll", { proof: reviewer.proof }, reviewer.key)), unauthorized);
  assert.deepEqual(await hosted("directory", await signed("directory", { proof: reviewer.proof }, reviewer.key, now() - 301)), unauthorized);
  const invalidProof = { ...reviewer.proof, signature: author.proof.signature };
  assert.deepEqual(await memberCall("directory", { ...reviewer, proof: invalidProof }), [400, { error: "invalid_proof" }]);
  const otherProof = prove(reviewer.grant, claimant.privateSeed, enrolledAt);
  assert.deepEqual(await memberCall("directory", { key: claimant, proof: otherProof }), [404, { error: "unknown_enrollment" }]);
  const otherAgent = prove({ ...reviewer.grant, agentId: randomId() }, reviewer.key.privateSeed, enrolledAt);
  assert.deepEqual(await memberCall("directory", { ...reviewer, proof: otherAgent }), [409, { error: "grant_conflict" }]);
  const directoryAccess = await signed("directory", { proof: reviewer.proof }, reviewer.key);
  assert.deepEqual(await hosted("directory", directoryAccess), [200, { directory: initialDirectory }]);
  assert.deepEqual(await hosted("directory", directoryAccess), replay);
  assert.deepEqual(await enroll(winner), [403, { error: "enrollment_closed" }]);
  assert.deepEqual(await memberCall("directory", winner), [404, { error: "unknown_enrollment" }]);
  assert.deepEqual(await adminCall("deny", { ...pending, target: 1 }), [409, { error: "enrollment_closed" }]);

  const prekey = generateKeyPair(XWING_SUITE);
  const record = await signPrekey(prekey.publicKey, "one-time", enrolledAt, enrolledAt + 1200, reviewer.key.privateSeed);
  assert.deepEqual(await roomCall(reviewer, "publish", { ...publication, records: [encode(record)] }), [200, { ok: true, available: 1 }]);
  const ids = [randomId(), randomId()];
  const claims = await Promise.all(ids.map((id) => roomCall(author, "claim", { id })));
  assert.deepEqual(claims.map(([status]) => status).sort(), [200, 409]);
  const msgId = ids[claims.findIndex(([status]) => status === 200)];
  const pair = { room: decode(initial.id), epoch: 1, strict: true, sender: initial.peers[0], recipient: initial.peers[1], prekey: record };
  const expires_at = now() + 600;
  const { wire, states: [session] } = await sealSessions(initial.trust, [{ pair, acknowledged: false }],
    author.key.privateSeed, "before renewal", now() - 1, expires_at, decode(msgId));
  const lookup = { id: msgId, digest: createHash("sha256").update(wire).digest("base64url") };

  const renewals = await Promise.all([0, 1].map((target) => reviseDirectory(initialDirectory, authority, "renew", target, now())));
  const published = await Promise.all(renewals.map((directory) => hosted("publish", { directory })));
  assert.deepEqual(published.map(([status]) => status).sort(), [200, 409]);
  const renewed = renewals[published.findIndex(([status]) => status === 200)];
  assert.deepEqual(await hosted("publish", { directory: initialDirectory }), [409, { error: "directory_rollback" }]);
  assert.deepEqual(await roomCall(author, "send", { wire }), [200, { seq: 1, msg_id: msgId }]);

  const port = new URL(origin).port;
  await server.stop();
  server = await start(profile, pin, port);
  assert.deepEqual(await hosted("directory", directoryAccess), replay);
  assert.deepEqual(await memberCall("directory", author), [200, { directory: renewed }]);
  const refreshed = await verifyDirectory(renewed, pin, now(), initialDirectory, reviewer.proof);
  const delivery = await roomCall(reviewer, "pull", { after: 0 });
  assert.deepEqual(delivery, [200, { seq: 1, wire }]);
  const reader = await deliveryRoom(renewed, refreshed, wire, now());
  assert.equal(await new Receiver(reader.trust, { ...pair, sender: reader.peers[0], recipient: reader.peers[1] }, prekey.secretKey)
    .open(wire, now()), "before renewal");

  const afterRenewal = randomId();
  const instance = reviewer.grant.instanceId;
  const hint = { instance, session_id: session.sessionId, next: session.next };
  assert.deepEqual(await roomCall(author, "claim", { id: afterRenewal, sessions: [hint] }),
    [200, { records: [{ instance, session_id: session.sessionId }] }]);
  const continued = await sealSessions(refreshed.trust, [{
    pair: { ...pair, sender: refreshed.peers[0], recipient: refreshed.peers[1] }, state: session, acknowledged: false,
  }], author.key.privateSeed, "after renewal", now(), now() + 600, decode(afterRenewal));
  const renewedReceipt = [200, { seq: 2, msg_id: afterRenewal, recipients: [{ instance, status: "queued" }] }];
  assert.deepEqual(await roomCall(author, "send", { wire: continued.wire }), renewedReceipt);
  assert.deepEqual(await roomCall(reviewer, "pull", { after: 1 }), [200, { seq: 2, wire: continued.wire }]);
  const continuedReader = await deliveryRoom(renewed, refreshed, continued.wire, now(), 1);
  assert.equal(await new Receiver(continuedReader.trust, {
    ...pair, sender: continuedReader.peers[0], recipient: continuedReader.peers[1],
  }, prekey.secretKey).open(continued.wire, now()), "after renewal");
  const acknowledgment = makeControl("ack", {
    room: initial.id, sender: author.grant.instanceId, recipient: instance, session_id: session.sessionId,
    iat: now(), exp: now() + 600,
  }, reviewer.key.privateSeed);
  assert.deepEqual(await roomCall(reviewer, "session-ack", acknowledgment), [200, { ok: true }]);

  const stagedId = randomId();
  const [stagedFrom] = continued.states;
  assert.deepEqual(await roomCall(author, "claim", {
    id: stagedId, sessions: [{ instance, session_id: stagedFrom.sessionId, next: stagedFrom.next }],
  }), [200, { records: [{ instance, session_id: stagedFrom.sessionId, ack: acknowledgment }] }]);
  const staged = await sealSessions(refreshed.trust, [{
    pair: { ...pair, sender: refreshed.peers[0], recipient: refreshed.peers[1] }, state: stagedFrom, acknowledged: false,
  }], author.key.privateSeed, "staged before quarantine", now(), now() + 600, decode(stagedId));
  const quarantined = await reviseDirectory(renewed, authority, "quarantine", 0, now());
  assert.deepEqual(await hosted("publish", { directory: quarantined }), [200, { ok: true, version: 3 }]);
  const blocked = [403, { error: "sender_quarantined" }];
  assert.deepEqual(await roomCall(author, "claim", { id: randomId() }), blocked);
  assert.deepEqual(await roomCall(author, "send", { wire: staged.wire }), blocked);
  assert.deepEqual(await roomCall(author, "send", { wire: continued.wire }), renewedReceipt);
  assert.deepEqual(await roomCall(author, "send", lookup), [200, { seq: 1, msg_id: msgId }]);
  assert.deepEqual(await roomCall(author, "status", lookup), [200, {
    seq: 1, msg_id: msgId, expires_at, recipients: [{ instance_id: instance, status: "pulled" }],
  }]);
  assert.deepEqual(await roomCall(reviewer, "pull", { after: 2 }), [200, {}]);

  const inboundKey = generateKeyPair(XWING_SUITE);
  const inboundRecord = await signPrekey(inboundKey.publicKey, "one-time", enrolledAt, enrolledAt + 1200, author.key.privateSeed);
  assert.deepEqual(await roomCall(author, "publish", { ...publication, records: [encode(inboundRecord)] }),
    [200, { ok: true, available: 1 }]);
  const replyId = randomId();
  assert.deepEqual(await roomCall(reviewer, "claim", { id: replyId }), [200, { record: encode(inboundRecord) }]);
  const inbound = await sealSessions(refreshed.trust, [{
    pair: { ...pair, sender: refreshed.peers[1], recipient: refreshed.peers[0], prekey: inboundRecord }, acknowledged: false,
  }], reviewer.key.privateSeed, "inbound while quarantined", now(), now() + 600, decode(replyId));
  assert.deepEqual(await roomCall(reviewer, "send", { wire: inbound.wire }), [200, { seq: 3, msg_id: replyId }]);
  assert.deepEqual(await roomCall(author, "pull", { after: 0 }), [200, { seq: 3, wire: inbound.wire }]);
  assert.deepEqual(await roomCall(author, "ack", { seq: 3 }), [200, { ok: true }]);
  const inboundAck = makeControl("ack", {
    room: initial.id, sender: instance, recipient: author.grant.instanceId, session_id: inbound.states[0].sessionId,
    iat: now(), exp: now() + 600,
  }, author.key.privateSeed);
  assert.deepEqual(await roomCall(author, "session-ack", inboundAck), [200, { ok: true }]);

  const released = await reviseDirectory(quarantined, authority, "release", 0, now());
  assert.deepEqual(await hosted("publish", { directory: released }), [200, { ok: true, version: 4 }]);
  assert.deepEqual(await roomCall(author, "send", { wire: staged.wire }), [200, {
    seq: 4, msg_id: stagedId, recipients: [{ instance, status: "queued" }],
  }]);
  assert.deepEqual(await roomCall(reviewer, "pull", { after: 2 }), [200, { seq: 4, wire: staged.wire }]);
  const revoked = await reviseDirectory(released, authority, "revoke", 1, now());
  assert.deepEqual(await hosted("publish", { directory: revoked }), [200, { ok: true, version: 5 }]);
  assert.deepEqual(await roomCall(reviewer, "ack", { seq: 1 }), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await roomCall(reviewer, "status", lookup), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await roomCall(reviewer, "publish", publication), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await roomCall(reviewer, "pull", { after: 0 }), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await roomCall(reviewer, "session-ack", acknowledgment), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await roomCall(author, "claim", { id: msgId }), [403, { error: "invalid_recipient" }]);
  assert.deepEqual(await roomCall(author, "send", { wire }), [200, { seq: 1, msg_id: msgId }]);
  assert.deepEqual(await roomCall(author, "status", lookup), [200, {
    seq: 1, msg_id: msgId, expires_at, recipients: [{ instance_id: instance, status: "pulled" }],
  }]);
  assert.deepEqual(await roomCall(author, "send", { wire: continued.wire }), renewedReceipt);
  assert.deepEqual(await roomCall(author, "pull", { after: 0 }), [200, {}]);
  await assert.rejects(reviseDirectory(revoked, authority, "renew", 1, now()), /denied instance/);

  const refresh = (directory) => reviseDirectory(directory, authority, "refresh", undefined, now());
  const fork = await refresh(await refresh(released));
  assert.deepEqual(await hosted("publish", { directory: fork }), [400, { error: "invalid_directory" }]);
  const latest = await refresh(await refresh(revoked));
  assert.deepEqual(await hosted("publish", { directory: latest }), [200, { ok: true, version: 7 }]);

  await server.stop();
  server = await start(profile, pin, port);
  assert.deepEqual(await roomCall(reviewer, "pull", { after: 0 }), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await memberCall("directory", reviewer), [200, { directory: latest }]);

  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== "cloudflare:workers") return next(specifier, context);
      const mock = "export class DurableObject { constructor(ctx) { this.ctx = ctx; } }";
      return { url: `data:text/javascript,${encodeURIComponent(mock)}`, shortCircuit: true };
    },
  });
  t.after(() => hooks.deregister());
  const { Room, default: worker } = await import("../relay/worker.mjs");
  const health = (url, env) => worker.fetch(new Request(`${url}/health`), env);
  assert.equal((await health(origin, {})).status, 503);
  assert.equal((await health("https://relay.example", { DARKBAND_MASTER_SHA256: `${pin}\n` })).status, 503);
  assert.equal((await health(origin, { DARKBAND_MASTER_SHA256: pin })).status, 403);
  assert.equal((await health("https://relay.example", { DARKBAND_MASTER_SHA256: pin })).status, 200);
  const log = t.mock.method(console, "error", () => {});
  const failure = await worker.fetch(new Request("https://relay.example/v1/hosted/publish", { method: "POST", body: "{}" }), {
    DARKBAND_MASTER_SHA256: pin, ROOMS: { getByName() { throw new Error("private exception"); } },
  });
  assert.deepEqual([failure.status, await failure.json()], [500, { error: "relay_failure" }]);
  assert.deepEqual(log.mock.calls.map(({ arguments: values }) => values), [[{ event: "relay_failure", component: "worker", status: 500 }]]);
  log.mock.restore();

  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  let beforeTransaction;
  const roomContext = (db) => ({ storage: {
    sql: {
      exec(query, ...bindings) {
        if (query.includes("CREATE TABLE")) return db.exec(query);
        const rows = db.prepare(query).all(...bindings);
        return { toArray: () => rows };
      },
    },
    transactionSync(callback) {
      beforeTransaction?.();
      db.exec("BEGIN");
      try {
        const result = callback();
        db.exec("COMMIT");
        return result;
      } catch (error) {
        db.exec("ROLLBACK");
        throw error;
      }
    },
  } });
  const roomEnv = { DARKBAND_MASTER_SHA256: pin };
  const room = new Room(roomContext(db), roomEnv);
  const activeAt = now();
  let clock = neverClaimed.grant.expiresAt;
  t.mock.method(Date, "now", () => clock * 1000);
  const expiredEnrollment = { status: 403, result: { error: "enrollment_expired" } };
  const adminAtExpiry = { invites: [invite({ ...author.grant, expiresAt: clock + 60 }, master.privateSeed), neverClaimed.invite], adminCert };
  const expiredPending = await signed("pending", adminAtExpiry, admin);
  assert.deepEqual(await room.directoryRequest("pending", origin, expiredPending), expiredEnrollment);
  const expiredDenial = await signed("deny", { ...adminAtExpiry, target: 1 }, admin);
  assert.deepEqual(await room.directoryRequest("deny", origin, expiredDenial), expiredEnrollment);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM enrollments").get().count, 0);

  clock = activeAt;
  const rate = db.prepare("INSERT INTO request_rates VALUES (?,?,?) ON CONFLICT (scope) DO UPDATE SET count = excluded.count");
  const window = Math.floor(clock / 60);
  const poll = async ({ invite, proof, key }) => room.directoryRequest("enroll", origin,
    await signed("enroll", { invite, proof }, key));
  const pendingEnrollment = { status: 200, result: { status: "pending" } };
  const rateLimited = { status: 429, result: { error: "instance_rate_limited" } };
  assert.deepEqual(await poll(spare), pendingEnrollment);
  rate.run(`directory:${spare.grant.instanceId}`, window, 239);
  assert.deepEqual(await poll(spare), pendingEnrollment);
  assert.deepEqual(await poll(rival), { status: 409, result: { error: "grant_claimed" } });
  assert.deepEqual(await poll(spare), rateLimited);

  db.prepare("INSERT INTO room VALUES (1, ?)").run(JSON.stringify(latest.manifest));
  db.prepare("INSERT INTO directory VALUES (1, 7, ?, ?)").run(origin, JSON.stringify(latest));
  db.prepare("INSERT INTO enrollments (nonce,instance,grant_json,proof,approved) VALUES (?,?,?,?,1)")
    .run(author.grant.nonce, author.grant.instanceId, JSON.stringify(author.grant), JSON.stringify(author.proof));
  async function authenticatedRequest(action, input) {
    const path = `/v1/${initial.id}/${action}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, author.grant.instanceId, author.key.privateSeed, now());
    return room.request(path, origin, { auth, body });
  }
  const initialDirectoryScope = `directory:${author.grant.instanceId}`;
  rate.run(initialDirectoryScope, window, 239);
  const enrollAgain = await signed("enroll", { invite: author.invite, proof: author.proof }, author.key);
  const memberLookup = await signed("directory", { proof: author.proof }, author.key);
  assert.deepEqual(await room.directoryRequest("enroll", origin, enrollAgain),
    { status: 200, result: { status: "approved", directory: latest } });
  assert.deepEqual(await room.directoryRequest("enroll", origin, enrollAgain), { status: 401, result: { error: "replay" } });
  assert.deepEqual(await room.directoryRequest("directory", origin, memberLookup), rateLimited);
  assert.equal(db.prepare("SELECT 1 FROM nonces WHERE nonce = ?").get(memberLookup.auth.nonce), undefined);
  assert.deepEqual(await room.directoryRequest("enroll", origin, await signed("enroll", {
    invite: author.invite, proof: author.proof,
  }, author.key)), rateLimited);
  rate.run(author.grant.instanceId, window, 239);
  assert.deepEqual(await authenticatedRequest("pull", { after: 0 }), { status: 200, result: {} });
  clock = neverClaimed.grant.expiresAt;
  const behind = clock - 60;
  const unused = { invite: neverClaimed.invite, proof: neverClaimed.proof };
  const attempt = (input, key) => signed("enroll", input, key, behind)
    .then((envelope) => room.directoryRequest("enroll", origin, envelope));
  assert.deepEqual(await attempt(unused, neverClaimed.key), expiredEnrollment);
  assert.deepEqual(await attempt(unused, author.key), { status: 401, result: { error: "invalid_auth" } });
  assert.deepEqual(await attempt({ ...unused, invite: { ...unused.invite, signature: author.invite.signature } }, neverClaimed.key),
    { status: 400, result: { error: "invalid_invite" } });
  const unusedLookup = await signed("directory", { proof: neverClaimed.proof }, neverClaimed.key, behind);
  assert.deepEqual(await room.directoryRequest("directory", origin, unusedLookup), { status: 404, result: { error: "unknown_enrollment" } });

  const events = `/v1/${initial.id}/events`;
  const handshake = (auth) => new Request(origin + events, { headers: {
    upgrade: "websocket",
    "sec-websocket-protocol": `darkband.v1, ${encode(Buffer.from(JSON.stringify(auth)))}`,
  } });
  clock = activeAt;
  const socketAuth = await authenticate(events, "", author.grant.instanceId, author.key.privateSeed, clock);
  const limited = await room.fetch(handshake(socketAuth));
  assert.deepEqual([limited.status, await limited.json()], [429, { error: "instance_rate_limited" }]);
  rate.run(author.grant.instanceId, window, 239);
  rate.run(initial.id, window, 720);
  const limitedRoom = await room.fetch(handshake(socketAuth));
  assert.deepEqual([limitedRoom.status, await limitedRoom.json()], [429, { error: "room_rate_limited" }]);
  const directPublish = (directory) => room.directoryRequest("publish", origin, { directory });
  const monitor = () => room.directoryRequest("monitor", origin, {});
  assert.deepEqual(await monitor(), { status: 200, result: { directory: latest } });
  const recoveredDirectory = await refresh(latest);
  assert.deepEqual(await directPublish(recoveredDirectory), { status: 200, result: { ok: true, version: 8 } });
  assert.deepEqual(await monitor(), { status: 200, result: { directory: recoveredDirectory } });
  assert.equal(db.prepare("SELECT count FROM request_rates WHERE scope = ?").get(initial.id).count, 720);
  const current = await verifyDirectory(recoveredDirectory, pin, clock, latest);
  clock = current.cutoff;
  assert.deepEqual(await authenticatedRequest("pull", { after: 0 }), { status: 403, result: { error: "stale_directory" } });
  const staleAuth = await authenticate(events, "", author.grant.instanceId, author.key.privateSeed, clock);
  for (const instance of [room, new Room(roomContext(db), roomEnv)]) {
    const response = await instance.fetch(handshake(staleAuth));
    assert.deepEqual([response.status, await response.json()], [403, { error: "stale_directory" }]);
  }

  clock = activeAt;
  db.prepare("DELETE FROM request_rates WHERE scope = ?").run(initial.id);
  const revokedAuthor = await reviseDirectory(recoveredDirectory, authority, "revoke", 0, clock);
  const future = await reviseDirectory(recoveredDirectory, authority, "refresh", undefined, clock + 301);
  assert.deepEqual(await directPublish(future), { status: 400, result: { error: "invalid_directory" } });
  clock = (await verifyDirectory(revokedAuthor, pin, activeAt)).cutoff;
  assert.deepEqual(await directPublish(revokedAuthor), { status: 403, result: { error: "stale_directory" } });
  assert.deepEqual(await directPublish({ ...revokedAuthor, signature: recoveredDirectory.signature }),
    { status: 400, result: { error: "invalid_directory" } });
  clock = certificateMetadata(current.peers[0].chain.instance).expiresAt;
  const expiredAccess = await signed("directory", { proof: author.proof }, author.key);
  assert.deepEqual(await room.directoryRequest("directory", origin, expiredAccess),
    { status: 200, result: { directory: recoveredDirectory } });
  clock = activeAt;
  const authorKey = generateKeyPair(XWING_SUITE);
  const authorRecord = await signPrekey(authorKey.publicKey, "one-time", clock, clock + 600, author.key.privateSeed);
  let transactions = 0;
  beforeTransaction = () => {
    if (++transactions === 2) db.prepare("UPDATE directory SET version = 9, snapshot = ?").run(JSON.stringify(revokedAuthor));
  };
  const guarded = await authenticatedRequest("publish", { ...publication, records: [encode(authorRecord)] });
  assert.deepEqual(guarded, { status: 409, result: { error: "directory_changed" } });
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM prekeys").get().count, 0);
  assert.deepEqual(await authenticatedRequest("pull", { after: 0 }), { status: 401, result: { error: "invalid_auth" } });

  await t.test("a quarantine published during send authorization prevents append", async (t) => {
    beforeTransaction = undefined;
    const db = new DatabaseSync(":memory:");
    t.after(() => db.close());
    const inFlight = new Room(roomContext(db), roomEnv);
    db.prepare("INSERT INTO room VALUES (1, ?)").run(JSON.stringify(renewed.manifest));
    db.prepare("INSERT INTO directory VALUES (1, 2, ?, ?)").run(origin, JSON.stringify(renewed));
    let transactions = 0;
    beforeTransaction = () => {
      if (++transactions === 2) db.prepare("UPDATE directory SET version = 3, snapshot = ?").run(JSON.stringify(quarantined));
    };
    const path = `/v1/${initial.id}/send`;
    const body = JSON.stringify({ wire: staged.wire });
    const send = async () => inFlight.request(path, origin, {
      body, auth: await authenticate(path, body, author.grant.instanceId, author.key.privateSeed, clock),
    });
    assert.deepEqual(await send(), { status: 409, result: { error: "directory_changed" } });
    assert.deepEqual(await send(), { status: 403, result: { error: "sender_quarantined" } });
    assert.equal(db.prepare("SELECT COUNT(*) AS count FROM messages").get().count, 0);
  });

  await t.test("expiry prunes denied deliveries and preserves gaps for renewable recipients", async (t) => {
    beforeTransaction = undefined;
    const db = new DatabaseSync(":memory:");
    t.after(() => db.close());
    const context = roomContext(db);
    new Room(context, roomEnv);
    const genesis = await snapshot(master, [author, reviewer, neverClaimed], 2, "persistent");
    const group = await verifyDirectory(genesis, pin, activeAt);
    clock = certificateMetadata(group.peers[2].chain.instance).expiresAt;
    const renewedSender = await reviseDirectory(genesis, authority, "renew", 0, clock - 60);
    const revokedRecipient = await reviseDirectory(renewedSender, authority, "revoke", 1, clock);
    db.prepare("INSERT INTO room VALUES (1, ?)").run(JSON.stringify(genesis.manifest));
    db.prepare("INSERT INTO directory VALUES (1, 3, ?, ?)").run(origin, JSON.stringify(revokedRecipient));

    const digest = encode(new Uint8Array(32));
    const messageIds = Array.from({ length: 6 }, randomId);
    const insert = db.prepare("INSERT INTO messages (sender,msg_id,digest,expires,wire) VALUES (0,?,?,?,'wire')");
    for (const [index, id] of messageIds.entries()) insert.run(id, digest, index < 5 ? clock : clock + 60);
    db.exec(`INSERT INTO deliveries VALUES
      (1,1,0,0),(1,2,1,1), (2,1,0,0),(2,2,1,1), (3,1,0,0),(3,2,1,1), (4,1,0,0),(4,2,1,1),
      (5,1,0,0),(5,2,0,0), (6,1,0,0),(6,2,0,0)`);
    db.prepare("INSERT INTO prekeys (owner,key_id,record,valid_from,expires,claimant,message_id) " +
      "VALUES (1,'key','record',?,?,0,?)").run(clock - 600, clock + 1, messageIds[0]);
    const fallbackKey = db.prepare("INSERT INTO prekeys (owner,key_id,record,valid_from,expires,fallback) " +
      "VALUES (?,?,'record',?,?,1)");
    const fallbackClaim = db.prepare("INSERT INTO fallback_claims (sender,message_id,owner,key_id,expires) " +
      "VALUES (0,?,?,?,?)");
    const liveExpiry = clock + 1;
    // An unrevoked key isolates claim aging from revocation's cascading deletes.
    const oldExpiry = liveExpiry - 30 * 86400;
    fallbackKey.run(1, "claimed", clock - 600, liveExpiry);
    fallbackKey.run(1, "unused", clock - 600, liveExpiry);
    fallbackKey.run(2, "aged", oldExpiry - 600, oldExpiry);
    fallbackClaim.run(messageIds[2], 1, "claimed", liveExpiry);
    fallbackClaim.run(randomId(), 2, "aged", oldExpiry);

    // Reopen with pending rows written before the patched relay loaded the revoked directory.
    const restarted = new Room(context, roomEnv);
    async function call(member, action, input) {
      const path = `/v1/${group.id}/${action}`;
      const body = JSON.stringify(input);
      const auth = await authenticate(path, body, member.grant.instanceId, member.key.privateSeed, clock);
      return restarted.request(path, origin, { auth, body });
    }
    const sequences = () => db.prepare("SELECT seq FROM messages ORDER BY seq").all().map(({ seq }) => seq);
    const fallbackKeys = () => db.prepare("SELECT key_id,record FROM prekeys WHERE fallback = 1 ORDER BY owner,key_id")
      .all().map(({ key_id, record }) => [key_id, record]);
    const fallbackClaims = () => db.prepare("SELECT key_id FROM fallback_claims ORDER BY owner,key_id")
      .all().map(({ key_id }) => key_id);
    assert.deepEqual(await call(neverClaimed, "pull", { after: 0 }), { status: 401, result: { error: "invalid_auth" } });
    assert.deepEqual(await call(author, "send", { id: messageIds[0], digest }), { status: 409, result: { error: "expired_message" } });
    assert.deepEqual(fallbackKeys(), [["claimed", "record"], ["aged", ""]]);
    assert.deepEqual(fallbackClaims(), ["claimed", "aged"]);
    assert.deepEqual(await call(author, "send", { id: messageIds[2], digest }), { status: 409, result: { error: "expired_message" } });
    assert.deepEqual(await call(author, "send", { id: messageIds[5], digest }), { status: 200, result: { seq: 6, msg_id: messageIds[5] } });
    assert.deepEqual(sequences(), [1, 3, 4, 5, 6]);
    assert.equal(db.prepare("SELECT COUNT(*) AS count FROM deliveries WHERE seq = 2").get().count, 0);

    clock++;
    const recovered = await reviseDirectory(revokedRecipient, authority, "renew", 2, clock);
    assert.deepEqual(await restarted.directoryRequest("publish", origin, { directory: recovered }), { status: 200, result: { ok: true, version: 4 } });
    assert.deepEqual(fallbackKeys(), [["aged", ""]]);
    assert.deepEqual(fallbackClaims(), []);
    assert.deepEqual(await call(neverClaimed, "ack", { seq: 4 }), { status: 200, result: { ok: true } });
    assert.deepEqual(await call(neverClaimed, "pull", { after: 0 }), { status: 200, result: { seq: 5, expired: true } });
    assert.deepEqual(await call(neverClaimed, "ack", { seq: 5 }), { status: 200, result: { ok: true } });
    assert.deepEqual(await call(neverClaimed, "ack", { seq: 4 }), { status: 404, result: { error: "unknown_delivery" } });
    assert.deepEqual(sequences(), [5, 6]);

    const messageId = randomId();
    const expires = clock + 60;
    const { lastInsertRowid: seq } = insert.run(messageId, digest, expires);
    db.prepare("INSERT INTO deliveries VALUES (?,2,0,0)").run(seq);
    assert.deepEqual(await call(neverClaimed, "pull", { after: 6 }), { status: 200, result: { seq, wire: "wire" } });
    assert.deepEqual(await call(neverClaimed, "ack", { seq }), { status: 200, result: { ok: true } });
    const stored = db.prepare("SELECT wire FROM messages WHERE seq = ?");
    assert.equal(stored.get(seq).wire, "wire");
    assert.deepEqual(await call(neverClaimed, "pull", { after: 6 }), { status: 200, result: {} });
    clock = expires;
    assert.deepEqual(await call(author, "status", { id: messageId, digest }), { status: 409, result: { error: "expired_message" } });
    assert.equal(stored.get(seq).wire, null);
  });
});
