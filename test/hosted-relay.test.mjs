import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { isDeepStrictEqual } from "node:util";
import { MAX_OUTSTANDING_CLAIMS, MAX_ROOM_FALLBACK_CLAIMS, PrekeyPool } from "../relay/prekey-pool.mjs";
import { deliveryUsage } from "../relay/sql.mjs";
import { certificateMetadata, CLOCK_SKEW, MAX_HISTORICAL_AGE, signAdmin } from "../src/crypto/identity.ts";
import { generateSigningKeyPair } from "../src/crypto/mldsa.ts";
import { Receiver, sealSessions } from "../src/crypto/pairwise.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { generateKeyPair, XWING_SUITE } from "../src/crypto/xwing.ts";
import { createDirectory, deliveryRoom, directoryMembers, directoryVersion, MAX_DIRECTORY_INSTANCES, refreshDirectory, reviseDirectory, verifyDirectory } from "../src/directory.ts";
import { invite, signHostedRequest } from "../src/enrollment.ts";
import { authenticate, decode, encode, issue, issueWithAdmin, prove, readRoomManifest } from "../src/local.ts";
import { changeRoom, createRoom, verifyMembership } from "../src/membership.ts";
import { makeControl } from "../src/session-control.ts";

import { post, start } from "./fixtures/hosted-relay.mjs";
import { sqliteRoomContext } from "./fixtures/sqlite-room.mjs";

const now = () => Math.floor(Date.now() / 1000);
const randomId = () => encode(crypto.getRandomValues(new Uint8Array(16)));

async function loadWorker(t) {
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== "cloudflare:workers") return next(specifier, context);
      const mock = "export class DurableObject { constructor(ctx) { this.ctx = ctx; } }";
      return { url: `data:text/javascript,${encodeURIComponent(mock)}`, shortCircuit: true };
    },
  });
  t.after(() => hooks.deregister());
  return import("../relay/worker.mjs");
}

test("room request allowance counts only nonrevoked members of this room", async t => {
  const { roomRequestLimit } = await loadWorker(t);
  const peers = Array.from({ length: 128 }, () => ({ instanceId: decode(randomId()) }));
  const deniedInstanceIds = [];
  const room = { peers, trust: { revocations: { deniedInstanceIds } } };
  assert.equal(roomRequestLimit(room), 1440);
  deniedInstanceIds.push(...peers.slice(0, 28).map(peer => peer.instanceId));
  assert.equal(roomRequestLimit(room), 1200);
  const project = { ...room, membership: { members: peers.map((_, i) => i).slice(20, 100) } };
  assert.equal(roomRequestLimit(project), 72 * 12);
  project.membership.members.length = 65;
  assert.equal(roomRequestLimit(project), 720);
});

test("only the hosted root creates webhook tables with Worker version metadata", async (t) => {
  const { Room } = await loadWorker(t);
  const pin = "ab".repeat(32);
  const env = { DARKBAND_MASTER_SHA256: pin, DARKBAND_WORKER_VERSION: { id: "version" },
    ROOMS: { idFromName: name => name } };
  for (const name of [`hosted:${pin}`, `project:${pin}:example`]) {
    const db = new DatabaseSync(":memory:");
    t.after(() => db.close());
    const context = sqliteRoomContext(db);
    context.id = { equals: other => other === name };
    new Room(context, env);
    const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name LIKE 'webhook%'").all();
    assert.equal(tables.length, name.startsWith("hosted:") ? 3 : 0);
  }
});

test("pre-auth budgets ignore untrusted proxy headers and unknown room IDs across HTTP and events", async (t) => {
  const { Room, default: worker } = await loadWorker(t);
  const origin = "https://relay.example";
  const id = () => encode(crypto.getRandomValues(new Uint8Array(32)));
  const project = id();
  let clock = now();
  t.mock.method(Date, "now", () => clock * 1000);
  for (const flag of ["DARKBAND_STANDALONE_RELAY", "DARKBAND_LOOPBACK_RELAY"]) {
    const db = new DatabaseSync(":memory:");
    globalThis[flag] = true;
    try {
      const env = { DARKBAND_MASTER_SHA256: "ab".repeat(32), DARKBAND_RELAY_ORIGIN: origin };
      const room = new Room(sqliteRoomContext(db), env);
      env.ROOMS = { getByName: () => room };
      const attempt = (roomId, source, event = false) => {
        const headers = { "CF-Connecting-IP": source, "X-Forwarded-For": source };
        return worker.fetch(new Request(`${origin}/v1/${roomId}/${event ? "events" : "pull"}`, event
          ? { headers: { ...headers, Upgrade: "websocket" } }
          : { method: "POST", headers, body: "{}" }), env);
      };
      assert.equal((await attempt(id(), "192.0.2.1")).status, 400);
      db.exec("UPDATE request_rates SET count = 1439");
      assert.equal((await attempt(id(), "192.0.2.2", true)).status, 401);
      assert.equal((await attempt(id(), "192.0.2.3")).status, 429);
      assert.equal((await attempt(id(), "192.0.2.4", true)).status, 429);
      assert.equal(db.prepare("SELECT COUNT(*) AS n FROM request_rates").get().n, 1);
      db.prepare("INSERT INTO projects VALUES (?, '[]', 1)").run(project);
      assert.equal((await attempt(project, "192.0.2.1")).status, 400);
      clock += 60;
      assert.equal((await attempt(id(), "192.0.2.1")).status, 400);
      assert.equal(db.prepare("SELECT COUNT(*) AS n FROM request_rates").get().n, 1);
    } finally {
      delete globalThis[flag];
      db.close();
    }
  }
});

test("hosted pre-auth budgets isolate sources and bound shared coordinator work", async (t) => {
  let clock = Date.now();
  t.mock.method(Date, "now", () => clock);
  const { Room, default: worker } = await loadWorker(t);
  const origin = "https://relay.example";
  const pin = "ab".repeat(32);
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const env = { DARKBAND_MASTER_SHA256: pin };
  const room = new Room(sqliteRoomContext(db), env);
  env.ROOMS = { getByName: () => room };
  const sources = [];
  for (let i = 1; sources.length < 3; i++) {
    const source = `192.0.2.${i}`;
    const bucket = createHash("sha256").update(source).digest("base64url").slice(0, 2);
    if (!sources.some((entry) => entry.bucket === bucket)) sources.push({ source, bucket });
  }
  const attempt = async ({ source }) => {
    const response = await worker.fetch(new Request(`${origin}/v1/hosted/directory`, {
      method: "POST", headers: { "CF-Connecting-IP": source }, body: "{}",
    }), env);
    return [response.status, await response.json()];
  };
  const globalScope = "preauth:hosted:member:global";
  const count = db.prepare("SELECT count FROM request_rates WHERE scope = ?");
  assert.deepEqual(await attempt(sources[0]), [401, { error: "invalid_auth" }]);
  const sourceScope = `preauth:hosted:member:${sources[0].bucket}`;
  assert.equal(count.get(sourceScope).count, 1);
  assert.equal(count.get(globalScope).count, 1);
  db.prepare("UPDATE request_rates SET count = 240 WHERE scope = ?").run(sourceScope);
  for (const operation of ["enroll", "directory"]) {
    assert.deepEqual(await room.directoryRequest(operation, origin, {}, sources[0].source),
      { status: 429, result: { error: "request_rate_limited" } }, operation);
  }
  assert.equal(count.get(globalScope).count, 1);
  assert.deepEqual(await attempt(sources[1]), [401, { error: "invalid_auth" }]);
  assert.equal(count.get(globalScope).count, 2);
  db.prepare("UPDATE request_rates SET count = 600 WHERE scope = ?").run(globalScope);
  assert.deepEqual(await attempt(sources[2]), [429, { error: "request_rate_limited" }]);
  const admin = (op) => room.directoryRequest(op, origin, {}, sources[0].source);
  assert.equal((await admin("pending")).status, 401);
  db.prepare("UPDATE request_rates SET count = 60 WHERE scope = ?").run(`preauth:hosted:admin:${sources[0].bucket}`);
  for (const op of ["pending", "publish", "claim-rotation", "rotation-base", "recovery", "deny"]) {
    assert.equal((await admin(op)).status, 429, op);
  }
  assert.equal(count.get("preauth:hosted:admin:global").count, 1);
  db.prepare("UPDATE request_rates SET count = 120 WHERE scope = ?").run("preauth:hosted:admin:global");
  assert.equal((await room.directoryRequest("publish", origin, {}, sources[1].source)).status, 429);
  assert.equal((await admin("monitor")).status, 404);
  db.prepare("UPDATE request_rates SET count = 60 WHERE scope = ?").run("preauth:hosted:monitor:global");
  assert.equal((await admin("monitor")).status, 429);

  clock += 60000;
  globalThis.DARKBAND_STANDALONE_RELAY = true;
  try {
    env.DARKBAND_RELAY_ORIGIN = origin;
    assert.equal((await attempt(sources[0]))[0], 401);
    db.prepare("UPDATE request_rates SET count = 599 WHERE scope = ?").run(globalScope);
    assert.equal((await attempt(sources[1]))[0], 401);
    assert.equal((await attempt(sources[2]))[0], 429);
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM request_rates").get().n, 1);
  } finally {
    delete globalThis.DARKBAND_STANDALONE_RELAY;
  }
});

test("human-first publication binds the pending owner to the inviting administrator certificate", async (t) => {
  const { Room } = await loadWorker(t);
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const [master, admin, revoker, human] = Array.from({ length: 4 }, () => generateSigningKeyPair());
  const pin = createHash("sha256").update(master.publicKey).digest("hex");
  const worker = new Room(sqliteRoomContext(db), { DARKBAND_MASTER_SHA256: pin });
  const origin = "https://relay.example.com";
  const at = now();
  const certificate = () => signAdmin(master.privateSeed, {
    publicKey: admin.publicKey, serial: decode(randomId()), validFrom: at - CLOCK_SKEW, expiresAt: at + 365 * 86400,
  });
  const issuer = await certificate();
  const grant = { master: encode(master.publicKey), relay: origin, agentId: randomId(), instanceId: randomId(),
    nonce: randomId(), expiresAt: at + 600, name: "alice", kind: "human" };
  const proof = prove(grant, human.privateSeed, at);
  async function enroll(candidate, key) {
    const body = JSON.stringify({ invite: invite(candidate.grant, admin.privateSeed, encode(issuer), true), proof: candidate });
    const auth = await signHostedRequest("enroll", body, key.privateSeed, at);
    return worker.directoryRequest("enroll", origin, { body, auth });
  }
  async function publish(cert) {
    const manifest = await issueWithAdmin(cert, admin.privateSeed, revoker.privateSeed, [grant], [proof], at, 0, undefined, false, true);
    const directory = await createDirectory(manifest, { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) }, at);
    return worker.directoryRequest("publish", origin, { directory });
  }
  assert.deepEqual(await enroll(proof, human), { status: 200, result: { status: "pending" } });
  // Same signing key, different certificate serial. A rejected publication must leave the proof usable.
  assert.deepEqual(await publish(await certificate()), { status: 403, result: { error: "invalid_invite" } });
  assert.deepEqual(await publish(issuer), { status: 200, result: { ok: true, version: 1 } });
  const other = generateSigningKeyPair();
  const second = { ...grant, name: "bob", agentId: randomId(), instanceId: randomId(), nonce: randomId() };
  assert.deepEqual(await enroll(prove(second, other.privateSeed, at), other),
    { status: 403, result: { error: "enrollment_closed" } });
});

test("hosted enrollment is pinned, single-use and published atomically with directory state", { timeout: 60000 }, async (t) => {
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
  const largeDirectory = { directory: { ...initialDirectory, body: "A".repeat(1024 * 1024) } };
  assert.deepEqual(await hosted("publish", largeDirectory), [400, { error: "invalid_directory" }]);
  assert.deepEqual(await hosted("directory", largeDirectory), [413, { error: "request_too_large" }]);
  const adminCert = readRoomManifest(initialDirectory.manifest).data.admin;
  const founder = member();
  const grant = { ...founder.grant, name: "founder", kind: "human" };
  const owner = { key: founder.key, invite: invite(grant, admin.privateSeed, adminCert, true),
    proof: prove(grant, founder.key.privateSeed, enrolledAt) };
  const { owner: marker, ...stripped } = owner.invite;
  assert.deepEqual(await enroll({ ...owner, invite: stripped }), [400, { error: "invalid_invite" }]);
  assert.deepEqual(await enroll({ ...owner, invite: invite(grant, admin.privateSeed, adminCert) }),
    [403, { error: "enrollment_closed" }]);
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
  const recovery = await signed("recovery", { adminCert }, admin);
  assert.deepEqual(await hosted("recovery", await signed("recovery", { adminCert }, author.key)), unauthorized);
  assert.deepEqual(await hosted("recovery", await signed("rotation-base", { adminCert }, admin)), unauthorized);
  assert.deepEqual(await hosted("recovery", recovery), [200, { directory: initialDirectory }]);
  assert.deepEqual(await hosted("recovery", recovery), replay);
  const denialLookup = { adminCert, instances: [denied.grant.instanceId, neverClaimed.grant.instanceId] };
  assert.deepEqual(await hosted("recovery", await signed("recovery", denialLookup, author.key)), unauthorized);
  assert.deepEqual(await adminCall("recovery", denialLookup), [200, { directory: initialDirectory, denied: [denied.grant.instanceId] }]);
  assert.deepEqual(await adminCall("recovery", { adminCert, instances: [neverClaimed.grant.instanceId] }),
    [200, { directory: initialDirectory, denied: [] }]);
  assert.deepEqual(await adminCall("recovery", { adminCert, instances: Array(MAX_DIRECTORY_INSTANCES + 1).fill(randomId()) }),
    [400, { error: "invalid_request" }]);
  assert.deepEqual(await enroll(owner), [403, { error: "enrollment_closed" }]);
  assert.deepEqual(await enroll(author), [200, { status: "approved", directory: initialDirectory }]);
  const joining = member();
  const sibling = { ...joining.grant, agentId: reviewer.grant.agentId };
  const enrollment = (grant) => enroll({
    key: joining.key, invite: invite(grant, admin.privateSeed, adminCert), proof: prove(grant, joining.key.privateSeed, enrolledAt),
  });
  assert.deepEqual(await enrollment({ ...sibling, coHosted: true }), [403, { error: "co_hosting_disabled" }]);
  assert.deepEqual(await enrollment(sibling), [200, { status: "pending" }]);
  const delegated = grant => invite(grant, admin.privateSeed, adminCert);
  const waiting = Array.from({ length: 123 }, () => delegated({ ...sibling, nonce: randomId(), instanceId: randomId() }));
  const batch = [delegated(sibling), ...waiting];
  const [pendingStatus, { proofs: [submitted] }] = await adminCall("pending", { invites: [batch[0]], adminCert });
  assert.equal(pendingStatus, 200);
  assert.deepEqual(submitted.grant, sibling);
  for (let i = 0; i < batch.length; i += 16) {
    const invites = batch.slice(i, i + 16);
    assert.deepEqual(await adminCall("pending", { invites, adminCert }), [200, {
      proofs: invites.map((_, index) => i + index === 0 ? submitted : null),
    }]);
  }
  for (const invites of [batch.slice(0, 17), [batch[0], batch[0]], [batch[0], author.invite]]) {
    assert.deepEqual(await adminCall("pending", { invites, adminCert }), [400, { error: "invalid_invites" }]);
  }
  assert.deepEqual(await adminCall("deny", { invites: batch.slice(0, 2), target: 0, adminCert }),
    [400, { error: "invalid_invites" }]);
  assert.deepEqual(await adminCall("pending", { invites: [batch[0], { ...batch[1], signature: batch[0].signature }], adminCert }),
    [400, { error: "invalid_invite" }]);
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
  const human = { ...neverClaimed.grant, kind: "human", name: "alice" };
  assert.deepEqual(await enroll({
    key: neverClaimed.key, invite: invite(human, admin.privateSeed, adminCert), proof: prove(human, neverClaimed.key.privateSeed, now()),
  }), [403, { error: "human_participation_disabled" }]);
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

  const pullPath = `/v1/${initial.id}/pull`;
  const pullBody = JSON.stringify({ after: 0 });
  const pullAuth = await authenticate(pullPath, pullBody, reviewer.grant.instanceId, reviewer.key.privateSeed, now());
  const replayablePull = () => post(origin, pullPath, { auth: pullAuth, body: pullBody });
  assert.deepEqual(await replayablePull(), [200, { seq: 1, wire }]);
  const port = new URL(origin).port;
  await server.stop();
  server = await start(profile, pin, port);
  assert.deepEqual(await hosted("directory", directoryAccess), replay);
  assert.deepEqual(await replayablePull(), [409, { error: "replay" }]);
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
  const report = { state: "listening", epoch: 1 };
  assert.deepEqual(await roomCall(author, "presence", report), blocked);
  assert.deepEqual(await roomCall(reviewer, "presence", report), [200, { ok: true }]);
  const [presenceStatus, presenceSnapshot] = await roomCall(author, "presence", {});
  assert.equal(presenceStatus, 200);
  assert.deepEqual(presenceSnapshot.reports.map(({ instance_id, state }) => [instance_id, state]), [[instance, "listening"]]);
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

  const { Room, default: worker } = await loadWorker(t);
  const health = (url, env) => worker.fetch(new Request(`${url}/health`), env);
  assert.equal((await health(origin, {})).status, 503);
  assert.equal((await health("https://relay.example", { DARKBAND_MASTER_SHA256: `${pin}\n` })).status, 503);
  assert.equal((await health(origin, { DARKBAND_MASTER_SHA256: pin })).status, 403);
  const healthy = await health("https://relay.example", { DARKBAND_MASTER_SHA256: pin });
  assert.equal(healthy.status, 200);
  assert.deepEqual(await healthy.json(), { ok: true, version: "dev", compatibility: 1 });
  const versioned = await health("https://relay.example", {
    DARKBAND_MASTER_SHA256: pin, DARKBAND_WORKER_VERSION: { id: "test-version" },
  });
  assert.deepEqual(await versioned.json(), { ok: true, version: "dev", compatibility: 1, workerVersionId: "test-version" });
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
  const roomContext = (db) => sqliteRoomContext(db, { beforeTransaction: () => beforeTransaction?.() });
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
  async function authenticatedRequest(action, input, target = room) {
    const path = `/v1/${initial.id}/${action}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, author.grant.instanceId, author.key.privateSeed, now());
    return target.request(path, origin, { auth, body });
  }
  await t.test("rotating webhooks cannot bypass the instance test budget", async () => {
    const context = roomContext(db);
    context.id = { equals: name => name === `hosted:${pin}` };
    const root = new Room(context, { ...roomEnv, DARKBAND_WORKER_VERSION: { id: "version" }, ROOMS: { idFromName: name => name } });
    const hook = action => authenticatedRequest("webhook", action === "add"
      ? { action, url: "https://bot.example.com/wake", secret: encode(crypto.getRandomValues(new Uint8Array(32))) } : { action }, root);
    for (const status of [200, 200, 429]) {
      assert.equal((await hook("add")).status, 200);
      const result = await hook("test");
      assert.equal(result.status, status);
      if (status === 429) assert.equal(result.result.error, "webhook_test_limited");
      assert.equal((await hook("remove")).status, 200);
    }
  });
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
  const handshake = (auth, source = "192.0.2.1") => new Request(origin + events, { headers: {
    upgrade: "websocket",
    "cf-connecting-ip": source,
    "sec-websocket-protocol": `darkband.v1, ${encode(Buffer.from(JSON.stringify(auth)))}`,
  } });
  clock = activeAt;
  const socketAuth = await authenticate(events, "", author.grant.instanceId, author.key.privateSeed, clock);
  const limited = await room.fetch(handshake(socketAuth));
  assert.deepEqual([limited.status, await limited.json()], [429, { error: "instance_rate_limited" }]);
  db.prepare("UPDATE request_rates SET count = 1440 WHERE scope LIKE 'preauth:root:%'").run();
  const attemptLimited = await room.fetch(handshake(socketAuth));
  assert.deepEqual([attemptLimited.status, await attemptLimited.json()], [429, { error: "request_rate_limited" }]);
  rate.run(author.grant.instanceId, window, 239);
  rate.run(initial.id, window, 720);
  const limitedRoom = await room.fetch(handshake(socketAuth, "192.0.2.2"));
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

  for (const renewalFirst of [false, true]) {
    await t.test(`competing publication commits ${renewalFirst ? "renewal" : "revocation"} first`, async (t) => {
      clock = activeAt;
      const db = new DatabaseSync(":memory:");
      t.after(() => db.close());
      const context = sqliteRoomContext(db);
      const relay = new Room(context, roomEnv);
      db.prepare("INSERT INTO room VALUES (1, ?)").run(JSON.stringify(initialDirectory.manifest));
      db.prepare("INSERT INTO directory VALUES (1, 1, ?, ?)").run(origin, JSON.stringify(initialDirectory));
      const publish = (directory) => relay.directoryRequest("publish", origin, { directory });
      const accepted = (directory) => ({ status: 200, result: { ok: true, version: directoryVersion(directory) } });
      const renewal = await reviseDirectory(initialDirectory, authority, "renew", 1, clock);
      const denial = await reviseDirectory(initialDirectory, authority, "revoke", 1, clock);
      const [first, second] = renewalFirst ? [renewal, denial] : [denial, renewal];
      assert.deepEqual(await Promise.all([publish(first), publish(second)]),
        [accepted(first), { status: 409, result: { error: "directory_rollback" } }]);

      const pull = async (instance, member) => instance.request(pullPath, origin, {
        body: pullBody, auth: await authenticate(pullPath, pullBody, member.grant.instanceId, member.key.privateSeed, clock),
      });
      const denied = { status: 401, result: { error: "invalid_auth" } };
      const current = renewalFirst ? await reviseDirectory(renewal, authority, "revoke", 1, clock) : denial;
      if (renewalFirst) {
        assert.deepEqual(await pull(relay, reviewer), { status: 200, result: {} });
        assert.deepEqual(await publish(current), accepted(current));
      }
      assert.deepEqual(await pull(relay, reviewer), denied);
      await assert.rejects(reviseDirectory(current, authority, "renew", 1, clock), /denied instance/);
      const revoked = await verifyDirectory(current, pin, clock);
      const { revokedSerials } = revoked.trust.revocations;
      assert.equal(revokedSerials.length, renewalFirst ? 2 : 1);
      if (!renewalFirst) return;

      clock = Math.max(...revokedSerials.map(({ expiresAt }) => expiresAt)) + MAX_HISTORICAL_AGE + 2 * CLOCK_SKEW;
      const pruned = await reviseDirectory(current, authority, "renew", 0, clock);
      const { revocations } = (await verifyDirectory(pruned, pin, clock, current)).trust;
      assert.deepEqual(revocations.revokedSerials, []);
      assert.deepEqual(revocations.deniedInstanceIds.map(encode), [reviewer.grant.instanceId]);
      assert.deepEqual(await publish(pruned), accepted(pruned));
      await assert.rejects(reviseDirectory(pruned, authority, "renew", 1, clock), /denied instance/);

      const unseenRevocation = await reviseDirectory(renewal, authority, "renew", 1, clock);
      const staleClient = await reviseDirectory(unseenRevocation, authority, "renew", 0, clock);
      const attemptedPublication = await reviseDirectory(staleClient, authority, "refresh", undefined, clock);
      assert.ok(directoryVersion(attemptedPublication) > directoryVersion(pruned));
      await verifyDirectory(attemptedPublication, pin, clock);
      assert.deepEqual(await publish(attemptedPublication), { status: 400, result: { error: "invalid_directory" } });
      const restarted = new Room(context, roomEnv);
      assert.deepEqual(await pull(restarted, reviewer), denied);
      assert.deepEqual(await pull(restarted, author), { status: 200, result: {} });
    });
  }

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

async function hostedAlarmRoom(t, { allowCoHosted = false, allowHumans = false, fallbackDays = 0, ...faults } = {}) {
  const { Room } = await loadWorker(t);
  let clock = now() * 1000 + 750;
  t.mock.method(Date, "now", () => clock);
  const origin = "https://relay.example.com";
  const [master, admin, revoker, ...peers] = Array.from({ length: 3 + (faults.memberCount ?? 2) }, () => generateSigningKeyPair());
  const pin = createHash("sha256").update(master.publicKey).digest("hex");
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay: origin, agentId: randomId(), instanceId: randomId(), nonce: randomId(), expiresAt: now() + 600,
  }));
  const proofs = grants.map((grant, i) => prove(grant, peers[i].privateSeed, now()));
  const validFrom = now() - CLOCK_SKEW;
  const adminCert = await signAdmin(master.privateSeed, {
    publicKey: admin.publicKey, serial: decode(randomId()), validFrom, expiresAt: validFrom + 365 * 86400,
  });
  const manifest = await issueWithAdmin(adminCert, admin.privateSeed, revoker.privateSeed, grants, proofs, now(), fallbackDays,
    undefined, allowCoHosted, allowHumans);
  const directory = await createDirectory(manifest, authority, now());
  const room = await verifyDirectory(directory, pin, now());
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const sockets = [];
  const context = sqliteRoomContext(db, {
    sockets, beforeCommit: () => faults.beforeCommit?.(db), sync: () => faults.sync?.(),
  });
  const reopen = () => new Room(context, { DARKBAND_MASTER_SHA256: pin, ROOMS: faults.rooms });
  let worker = reopen();
  db.prepare("INSERT INTO room VALUES (1, ?)").run(JSON.stringify(manifest));
  db.prepare("INSERT INTO directory VALUES (1, 1, ?, ?)").run(origin, JSON.stringify(directory));
  async function request(path, envelope) {
    const { status, result } = await worker.request(path, origin, envelope);
    return [status, result];
  }
  async function call(caller, operation, input, target = room, ts = now()) {
    const path = `/v1/${target.id}/${operation}`;
    const body = JSON.stringify(input);
    const auth = await authenticate(path, body, grants[caller].instanceId, peers[caller].privateSeed, ts);
    return request(path, { auth, body });
  }
  async function stage(expiry, target = room) {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    secretKey.fill(0);
    const record = await signPrekey(publicKey, "one-time", now(), now() + 600, peers[1].privateSeed);
    assert.deepEqual(await call(1, "publish", { manifest, records: [encode(record)] }, target), [200, { ok: true, available: 1 }]);
    const msg_id = randomId();
    const epoch = target.membership?.epoch;
    assert.deepEqual(await call(0, "claim", { id: msg_id, ...(epoch ? { epoch } : {}) }, target), [200, { record: encode(record) }]);
    const pair = { room: decode(target.id), epoch: epoch ?? 1, strict: true, sender: room.peers[0], recipient: room.peers[1], prekey: record };
    const { wire, states: [session] } = await sealSessions(target.trust, [{ pair, acknowledged: false }],
      peers[0].privateSeed, "durable ciphertext", now(), expiry, decode(msg_id));
    return { wire, msg_id, session };
  }
  const priorPair = Object.getOwnPropertyDescriptor(globalThis, "WebSocketPair");
  globalThis.WebSocketPair = class {
    constructor() {
      let attachment;
      const server = {
        readyState: WebSocket.OPEN, sends: [], attempts: 0, failures: 0,
        deserializeAttachment: () => attachment,
        serializeAttachment(value) { attachment = value; },
        close(code) { this.closeCode = code; this.readyState = WebSocket.CLOSED; },
        send(data) {
          this.attempts++;
          if (this.failures > 0) { this.failures--; throw new Error("Test wake send failure"); }
          this.sends.push(data);
        },
      };
      this[0] = { server };
      this[1] = server;
    }
  };
  t.after(() => {
    if (priorPair) Object.defineProperty(globalThis, "WebSocketPair", priorPair);
    else delete globalThis.WebSocketPair;
  });
  // Node's Response does not support the Workers WebSocket upgrade response.
  t.mock.property(globalThis, "Response", class extends Response {
    constructor(body, init) {
      if (init?.status === 101) return { status: init.status, webSocket: init.webSocket };
      super(body, init);
    }
  });
  async function subscribe(caller) {
    const path = `/v1/${room.id}/events`;
    const auth = await authenticate(path, "", grants[caller].instanceId, peers[caller].privateSeed, now());
    const response = await worker.fetch(new Request(origin + path, { headers: {
      upgrade: "websocket", "sec-websocket-protocol": `darkband.v1, ${encode(Buffer.from(JSON.stringify(auth)))}`,
    } }));
    assert.equal(response.status, 101);
    return response.webSocket.server;
  }
  return {
    admin, authority, db, directory, grants, peers, pin, room, call, request, stage, subscribe,
    async hosted(operation, input, signer) {
      const body = JSON.stringify(input);
      const auth = await signHostedRequest(operation, body, signer.privateSeed, now());
      const { status, result } = await worker.directoryRequest(operation, origin, { body, auth });
      return [status, result];
    },
    scheduled: () => context.storage.getAlarm(),
    projectNotify: (...args) => worker.projectNotify(...args),
    async close(socket) {
      if (socket.readyState !== WebSocket.CLOSED) socket.close(1000);
      await worker.webSocketClose(socket, 1000, "", true);
    },
    error: (socket) => worker.webSocketError(socket, new Error("Test abrupt socket failure")),
    async restart() { worker = reopen(); await context.ready(); },
    publish: (directory) => worker.directoryRequest("publish", origin, { directory }),
    advance(seconds) { clock = seconds * 1000; },
    async alarm() {
      const at = context.storage.getAlarm();
      assert.ok(at !== null && at >= clock, "Expected a scheduled alarm");
      clock = at;
      await context.runAlarm(worker);
    },
  };
}

test("hosted project membership rejects expired targets while the signer remains current", async (t) => {
  const { authority, directory, room, peers, call, advance, publish } = await hostedAlarmRoom(t, { memberCount: 3 });
  const seed = peers[0].privateSeed;
  const submit = (log) => call(0, "membership", { log });
  const privateLog = await createRoom(room, 0, [0, 1], seed);
  const shared = await createRoom(room, 0, [0, 1, 2], seed);
  for (const log of [privateLog, shared]) {
    assert.deepEqual(await submit(log), [200, { ok: true, id: (await verifyMembership(room, log)).id, epoch: 1 }]);
  }
  const add = await changeRoom(room, privateLog, 0, "add", 2, seed);
  const promote = await changeRoom(room, shared, 0, "promote", 2, seed);
  const expiry = certificateMetadata(room.peers[2].chain.instance).expiresAt;
  advance(expiry);
  const renewed = await reviseDirectory(directory, authority, "renew", 0, expiry);
  assert.deepEqual(await publish(renewed), { status: 200, result: { ok: true, version: 2 } });
  for (const log of [add, promote]) assert.deepEqual(await submit(log), [403, { error: "invalid_member" }]);
});

test("the relay rejects skipped delegated revisions without preventing offline catch-up", async (t) => {
  const { authority, directory, pin, publish, advance } = await hostedAlarmRoom(t);
  const first = await refreshDirectory(directory, authority.revokerSeed, pin, now());
  const second = await refreshDirectory(first, authority.revokerSeed, pin, now());
  assert.deepEqual(await publish(second), { status: 400, result: { error: "invalid_directory" } });
  assert.deepEqual(await publish(first), { status: 200, result: { ok: true, version: 2 } });
  assert.deepEqual(await publish(second), { status: 200, result: { ok: true, version: 3 } });
  await verifyDirectory(second, pin, now(), directory);

  const pending = await refreshDirectory(second, authority.revokerSeed, pin, now());
  advance(now() + 86400);
  const replacement = await refreshDirectory(pending, authority.revokerSeed, pin, now());
  assert.deepEqual(await publish(replacement), { status: 200, result: { ok: true, version: 5 } });
});

test("an abandoned one-time claim survives restart and leaves a fingerprint until retirement", async (t) => {
  const { authority, call, db, directory, peers, room, advance, publish, restart } = await hostedAlarmRoom(t);
  const start = now();
  const expires = start + 900;
  const retryCutoff = expires + 30 * 86400;
  const { publicKey } = generateKeyPair(XWING_SUITE);
  const sign = (key, from, until) => signPrekey(key, "one-time", from, until, peers[1].privateSeed).then(encode);
  const record = await sign(publicKey, start, expires);
  const refill = (bundle, timestamp) => call(1, "publish", { manifest: directory.manifest, records: [bundle] }, room, timestamp);
  const claim = (id) => call(0, "claim", { id, sessions: [] });
  const id = randomId();
  const owner = encode(room.peers[1].instanceId);
  assert.deepEqual(await refill(record), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await claim(id), [200, { records: [{ instance: owner, record }] }]);
  advance(start + 2 * CLOCK_SKEW);
  await restart();
  assert.deepEqual(await refill(record), [200, { ok: true, available: 0 }]);
  assert.deepEqual(await claim(randomId()), [409, { error: "pending" }]);
  assert.deepEqual(await claim(id), [200, { records: [{ instance: owner, record }] }]);

  advance(expires);
  assert.deepEqual(await claim(id), [409, { error: "expired_claim" }]);
  const fingerprint = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", publicKey)));
  const keyRow = () => ({ ...db.prepare("SELECT record, claimant, message_id FROM prekeys WHERE owner = 1 AND key_id = ?")
    .get(fingerprint) });
  assert.deepEqual(keyRow(), { record: "", claimant: 0, message_id: id });
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM messages").get().count, 0);

  advance(retryCutoff - 1);
  // Both instance certificates have expired by this retention boundary.
  const senderRenewed = await reviseDirectory(directory, authority, "renew", 0, now());
  const renewed = await reviseDirectory(senderRenewed, authority, "renew", 1, now());
  assert.deepEqual(await publish(renewed), { status: 200, result: { ok: true, version: directoryVersion(renewed) } });
  assert.deepEqual(await refill(record, retryCutoff), [200, { ok: true, available: 0 }]);
  assert.deepEqual(keyRow(), { record: "", claimant: 0, message_id: id });
  advance(retryCutoff);
  assert.deepEqual(await refill(record, retryCutoff - 1), [400, { error: "expired_prekey" }]);
  assert.deepEqual(keyRow(), { record: "", claimant: null, message_id: null });
  const replay = await sign(publicKey, now(), now() + 600);
  assert.deepEqual(await refill(replay), [409, { error: "prekey_conflict" }]);
  const fresh = await sign(generateKeyPair(XWING_SUITE).publicKey, now(), now() + 600);
  assert.deepEqual(await refill(fresh), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await claim(randomId()), [200, { records: [{ instance: owner, record: fresh }] }]);

  const revoked = await reviseDirectory(renewed, authority, "revoke", 1, now());
  assert.deepEqual(await publish(revoked), { status: 200, result: { ok: true, version: directoryVersion(revoked) } });
  assert.deepEqual(keyRow(), {});
  assert.deepEqual(await refill(fresh), [401, { error: "invalid_auth" }]);
});

test("refill wakes start below 20 available keys and rearm only after replenishment", async (t) => {
  const { call, directory, peers, subscribe } = await hostedAlarmRoom(t);
  const listener = await subscribe(1);
  const publish = async (count, available) => {
    const records = await Promise.all(Array.from({ length: count }, async () => {
      const { publicKey } = generateKeyPair(XWING_SUITE);
      return encode(await signPrekey(publicKey, "one-time", now(), now() + 600, peers[1].privateSeed));
    }));
    assert.deepEqual(await call(1, "publish", { manifest: directory.manifest, records }),
      [200, { ok: true, available }]);
  };
  const claim = async () => assert.equal((await call(0, "claim", { id: randomId() }))[0], 200);
  await publish(21, 21);
  await claim();
  assert.deepEqual(listener.sends, []);
  await claim();
  assert.deepEqual(listener.sends, ["wake"]);
  await claim();
  await publish(1, 19);
  await claim();
  assert.deepEqual(listener.sends, ["wake"]);
  await publish(2, 20);
  await claim();
  assert.deepEqual(listener.sends, ["wake", "wake"]);
});

test("one sender cannot reserve a recipient's one-time pool without accepted sends", async (t) => {
  const { call, db, directory, peers, room, subscribe, advance, restart } = await hostedAlarmRoom(t, { memberCount: 3 });
  const started = now();
  const nextWindow = (Math.floor(started / 600) + 1) * 600;
  advance(nextWindow - 1);
  const recipient = encode(room.peers[2].instanceId);
  const listener = await subscribe(2);
  const keys = await Promise.all(Array.from({ length: MAX_OUTSTANDING_CLAIMS + 2 }, async () => {
    const { publicKey } = generateKeyPair(XWING_SUITE);
    const record = encode(await signPrekey(publicKey, "one-time", now(), started + 900, peers[2].privateSeed));
    const keyId = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", publicKey)));
    return { keyId, record };
  }));
  assert.deepEqual(await call(2, "publish", { manifest: directory.manifest, records: keys.map(({ record }) => record) }),
    [200, { ok: true, available: keys.length }]);
  const claim = (caller, id) => call(caller, "claim", { id, sessions: [] });
  const claimed = await Promise.all(Array.from({ length: MAX_OUTSTANDING_CLAIMS }, async () => {
    const id = randomId();
    const response = await claim(0, id);
    assert.equal(response[0], 200);
    return { id, record: response[1].records[1].record };
  }));
  assert.equal(new Set(claimed.map(({ record }) => record)).size, MAX_OUTSTANDING_CLAIMS);
  assert.deepEqual(listener.sends, ["wake"]);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM prekeys WHERE owner = 2 AND claimant IS NULL").get().count, 2);

  await restart();
  assert.deepEqual(await claim(0, randomId()), [429, { error: "claim_rate_limited" }]);
  advance(nextWindow);
  assert.deepEqual(await claim(0, randomId()), [429, { error: "claim_rate_limited" }]);
  const honest = await claim(1, randomId());
  assert.equal(honest[0], 200);
  assert.equal(honest[1].records[1].instance, recipient);

  const committed = claimed[0];
  const retry = await claim(0, committed.id);
  assert.equal(retry[0], 200);
  assert.equal(retry[1].records[1].record, committed.record);
  const pair = { room: decode(room.id), epoch: 1, strict: true, sender: room.peers[0],
    recipient: room.peers[2], prekey: decode(committed.record) };
  const { wire, states: [state] } = await sealSessions(room.trust, [{ pair, acknowledged: false }], peers[0].privateSeed,
    "committed claim", now(), now() + 120, decode(committed.id));
  const accepted = await call(0, "send", { wire });
  assert.equal(accepted[0], 200);
  assert.equal(accepted[1].msg_id, committed.id);
  const acceptedId = randomId();
  const continuation = await call(0, "claim", { id: acceptedId, sessions: [{ instance: recipient,
    session_id: state.sessionId, next: state.next }] });
  assert.equal(continuation[0], 200);
  const next = await sealSessions(room.trust, [{ pair, state, acknowledged: false }], peers[0].privateSeed,
    "accepted before claim", now(), now() + 120, decode(acceptedId));
  assert.equal((await call(0, "send", { wire: next.wire }))[0], 200);
  assert.deepEqual(await claim(0, acceptedId), [409, { error: "message_conflict" }]);
  const replacement = await claim(0, randomId());
  assert.equal(replacement[0], 200);
  assert.notEqual(replacement[1].records[1].record, committed.record);
  const committedKey = keys.find(({ record }) => record === committed.record).keyId;
  assert.equal(db.prepare("SELECT claimant FROM prekeys WHERE owner = 2 AND key_id = ?").get(committedKey).claimant, 0);
});

test("fallback claims are bounded while retries and accepted sends remain available", async (t) => {
  assert.equal(MAX_ROOM_FALLBACK_CLAIMS, 9_920);
  const { advance, call, db, directory, peers, room } = await hostedAlarmRoom(t, { memberCount: 3, fallbackDays: 1 });
  const { publicKey } = generateKeyPair(XWING_SUITE);
  const expires = now() + 900;
  const record = encode(await signPrekey(publicKey, "fallback", now(), expires, peers[1].privateSeed));
  const keyId = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", publicKey)));
  assert.deepEqual(await call(1, "publish", { manifest: directory.manifest, records: [record] }),
    [200, { ok: true, available: 0 }]);
  const claim = (caller, id) => call(caller, "claim", { id, sessions: [] });
  const ids = Array.from({ length: MAX_OUTSTANDING_CLAIMS }, randomId);
  for (const id of ids) assert.equal((await claim(0, id))[0], 200);
  assert.equal((await claim(0, ids[0]))[0], 200);
  assert.deepEqual(await claim(0, randomId()), [429, { error: "claim_rate_limited" }]);

  const pair = { room: decode(room.id), epoch: 1, strict: false, sender: room.peers[0],
    recipient: room.peers[1], prekey: decode(record) };
  const { wire } = await sealSessions(room.trust, [{ pair, acknowledged: false }], peers[0].privateSeed,
    "accepted fallback", now(), now() + 120, decode(ids[0]));
  assert.equal((await call(0, "send", { wire }))[0], 200);
  assert.equal((await claim(0, randomId()))[0], 200);
  const unsent = `NOT EXISTS (SELECT 1 FROM messages
    WHERE messages.sender = fallback_claims.sender AND messages.msg_id = fallback_claims.message_id)`;
  const count = db.prepare(`SELECT COUNT(*) AS count FROM fallback_claims WHERE ${unsent}`).get().count;
  assert.equal(count, MAX_OUTSTANDING_CLAIMS);

  // Expired claims free the pair quota but count toward the room cap until pruned.
  advance(expires);
  const next = encode(await signPrekey(generateKeyPair(XWING_SUITE).publicKey, "fallback", now(), now() + 900, peers[1].privateSeed));
  assert.equal((await call(1, "publish", { manifest: directory.manifest, records: [next] }))[0], 200);
  assert.equal((await claim(0, randomId()))[0], 200);

  const insert = db.prepare("INSERT INTO fallback_claims VALUES (?,?,?,?,?)");
  db.exec("BEGIN");
  try {
    for (let i = count + 1; i < MAX_ROOM_FALLBACK_CLAIMS; i++) insert.run(99, `room-cap-${i}`, 1, keyId, expires);
    db.exec("COMMIT");
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
  assert.equal(db.prepare(`SELECT COUNT(*) AS count FROM fallback_claims WHERE ${unsent}`).get().count,
    MAX_ROOM_FALLBACK_CLAIMS);
  assert.deepEqual(await claim(2, randomId()), [429, { error: "claim_rate_limited" }]);
});

test("revoked senders retain only fallback claims backed by accepted messages", (t) => {
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const context = sqliteRoomContext(db);
  const pool = new PrekeyPool(context.storage);
  db.exec(`CREATE TABLE messages (sender INTEGER NOT NULL, msg_id TEXT NOT NULL, UNIQUE (sender,msg_id));
    INSERT INTO prekeys (owner,key_id,record,valid_from,expires,fallback) VALUES (1,'fallback','record',0,100,1);
    INSERT INTO fallback_claims VALUES (0,'pending',1,'fallback',100), (0,'accepted',1,'fallback',100);
    INSERT INTO messages VALUES (0,'accepted')`);
  pool.pruneDenied(0, 1);
  const claims = db.prepare("SELECT message_id FROM fallback_claims ORDER BY message_id").all();
  assert.deepEqual(claims.map(({ message_id }) => message_id), ["accepted"]);
});

test("a hosted room reuses a 25-hour session through exhaustion, rekeys on refill, and enforces the age cutoff", async (t) => {
  const { authority, call, directory, peers, pin, room, stage, advance, publish } = await hostedAlarmRoom(t);
  const opening = await stage(now() + 120);
  assert.deepEqual(await call(0, "send", { wire: opening.wire }), [200, { seq: 1, msg_id: opening.msg_id }]);
  const [sender, recipient] = room.peers.map(({ instanceId }) => encode(instanceId));
  const ack = makeControl("ack", { room: room.id, sender, recipient, session_id: opening.session.sessionId,
    iat: now(), exp: now() + 600 }, peers[1].privateSeed);
  assert.deepEqual(await call(1, "session-ack", ack), [200, { ok: true }]);
  const claim = (id, state, acknowledged = false) => call(0, "claim", { id, sessions: [{ instance: recipient,
    session_id: state.sessionId, next: state.next, ...(acknowledged ? { acknowledged: true } : {}) }] });

  advance(opening.session.openedAt + 25 * 3600);
  const current = await reviseDirectory(directory, authority, "refresh", undefined, now());
  assert.equal((await publish(current)).status, 200);
  const view = await verifyDirectory(current, pin, now(), directory);
  const pair = { room: decode(view.id), epoch: 1, strict: true, sender: view.peers[0], recipient: view.peers[1] };
  const one = randomId();
  assert.deepEqual(await claim(one, opening.session, true), [200, { records: [
    { instance: recipient, session_id: opening.session.sessionId },
  ] }]);
  const seal = (id, prekey, state, acknowledged) => sealSessions(view.trust, [{ pair: { ...pair, prekey }, state, acknowledged }],
    peers[0].privateSeed, "session through exhaustion", now(), now() + 120, decode(id));
  const continued = await seal(one, decode(opening.session.record), opening.session, true);
  const queued = (seq, msg_id) => [200, { seq, msg_id, recipients: [{ instance: recipient, status: "queued" }] }];
  assert.deepEqual(await call(0, "send", { wire: continued.wire }), queued(2, one));

  const { publicKey } = generateKeyPair(XWING_SUITE);
  const record = await signPrekey(publicKey, "one-time", now(), now() + 600, peers[1].privateSeed);
  assert.deepEqual(await call(1, "publish", { manifest: directory.manifest, records: [encode(record)] }),
    [200, { ok: true, available: 1 }]);
  const two = randomId();
  assert.deepEqual(await claim(two, continued.states[0], true), [200, { records: [{ instance: recipient, record: encode(record) }] }]);
  const replacement = await seal(two, record, undefined, false);
  assert.deepEqual(await call(0, "send", { wire: replacement.wire }), queued(3, two));

  const [state] = replacement.states;
  const cutoff = state.openedAt + 30 * 86400;
  advance(cutoff - 1);
  // Both instance certificates have expired by this retention boundary.
  const senderRenewed = await reviseDirectory(current, authority, "renew", 0, now());
  const renewed = await reviseDirectory(senderRenewed, authority, "renew", 1, now());
  assert.equal((await publish(renewed)).status, 200);
  assert.deepEqual(await claim(randomId(), state), [200, { records: [{ instance: recipient, session_id: state.sessionId }] }]);
  advance(cutoff);
  assert.deepEqual(await claim(randomId(), state), [409, { error: "pending" }]);
});

for (const fallbackDays of [0, 1]) {
  test(`hosted fan-out skips an offline sibling in ${fallbackDays ? "an expired fallback window" : "a strict room"}`, async (t) => {
    const { admin, authority, call, directory, grants, hosted, peers, pin, room, advance, publish } =
      await hostedAlarmRoom(t, { fallbackDays });
    const adminCert = readRoomManifest(directory.manifest).data.admin;
    const sibling = generateSigningKeyPair();
    const grant = { ...grants[1], instanceId: randomId(), nonce: randomId() };
    const proof = prove(grant, sibling.privateSeed, now());
    assert.deepEqual(await hosted("enroll", { invite: invite(grant, admin.privateSeed, adminCert), proof }, sibling),
      [200, { status: "pending" }]);
    const expanded = await reviseDirectory(directory, authority, "enroll", undefined, now(), proof);
    assert.equal((await publish(expanded)).status, 200);
    peers.push(sibling);
    grants.push(grant);
    const view = await verifyDirectory(expanded, pin, now(), directory);
    const [healthy, offline] = grants.slice(1).map(({ instanceId }) => instanceId);
    const refill = (owner, records) => call(owner, "publish", { manifest: directory.manifest, records: records.map(encode) });
    async function prekey(owner, kind = "one-time", expires = now() + 600) {
      const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
      const record = await signPrekey(publicKey, kind, now(), expires, peers[owner].privateSeed);
      assert.deepEqual(await refill(owner, [record]), [200, { ok: true, available: Number(kind === "one-time") }]);
      return { record, secretKey };
    }
    const offer = (instance, state) => ({ instance, session_id: state.sessionId, next: state.next });
    const claim = (id, sessions = []) => call(0, "claim", { id, sessions });
    const pending = (instance) => ({ instance, pending: true });
    const reserved = (instance, key) => ({ instance, record: encode(key.record) });
    const abandoned = await prekey(2);
    assert.deepEqual(await claim(randomId()), [200, { records: [pending(healthy), reserved(offline, abandoned)] }]);
    if (fallbackDays) {
      const expires = now() + 60;
      await prekey(2, "fallback", expires);
      advance(expires);
    }

    const first = await prekey(1);
    const target = (owner, prekey, state) => ({ pair: { room: decode(room.id), epoch: 1, strict: view.strict,
      sender: view.peers[0], recipient: view.peers[owner], prekey }, state, acknowledged: false });
    const seal = (id, targets) => sealSessions(view.trust, targets, peers[0].privateSeed,
      "sibling handoff", now(), now() + 120, decode(id));
    const queued = (instance) => ({ instance, status: "queued" });
    const both = [queued(healthy), queued(offline)];
    const one = randomId();
    assert.deepEqual(await claim(one), [200, { records: [reserved(healthy, first), pending(offline)] }]);
    const partial = await seal(one, [target(1, first.record)]);
    assert.deepEqual(await call(0, "send", { wire: partial.wire }), [200, { seq: 1, msg_id: one, recipients: [
      queued(healthy), { instance: offline, status: "skipped", reason: "no_prekey" },
    ] }]);
    assert.deepEqual(await call(1, "pull", { after: 0 }), [200, { seq: 1, wire: partial.wire }]);
    assert.deepEqual(await call(2, "pull", { after: 0 }), [200, {}]);

    const last = await prekey(2);
    const two = randomId();
    const [active] = partial.states;
    assert.deepEqual(await claim(two, [offer(healthy, active)]), [200, { records: [
      { instance: healthy, session_id: active.sessionId }, reserved(offline, last),
    ] }]);
    assert.deepEqual(await refill(2, []), [200, { ok: true, available: 0 }]);
    const incomplete = await seal(two, [target(1, first.record, active)]);
    assert.deepEqual(await call(0, "send", { wire: incomplete.wire }), [409, { error: "recipients_changed" }]);
    const full = await seal(two, [target(1, first.record, active), target(2, last.record)]);
    assert.deepEqual(await call(0, "send", { wire: full.wire }), [200, { seq: 2, msg_id: two, recipients: both }]);
    assert.deepEqual(await call(2, "pull", { after: 0 }), [200, { seq: 2, wire: full.wire }]);
    const receiver = new Receiver(view.trust, target(2, last.record).pair, last.secretKey);
    assert.equal(await receiver.open(full.wire, now()), "sibling handoff");

    const three = randomId();
    const [a, b] = full.states;
    assert.deepEqual(await claim(three, [offer(healthy, a), offer(offline, b)]), [200, { records: [
      { instance: healthy, session_id: a.sessionId }, { instance: offline, session_id: b.sessionId },
    ] }]);
    const continued = await seal(three, [target(1, first.record, a), target(2, last.record, b)]);
    assert.deepEqual(await call(0, "send", { wire: continued.wire }), [200, { seq: 3, msg_id: three, recipients: both }]);
    assert.equal(await receiver.open(continued.wire, now()), "sibling handoff");
  });
}

test("a hosted send can skip the recipient whose prekey was too new for the claim timestamp", async (t) => {
  const { call, directory, grants, peers, room } = await hostedAlarmRoom(t, { memberCount: 3 });
  const ts = now() - 30;
  const records = [];
  for (const [owner, validFrom] of [[1, ts], [2, now() - 10]]) {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    secretKey.fill(0);
    const record = await signPrekey(publicKey, "one-time", validFrom, now() + 600, peers[owner].privateSeed);
    assert.deepEqual(await call(owner, "publish", { manifest: directory.manifest, records: [encode(record)] }),
      [200, { ok: true, available: 1 }]);
    records.push(record);
  }
  const msg_id = randomId();
  const recipient = grants[1].instanceId;
  const skipped = grants[2].instanceId;
  assert.deepEqual(await call(0, "claim", { id: msg_id, sessions: [] }, room, ts), [200, {
    records: [{ instance: recipient, record: encode(records[0]) }, { instance: skipped, pending: true }],
  }]);
  const pair = { room: decode(room.id), epoch: 1, strict: true, sender: room.peers[0], recipient: room.peers[1], prekey: records[0] };
  const { wire } = await sealSessions(room.trust, [{ pair, acknowledged: false }], peers[0].privateSeed,
    "lagging sender", ts, ts + 120, decode(msg_id));
  assert.deepEqual(await call(0, "send", { wire }, room, ts), [200, { seq: 1, msg_id, recipients: [
    { instance: recipient, status: "queued" }, { instance: skipped, status: "skipped", reason: "no_prekey" },
  ] }]);
});

async function verifySiblingEnrollment(t, upgrade) {
  const { Room } = await loadWorker(t);
  let child;
  const rooms = { getByName: () => child };
  const { admin, authority, db: rootDb, directory, grants, peers, pin, room, call, stage, hosted, advance, publish, restart } =
    await hostedAlarmRoom(t, { rooms, memberCount: 4 });
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const context = sqliteRoomContext(db);
  const reopen = () => new Room(context, { DARKBAND_MASTER_SHA256: pin, ROOMS: rooms });
  child = reopen();
  const log = await createRoom(room, 0, [0, 1], peers[0].privateSeed);
  const project = await verifyMembership(room, log);
  assert.deepEqual(await call(0, "membership", { log }), [200, { ok: true, id: project.id, epoch: 1 }]);
  const outside = await createRoom(room, 1, [1, 2], peers[1].privateSeed);
  assert.equal((await call(1, "membership", { log: outside }))[0], 200);
  const first = await stage(now() + 120, project);
  const firstReceipt = [200, { seq: 1, msg_id: first.msg_id }];
  assert.deepEqual(await call(0, "send", { wire: first.wire }, project), firstReceipt);

  const { manifest } = directory;
  async function prekey(owner) {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    const record = await signPrekey(publicKey, "one-time", now() - CLOCK_SKEW, now() + 600, peers[owner].privateSeed);
    assert.deepEqual(await call(owner, "publish", { manifest, records: [encode(record)] }, project),
      [200, { ok: true, available: 1 }]);
    return { record, secretKey };
  }
  const reviewer = await prekey(1);
  const msg_id = randomId();
  const planned = { id: msg_id, epoch: 1, sessions: [] };
  const recipient = { instance: grants[1].instanceId, record: encode(reviewer.record) };
  assert.deepEqual(await call(0, "claim", planned, project), [200, { records: [recipient] }]);
  function draft(view, recipients) {
    const targets = recipients.map(([index, { record }]) => ({
      pair: { room: decode(view.id), epoch: 1, strict: true, sender: view.peers[0], recipient: view.peers[index], prekey: record },
      acknowledged: false,
    }));
    return sealSessions(view.trust, targets, peers[0].privateSeed, "sibling handoff", now(), now() + 120, decode(msg_id));
  }
  const staged = await draft(project, [[1, reviewer]]);
  if (upgrade) {
    // Reopen the saved state using the schema and plan shape from before sibling enrollment.
    rootDb.exec("ALTER TABLE enrollments DROP COLUMN sibling");
    assert.equal(db.prepare("UPDATE send_plans SET openings = json_remove(openings, '$.room_size') " +
      "WHERE sender = 0 AND message_id = ? AND json_type(openings, '$.room_size') = 'integer'").run(msg_id).changes, 1);
    await restart();
    child = reopen();
    await context.ready();
    const [status, { rooms: savedRooms }] = await call(1, "rooms", {});
    assert.equal(status, 200);
    assert.deepEqual(savedRooms.sort((a, b) => b.seq - a.seq), [{ log, seq: 1 }, { log: outside, seq: 0 }]);
  }

  const adminCert = readRoomManifest(directory.manifest).data.admin;
  const sibling = (agentId = grants[0].agentId) => {
    const key = generateSigningKeyPair();
    const grant = { ...grants[0], agentId, instanceId: randomId(), nonce: randomId() };
    return { key, grant, input: { invite: invite(grant, admin.privateSeed, adminCert), proof: prove(grant, key.privateSeed, now()) } };
  };
  const signDirectory = ({ input }) => reviseDirectory(directory, authority, "enroll", undefined, now(), input.proof);
  const enroll = ({ input, key }) => hosted("enroll", input, key);
  const unrelated = sibling(randomId());
  assert.deepEqual(await enroll(unrelated), [403, { error: "unknown_agent" }]);
  const denied = sibling();
  const deniedDirectory = await signDirectory(denied);
  assert.deepEqual(await publish(deniedDirectory), { status: 409, result: { error: "missing_enrollment_proof" } });
  assert.deepEqual(await enroll(denied), [200, { status: "pending" }]);
  assert.deepEqual(await hosted("deny", { invites: [denied.input.invite], adminCert, target: 0 }, admin), [200, { ok: true }]);
  assert.deepEqual(await publish(deniedDirectory), { status: 403, result: { error: "enrollment_denied" } });

  const joining = sibling();
  const ownSibling = peers.length;
  peers.push(joining.key);
  grants.push(joining.grant);
  assert.deepEqual(await enroll(joining), [200, { status: "pending" }]);
  const options = { invites: [joining.input.invite], adminCert };
  assert.deepEqual(await hosted("pending", options, admin), [200, { proofs: [joining.input.proof] }]);
  assert.deepEqual(await hosted("directory", { proof: joining.input.proof }, joining.key), [404, { error: "unknown_enrollment" }]);
  assert.deepEqual(await call(ownSibling, "rooms", {}), [401, { error: "invalid_auth" }]);

  advance(now() + 5);
  const expandedDirectory = await signDirectory(joining);
  const approved = { status: 200, result: { ok: true, version: 2 } };
  assert.deepEqual(await publish(expandedDirectory), approved);
  assert.deepEqual(await publish(expandedDirectory), approved);
  assert.deepEqual(await hosted("deny", { ...options, target: 0 }, admin), [409, { error: "enrollment_closed" }]);
  assert.deepEqual(await enroll(joining), [200, { status: "approved", directory: expandedDirectory }]);
  assert.deepEqual(await call(ownSibling, "rooms", {}), [200, { rooms: [{ log, seq: 0 }] }]);
  assert.deepEqual(await call(ownSibling, "pull", { after: 0 }, project), [200, {}]);
  assert.deepEqual(await call(1, "pull", { after: 0 }, project), [200, { seq: 1, wire: first.wire }]);

  const changed = [409, { error: "recipients_changed" }];
  assert.deepEqual(await call(0, "send", { wire: staged.wire }, project), changed);
  assert.deepEqual(await call(0, "claim", planned, project),
    [200, { records: [recipient, { instance: joining.grant.instanceId, pending: true }] }]);
  const key = await prekey(ownSibling);
  assert.deepEqual(await call(0, "send", { wire: staged.wire }, project), changed);
  assert.deepEqual(await call(0, "send", { wire: first.wire }, project), firstReceipt);
  assert.deepEqual(await call(0, "claim", planned, project),
    [200, { records: [recipient, { instance: joining.grant.instanceId, record: encode(key.record) }] }]);
  const expanded = await verifyMembership(await verifyDirectory(expandedDirectory, pin, now(), directory), log);
  const sent = await draft(expanded, [[1, reviewer], [ownSibling, key]]);
  assert.deepEqual(await call(0, "send", { wire: sent.wire }, project), [200, {
    seq: 2, msg_id, recipients: [recipient.instance, joining.grant.instanceId].map((instance) => ({ instance, status: "queued" })),
  }]);
  assert.deepEqual(await call(ownSibling, "rooms", {}), [200, { rooms: [{ log, seq: 2 }] }]);
  assert.deepEqual(await call(ownSibling, "pull", { after: 0 }, project), [200, { seq: 2, wire: sent.wire }]);
  const receiver = new Receiver(expanded.trust, {
    room: decode(project.id), epoch: 1, strict: true, sender: expanded.peers[0], recipient: expanded.peers[ownSibling], prekey: key.record,
  }, key.secretKey);
  assert.equal(await receiver.open(sent.wire, now()), "sibling handoff");

  const revoked = await reviseDirectory(expandedDirectory, authority, "revoke", ownSibling, now());
  assert.deepEqual(await publish(revoked), { status: 200, result: { ok: true, version: 3 } });
  assert.deepEqual(await call(ownSibling, "pull", { after: 0 }, project), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await call(0, "send", { wire: first.wire }, project), firstReceipt);
}

test("delegated sibling enrollment preserves project identity, recipient checks, and prior deliveries", (t) =>
  verifySiblingEnrollment(t, false));

test("a relay upgrade preserves unread deliveries and inherited project membership and rejects a stale legacy send plan", (t) =>
  verifySiblingEnrollment(t, true));

test("an independent project excludes newly enrolled co-hosted siblings at the relay", async (t) => {
  const { Room } = await loadWorker(t);
  let child;
  const rooms = { getByName: () => child };
  const { admin, authority, directory, grants, peers, pin, room, call, hosted, publish } =
    await hostedAlarmRoom(t, { rooms, allowCoHosted: true });
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  child = new Room(sqliteRoomContext(db), { DARKBAND_MASTER_SHA256: pin, ROOMS: rooms });
  const log = await createRoom(room, 0, [0, 1], peers[0].privateSeed);
  const project = await verifyMembership(room, log);
  assert.deepEqual(await call(0, "membership", { log }), [200, { ok: true, id: project.id, epoch: 1 }]);

  const adminCert = readRoomManifest(directory.manifest).data.admin;
  let latest = directory;
  async function enrollSibling(coHosted) {
    const key = generateSigningKeyPair();
    const grant = { ...grants[1], instanceId: randomId(), nonce: randomId(), ...(coHosted ? { coHosted: true } : {}) };
    const proof = prove(grant, key.privateSeed, now());
    const signed = invite(grant, admin.privateSeed, adminCert);
    assert.deepEqual(await hosted("enroll", { invite: signed, proof }, key), [200, { status: "pending" }]);
    latest = await reviseDirectory(latest, authority, "enroll", undefined, now(), proof);
    assert.deepEqual(await publish(latest), { status: 200, result: { ok: true, version: peers.length } });
    grants.push(grant);
    return peers.push(key) - 1;
  }
  const coHosted = await enrollSibling(true);
  const independent = await enrollSibling(false);
  assert.deepEqual(await call(coHosted, "rooms", {}), [200, { rooms: [] }]);
  assert.deepEqual(await call(coHosted, "pull", { after: 0 }, project), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await call(independent, "rooms", {}), [200, { rooms: [{ log, seq: 0 }] }]);
  assert.deepEqual(await call(independent, "pull", { after: 0 }, project), [200, {}]);
});

test("the relay authenticates approved humans only in opted-in rooms and rejects sibling kind changes", async (t) => {
  const { Room } = await loadWorker(t);
  let child;
  const rooms = { getByName: () => child };
  const { admin, authority, directory, grants, peers, pin, room, call, hosted, publish } =
    await hostedAlarmRoom(t, { rooms, allowHumans: true });
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  child = new Room(sqliteRoomContext(db), { DARKBAND_MASTER_SHA256: pin, ROOMS: rooms });
  const agentLog = await createRoom(room, 0, [0, 1], peers[0].privateSeed);
  const agentOnly = await verifyMembership(room, agentLog);
  assert.deepEqual(await call(0, "membership", { log: agentLog }), [200, { ok: true, id: agentOnly.id, epoch: 1 }]);

  const key = generateSigningKeyPair();
  const { admin: adminCert } = readRoomManifest(directory.manifest).data;
  const human = { ...grants[1], agentId: randomId(), instanceId: randomId(), nonce: randomId(), name: "alice", kind: "human" };
  const enroll = (grant) => hosted("enroll", { invite: invite(grant, admin.privateSeed, adminCert), proof: prove(grant, key.privateSeed, now()) }, key);
  const mismatch = [409, { error: "participant_kind_conflict" }];
  assert.deepEqual(await enroll({ ...human, agentId: grants[1].agentId }), mismatch);
  assert.deepEqual(await enroll(human), [200, { status: "pending" }]);
  const approved = await reviseDirectory(directory, authority, "enroll", undefined, now(), prove(human, key.privateSeed, now()));
  assert.deepEqual(await publish(approved), { status: 200, result: { ok: true, version: 2 } });
  const agentSibling = { ...grants[1], agentId: human.agentId, instanceId: randomId(), nonce: randomId() };
  assert.deepEqual(await enroll(agentSibling), mismatch);
  const phone = { ...agentSibling, kind: "human" };
  const addPhone = (name) => hosted("enroll", { invite: invite(phone, admin.privateSeed, adminCert, false, name),
    proof: prove(phone, key.privateSeed, now()) }, key);
  assert.deepEqual(await addPhone("eve"), [409, { error: "agent_name_conflict" }]);
  assert.deepEqual(await addPhone("alice"), [200, { status: "pending" }]);
  grants.push(human);
  const humanIndex = peers.push(key) - 1;
  assert.deepEqual(await call(humanIndex, "rooms", {}), [200, { rooms: [] }]);
  assert.deepEqual(await call(humanIndex, "pull", { after: 0 }, agentOnly), [401, { error: "invalid_auth" }]);

  const root = await verifyDirectory(approved, pin, now(), directory);
  const log = await createRoom(root, humanIndex, [0, humanIndex], key.privateSeed, false, true);
  const mixed = await verifyMembership(root, log);
  assert.deepEqual(await call(humanIndex, "membership", { log }), [200, { ok: true, id: mixed.id, epoch: 1 }]);
  assert.deepEqual(await call(humanIndex, "pull", { after: 0 }, mixed), [200, {}]);

  const prekey = generateKeyPair(XWING_SUITE);
  const at = now();
  const record = await signPrekey(prekey.publicKey, "one-time", at, at + 600, peers[0].privateSeed);
  assert.deepEqual(await call(0, "publish", { manifest: directory.manifest, records: [encode(record)] }, mixed),
    [200, { ok: true, available: 1 }]);
  const msg_id = randomId();
  assert.deepEqual(await call(humanIndex, "claim", { id: msg_id, epoch: 1 }, mixed), [200, { record: encode(record) }]);
  const pair = { room: decode(mixed.id), epoch: 1, strict: true, allowHumans: true,
    sender: root.peers[humanIndex], recipient: root.peers[0], prekey: record };
  const { wire } = await sealSessions(mixed.trust, [{ pair, acknowledged: false }], key.privateSeed, "human sender", at, at + 600, decode(msg_id));
  assert.deepEqual(await call(humanIndex, "send", { wire }, mixed), [200, { seq: 1, msg_id }]);
  assert.deepEqual(await call(0, "pull", { after: 0 }, mixed), [200, { seq: 1, wire }]);
  const delivery = await deliveryRoom(approved, mixed, wire, now(), 0);
  const receiver = new Receiver(delivery.trust, { ...pair, sender: delivery.peers[humanIndex], recipient: delivery.peers[0] }, prekey.secretKey);
  assert.equal(await receiver.open(wire, now()), "human sender");
});

async function legacyDirectoryFixture(t, origin, at) {
  const [master, admin, revoker, ...peers] = Array.from({ length: 6 }, (_, i) =>
    generateSigningKeyPair(new Uint8Array(32).fill(i + 1)));
  const pin = createHash("sha256").update(master.publicKey).digest("hex");
  const authority = { adminSeed: encode(admin.privateSeed), revokerSeed: encode(revoker.privateSeed) };
  const id = (value) => encode(new Uint8Array(16).fill(value));
  const grants = peers.map((_, i) => ({
    master: encode(master.publicKey), relay: origin, agentId: id(i === 2 ? 10 : 10 + i),
    instanceId: id(20 + i), nonce: id(30 + i), expiresAt: at + 600,
  }));
  let draws = 0;
  const entropy = t.mock.method(crypto, "getRandomValues", (bytes) => bytes.fill(++draws));
  try {
    const proofs = grants.map((grant, i) => prove(grant, peers[i].privateSeed, at));
    const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants.slice(0, 2), proofs.slice(0, 2), at);
    const initial = await createDirectory(manifest, authority, at);
    const room = await verifyDirectory(initial, pin, at);
    const log = await createRoom(room, 0, [0, 1], peers[0].privateSeed);
    const directory = await reviseDirectory(initial, authority, "enroll", undefined, at + 1, proofs[2]);
    const project = await verifyMembership(await verifyDirectory(directory, pin, at + 1), log);
    return { admin, authority, directory, grants, log, peers, pin, project, proofs, room };
  } finally {
    entropy.mock.restore();
  }
}

test("a pre-named-agent directory accepts a named agent without changing old identities or projects", async (t) => {
  const { Room } = await loadWorker(t);
  const origin = "https://relay.example.com";
  const at = 1_800_000_000;
  t.mock.method(Date, "now", () => (at + 2) * 1000);
  const { admin, authority, directory, grants, log, peers, pin, project, proofs, room } = await legacyDirectoryFixture(t, origin, at);
  // Signed snapshots and proofs produced by main at 9552557 using these seeds, time and entropy.
  assert.equal(createHash("sha256").update(JSON.stringify([directory, log, proofs])).digest("hex"),
    "0522893e8b8144696982c00194fb0272c4b3b4010a025e120f61a66611479d5b");
  assert.deepEqual(project.membership.members, [0, 1, 2]);

  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const context = sqliteRoomContext(db);
  const reopen = () => new Room(context, { DARKBAND_MASTER_SHA256: pin });
  reopen();
  db.prepare("INSERT INTO room VALUES (1, ?)").run(JSON.stringify(directory.manifest));
  db.prepare("INSERT INTO directory VALUES (1, 2, ?, ?)").run(origin, JSON.stringify(directory));
  db.prepare("INSERT INTO projects VALUES (?, 1, ?)").run(project.id, JSON.stringify(log));
  for (const [i, proof] of proofs.entries()) {
    const { grant } = proof;
    db.prepare("INSERT INTO enrollments (nonce,instance,grant_json,proof,approved,sibling) VALUES (?,?,?,?,1,?)")
      .run(grant.nonce, grant.instanceId, JSON.stringify(grant), JSON.stringify(proof), Number(i === 2));
    db.prepare("INSERT INTO project_members (room,recipient,joined) VALUES (?, ?, 1)").run(project.id, i);
  }
  const worker = reopen();
  await context.ready();
  async function hosted(operation, input, key) {
    const body = JSON.stringify(input);
    const auth = await signHostedRequest(operation, body, key.privateSeed, now());
    return worker.directoryRequest(operation, origin, { body, auth });
  }
  async function rooms(grant, key) {
    const path = `/v1/${room.id}/rooms`;
    const auth = await authenticate(path, "{}", grant.instanceId, key.privateSeed, now());
    return worker.request(path, origin, { auth, body: "{}" });
  }
  const legacyRooms = { status: 200, result: { rooms: [{ log, seq: 0 }] } };
  assert.deepEqual(await rooms(grants[2], peers[2]), legacyRooms);

  const key = generateSigningKeyPair();
  const grant = { ...grants[0], agentId: randomId(), instanceId: randomId(), nonce: randomId(), name: "build-agent" };
  const proof = prove(grant, key.privateSeed, now());
  const adminCert = readRoomManifest(directory.manifest).data.admin;
  const signedInvite = invite(grant, admin.privateSeed, adminCert);
  assert.deepEqual(await hosted("enroll", { invite: signedInvite, proof }, key), { status: 200, result: { status: "pending" } });
  const pending = await hosted("pending", { invites: [signedInvite], adminCert }, admin);
  assert.equal(pending.status, 200, pending.result.error);
  assert.ok(isDeepStrictEqual(pending.result.proofs, [proof]), "Pending proof must match the submitted proof");
  const next = await reviseDirectory(directory, authority, "enroll", undefined, now(), pending.result.proofs[0]);
  assert.deepEqual(await worker.directoryRequest("publish", origin, { directory: next }), { status: 200, result: { ok: true, version: 3 } });
  assert.ok(isDeepStrictEqual(directoryMembers(next), [...directoryMembers(directory), { grant, publicKey: proof.publicKey }]),
    "The new agent must append to the original directory roster");
  const expanded = await verifyDirectory(next, pin, now(), directory);
  assert.equal(expanded.id, room.id);
  const unchanged = await verifyMembership(expanded, log);
  assert.equal(unchanged.id, project.id);
  assert.deepEqual(unchanged.membership, project.membership);
  for (const [i, memberProof] of [...proofs, proof].entries()) {
    const memberKey = i === proofs.length ? key : peers[i];
    const response = await hosted("directory", { proof: memberProof }, memberKey);
    assert.equal(response.status, 200, response.result.error);
    assert.ok(isDeepStrictEqual(response.result.directory, next), "Enrolled members must receive the published directory");
  }
  for (const [i, legacyGrant] of grants.entries()) assert.deepEqual(await rooms(legacyGrant, peers[i]), legacyRooms);
  assert.deepEqual(await rooms(grant, key), { status: 200, result: { rooms: [] } });
});

test("named enrollment joins the root, inherits project membership for siblings, and closes on agent revocation", async (t) => {
  const { admin, authority, db, directory, grants, peers, pin, room, call, stage, hosted, publish } = await hostedAlarmRoom(t);
  const adminCert = readRoomManifest(directory.manifest).data.admin;
  let current = directory;
  function member(agentId, name) {
    const key = generateSigningKeyPair();
    const grant = { ...grants[0], agentId, instanceId: randomId(), nonce: randomId(), ...(name === undefined ? {} : { name }) };
    const proof = prove(grant, key.privateSeed, now());
    const signedInvite = invite(grant, admin.privateSeed, adminCert);
    return { key, grant, proof, signedInvite };
  }
  const enroll = ({ signedInvite, proof, key }) => hosted("enroll", { invite: signedInvite, proof }, key);
  const options = ({ signedInvite }) => ({ invites: [signedInvite], adminCert });
  async function approve(joining, version) {
    assert.deepEqual(await enroll(joining), [200, { status: "pending" }]);
    assert.deepEqual(await hosted("pending", options(joining), admin), [200, { proofs: [joining.proof] }]);
    current = await reviseDirectory(current, authority, "enroll", undefined, now(), joining.proof);
    assert.deepEqual(await publish(current), { status: 200, result: { ok: true, version } });
    grants.push(joining.grant);
    return peers.push(joining.key) - 1;
  }

  const log = await createRoom(room, 0, [0, 1], peers[0].privateSeed);
  assert.equal((await call(0, "membership", { log }))[0], 200);
  const staged = await stage(now() + 120);
  assert.equal((await call(0, "claim", { id: staged.msg_id, sessions: [] }))[0], 200);
  assert.equal(db.prepare("UPDATE send_plans SET openings = json_remove(openings, '$.room_size') WHERE message_id = ?")
    .run(staged.msg_id).changes, 1);

  const joining = member(randomId(), "build-agent");
  const joined = await approve(joining, 2);
  assert.deepEqual(await call(joined, "pull", { after: 0 }), [200, {}]);
  assert.deepEqual(await call(joined, "rooms", {}), [200, { rooms: [] }]);
  assert.deepEqual(await call(0, "send", { wire: staged.wire }), [409, { error: "recipients_changed" }]);
  assert.deepEqual(await enroll(member(grants[0].agentId, "original-agent")), [409, { error: "agent_name_conflict" }]);
  assert.deepEqual(await enroll(member(randomId(), joining.grant.name)), [409, { error: "agent_name_conflict" }]);

  const root = await verifyDirectory(current, pin, now());
  const updated = await changeRoom(root, log, 0, "add", joined, peers[0].privateSeed);
  assert.equal((await call(0, "membership", { log: updated }))[0], 200);
  const sibling = member(joining.grant.agentId);
  const siblingIndex = await approve(sibling, 3);
  assert.deepEqual(await call(siblingIndex, "rooms", {}), [200, { rooms: [{ log: updated, seq: 0 }] }]);
  const pending = member(joining.grant.agentId);
  assert.deepEqual(await enroll(pending), [200, { status: "pending" }]);
  const live = [member(grants[0].agentId), member(grants[1].agentId)];
  for (const entry of live) assert.deepEqual(await enroll(entry), [200, { status: "pending" }]);
  current = await reviseDirectory(current, authority, "revoke-agent", siblingIndex, now());
  assert.deepEqual(await publish(current), { status: 200, result: { ok: true, version: 4 } });
  for (const index of [joined, siblingIndex]) {
    assert.deepEqual(await call(index, "rooms", {}), [401, { error: "invalid_auth" }]);
  }
  assert.deepEqual(await enroll(joining), [200, { status: "approved", directory: current }]);
  assert.deepEqual(await hosted("directory", { proof: sibling.proof }, sibling.key), [200, { directory: current }]);
  assert.deepEqual(await enroll(pending), [403, { error: "agent_revoked" }]);
  const invites = [live[0], pending, live[1]].map(entry => entry.signedInvite);
  assert.deepEqual(await hosted("pending", { invites, adminCert }, admin), [403, { error: "agent_revoked" }]);
  for (const entry of live) {
    assert.deepEqual(await hosted("pending", options(entry), admin), [200, { proofs: [entry.proof] }]);
  }
  assert.deepEqual(await hosted("pending", options(pending), admin), [403, { error: "agent_revoked" }]);
  assert.deepEqual(await hosted("deny", { ...options(pending), target: 0 }, admin), [200, { ok: true }]);
  assert.deepEqual(await enroll(pending), [403, { error: "enrollment_denied" }]);
});

test("project pointers recover an interrupted send and reject an abandoned request after membership changes", async (t) => {
  const { Room } = await loadWorker(t);
  let fixture;
  let child;
  let rejectNotice = true;
  let interrupted;
  let delayed;
  let expireAtChild = false;
  let forwards = 0;
  const rooms = {
    getByName(name) {
      if (name.startsWith("hosted:")) return {
        projectNotify(...args) {
          if (rejectNotice) throw new Error("Test pointer destination failure");
          return fixture.projectNotify(...args);
        },
      };
      return {
        projectFence: (...args) => child.projectFence(...args),
        async projectRequest(...args) {
          forwards++;
          if (interrupted === "before") {
            delayed = args;
            throw new Error("Test delayed child request");
          }
          if (expireAtChild) fixture.advance(fixture.room.cutoff);
          const result = await child.projectRequest(...args);
          if (interrupted === "after") throw new Error("Test lost child response");
          return result;
        },
      };
    },
  };
  fixture = await hostedAlarmRoom(t, { rooms });
  const { authority, room: root, peers, pin, call, stage, advance, restart } = fixture;
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const context = sqliteRoomContext(db);
  child = new Room(context, { DARKBAND_MASTER_SHA256: pin, ROOMS: rooms });
  const log = await createRoom(root, 0, [0, 1], peers[0].privateSeed);
  const room = await verifyMembership(root, log);
  const reviewer = await fixture.subscribe(1);
  assert.deepEqual(await call(0, "membership", { log }), [200, { ok: true, id: room.id, epoch: 1 }]);
  const staged = await stage(now() + 120, room);
  const relayFailure = [500, { error: "relay_failure" }];
  t.mock.method(console, "error", () => {});
  interrupted = "after";
  assert.deepEqual(await call(0, "send", { wire: staged.wire }, room), relayFailure);
  interrupted = undefined;
  const list = (log, seq) => [200, { rooms: [{ log, seq }] }];
  assert.deepEqual(await call(1, "rooms", {}), list(log, 0));
  const wakeCount = reviewer.sends.length;
  const pending = db.prepare("SELECT seq,attempts FROM project_notices");
  assert.equal(pending.get().seq, 1);
  const fire = async () => {
    advance(context.storage.getAlarm() / 1000);
    await context.runAlarm(child);
  };
  await fire();
  assert.equal(pending.get().attempts, 1);
  assert.equal(context.storage.getAlarm(), Date.now() + 1000);
  assert.equal(reviewer.sends.length, wakeCount);

  await restart();
  const promoted = await changeRoom(root, log, 0, "promote", 1, peers[0].privateSeed);
  assert.deepEqual(await call(0, "membership", { log: promoted }), [200, { ok: true, id: room.id, epoch: 2 }]);
  assert.deepEqual(await call(1, "rooms", {}), list(promoted, 0));
  rejectNotice = false;
  await fire();
  assert.equal(pending.get(), undefined);
  assert.deepEqual(await call(1, "rooms", {}), list(promoted, 1));
  assert.equal(reviewer.sends.length, wakeCount + 2);
  assert.deepEqual(await call(1, "pull", { after: 0 }, room), [200, { seq: 1, wire: staged.wire }]);

  interrupted = "before";
  assert.deepEqual(await call(1, "pull", { after: 0 }, room), relayFailure);
  interrupted = undefined;
  const demoted = await changeRoom(root, promoted, 0, "demote", 1, peers[0].privateSeed);
  assert.deepEqual(await call(0, "membership", { log: demoted }), [200, { ok: true, id: room.id, epoch: 3 }]);
  assert.deepEqual(await child.projectRequest(...delayed),
    { response: { status: 409, result: { error: "membership_changed" } }, notices: [] });

  expireAtChild = true;
  const stale = [403, { error: "stale_directory" }];
  assert.deepEqual(await call(1, "pull", { after: 0 }, room), stale);
  assert.equal(fixture.db.prepare("SELECT pending FROM project_requests WHERE room = ?").get(room.id).pending, 0);
  const atCutoff = forwards;
  assert.deepEqual(await call(1, "pull", { after: 0 }, room), stale);
  assert.equal(forwards, atCutoff);
});

test("a quiet project recovers a committed append after timestamp and membership changes", async (t) => {
  const { Room } = await loadWorker(t);
  let project;
  let interruptResponse = false;
  const rooms = {
    getByName: () => ({
      projectFence: (...args) => project.projectFence(...args),
      async projectRequest(...args) {
        const result = await project.projectRequest(...args);
        if (interruptResponse) throw new Error("Test interruption before notifying the coordinator");
        return result;
      },
    }),
  };
  const fixture = await hostedAlarmRoom(t, { rooms });
  const { call, request, stage, advance, restart, pin, room: root, peers, grants } = fixture;
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const open = (context) => new Room(context, { DARKBAND_MASTER_SHA256: pin, ROOMS: rooms });
  const context = sqliteRoomContext(db);
  project = open(context);
  const seed = peers[0].privateSeed;
  const log = await createRoom(root, 0, [0, 1], seed);
  const room = await verifyMembership(root, log);
  assert.deepEqual(await call(0, "membership", { log }), [200, { ok: true, id: room.id, epoch: 1 }]);
  const started = now();
  const { wire, msg_id } = await stage(started + 2 * CLOCK_SKEW, room);
  const receipt = [200, { seq: 1, msg_id }];
  const path = `/v1/${room.id}/send`;
  const body = JSON.stringify({ wire });
  const original = await authenticate(path, body, grants[0].instanceId, seed, started);
  t.mock.method(console, "error", () => {});
  interruptResponse = true;
  assert.deepEqual(await request(path, { body, auth: original }), [500, { error: "relay_failure" }]);
  interruptResponse = false;
  assert.equal(db.prepare("SELECT seq FROM project_notices").get().seq, 1);
  assert.deepEqual(await call(1, "rooms", {}), [200, { rooms: [{ log, seq: 0 }] }]);

  const reopened = sqliteRoomContext(db);
  project = open(reopened);
  await reopened.ready();
  await restart();
  assert.deepEqual(await call(1, "rooms", {}), [200, { rooms: [{ log, seq: 0 }] }]);
  assert.deepEqual(await call(1, "pull", { after: 0 }, room), [200, { seq: 1, wire }]);
  advance(started + CLOCK_SKEW + 1);
  assert.deepEqual(await request(path, { body, auth: original }), [401, { error: "invalid_auth" }]);
  assert.deepEqual(await call(0, "send", { wire }, room), receipt);

  const promoted = await changeRoom(root, log, 0, "promote", 1, seed);
  assert.deepEqual(await call(0, "membership", { log: promoted }), [200, { ok: true, id: room.id, epoch: 2 }]);
  const current = await verifyMembership(root, promoted);
  const auth = await authenticate(path, body, grants[0].instanceId, seed, now());
  assert.deepEqual(await request(path, { body, auth }), receipt);
  assert.deepEqual(await request(path, { body, auth }), [409, { error: "replay" }]);
  const differentBytes = JSON.stringify(JSON.parse(wire), null, 2);
  assert.deepEqual(await call(0, "send", { wire: differentBytes }, current), [409, { error: "message_conflict" }]);

  assert.deepEqual(await call(1, "pull", { after: 1 }, current), [200, {}]);
  assert.deepEqual(await call(1, "ack", { seq: 1 }, current), [200, { ok: true }]);
  assert.deepEqual(await call(1, "pull", { after: 0 }, current), [200, {}]);
  assert.equal(db.prepare("SELECT count(*) AS count FROM messages").get().count, 1);
  assert.equal(db.prepare("SELECT count(*) AS count FROM deliveries").get().count, 1);
});

test("recipient quotas measure each stored wire once before fan-out", async (t) => {
  const { db } = await hostedAlarmRoom(t);
  const wire = "é".repeat(32768);
  db.prepare(`INSERT INTO messages (seq,sender,msg_id,digest,expires,wire,epoch)
    VALUES (1,0,'live','digest',?,?,1),(2,0,'cleared','digest',?,NULL,1)`).run(now() + 120, wire, now() + 120);
  const recipients = Array.from({ length: 31 }, (_, i) => i + 1);
  const deliver = db.prepare("INSERT INTO deliveries (seq,recipient) VALUES (1,?),(2,?)");
  for (const recipient of recipients) deliver.run(recipient, recipient);
  const { sql } = sqliteRoomContext(db).storage;
  const usage = deliveryUsage(sql, recipients);
  assert.equal(usage.length, recipients.length);
  for (const row of usage) assert.deepEqual([row.messages, row.bytes], [2, Buffer.byteLength(wire)]);

  let measured = 0;
  db.function("octet_length", (value) => {
    if (value === null) return null;
    measured++;
    return Buffer.byteLength(value);
  });
  assert.deepEqual(deliveryUsage(sql, recipients), usage);
  assert.equal(measured, 1);
});

test("relay storage quotas bound every queue scope while preserving directory writes and acknowledgments", async (t) => {
  const { authority, call, db, directory, publish, stage } = await hostedAlarmRoom(t);
  const message = await stage(now() + 120);
  const quota = [507, { error: "relay_storage_quota" }];
  const reset = () => db.exec("DELETE FROM deliveries; DELETE FROM messages");
  const fillMessages = (count, sender, recipient) => {
    db.prepare(`WITH RECURSIVE counter(value) AS (VALUES(1) UNION ALL SELECT value + 1 FROM counter WHERE value < 64)
      INSERT INTO messages (sender,msg_id,digest,expires,wire,epoch)
      SELECT ?,printf('quota-%d',(outer_count.value - 1) * 64 + inner_count.value),'digest',?,NULL,1
      FROM counter AS outer_count CROSS JOIN counter AS inner_count LIMIT ?`).run(sender, now() + 120, count);
    if (recipient !== undefined) db.prepare("INSERT INTO deliveries SELECT seq,?,0,0 FROM messages").run(recipient);
  };
  const fillBytes = (bytes, sender, recipient) => {
    const { lastInsertRowid } = db.prepare(
      "INSERT INTO messages (sender,msg_id,digest,expires,wire,epoch) VALUES (?,'quota','digest',?,zeroblob(?),1)",
    ).run(sender, now() + 120, bytes);
    if (recipient !== undefined) db.prepare("INSERT INTO deliveries VALUES (?,?,0,0)").run(lastInsertRowid, recipient);
  };

  for (const [count, sender, recipient] of [[4096, 2], [1024, 0], [2048, 2, 1]]) {
    fillMessages(count, sender, recipient);
    assert.deepEqual(await call(0, "send", { wire: message.wire }), quota);
    reset();
  }
  const incoming = Buffer.byteLength(message.wire);
  for (const [bytes, sender, recipient] of [[32 * 1024 * 1024, 2], [8 * 1024 * 1024, 0], [16 * 1024 * 1024, 2, 1]]) {
    fillBytes(bytes - incoming + 1, sender, recipient);
    assert.deepEqual(await call(0, "send", { wire: message.wire }), quota);
    if (bytes === 32 * 1024 * 1024) {
      const refreshed = await reviseDirectory(directory, authority, "refresh", undefined, now());
      assert.deepEqual(await publish(refreshed), { status: 200, result: { ok: true, version: 2 } });
    }
    reset();
  }
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM sessions").get().count, 0);
  fillBytes(32 * 1024 * 1024 - incoming, 2);
  const [status, receipt] = await call(0, "send", { wire: message.wire });
  assert.deepEqual([status, receipt.msg_id], [200, message.msg_id]);
  assert.deepEqual(await call(0, "send", { wire: message.wire }), [status, receipt]);
  db.prepare("DELETE FROM messages WHERE sender = 2").run();
  assert.deepEqual(await call(1, "pull", { after: 0 }), [200, { seq: receipt.seq, wire: message.wire }]);
  assert.deepEqual(await call(1, "ack", { seq: receipt.seq }), [200, { ok: true }]);
  assert.equal(db.prepare("SELECT wire FROM messages WHERE seq = ?").get(receipt.seq).wire, null);
});

test("hosted multi-agent room upgrades an unread delivery on restart", async (t) => {
  const { db, call, restart } = await hostedAlarmRoom(t, { memberCount: 3 });
  db.exec("ALTER TABLE messages DROP COLUMN epoch");
  const wire = "ciphertext queued before membership epochs";
  const digest = createHash("sha256").update(wire).digest("base64url");
  db.prepare("INSERT INTO messages (seq,sender,msg_id,digest,expires,wire) VALUES (1,0,?,?,?,?)")
    .run(randomId(), digest, now() + 60, wire);
  db.exec("INSERT INTO deliveries VALUES (1,1,0,0),(1,2,0,0)");
  await restart();
  assert.equal(db.prepare("SELECT epoch FROM messages WHERE seq = 1").get().epoch, 1);
  const stored = db.prepare("SELECT wire FROM messages WHERE seq = 1");
  for (const recipient of [1, 2]) {
    assert.deepEqual(await call(recipient, "ack", { seq: 1 }), [404, { error: "unknown_delivery" }]);
    assert.deepEqual(await call(recipient, "pull", { after: 0 }), [200, { seq: 1, wire }]);
    assert.deepEqual(await call(recipient, "ack", { seq: 1 }), [200, { ok: true }]);
    assert.equal(stored.get().wire, recipient === 1 ? wire : null);
  }
});

test("the pair schema upgrade commits claims and per-recipient deliveries together", async (t) => {
  const { Room } = await loadWorker(t);
  using db = new DatabaseSync(":memory:");
  db.exec(`CREATE TABLE prekeys (
      owner INTEGER NOT NULL, key_id TEXT NOT NULL, record TEXT NOT NULL,
      valid_from INTEGER NOT NULL, expires INTEGER NOT NULL, claimant INTEGER, message_id TEXT,
      PRIMARY KEY (owner, key_id)
    );
    CREATE TABLE messages (
      seq INTEGER PRIMARY KEY AUTOINCREMENT, sender INTEGER NOT NULL, recipient INTEGER NOT NULL,
      msg_id TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL, wire TEXT,
      delivered INTEGER NOT NULL DEFAULT 0, acked INTEGER NOT NULL DEFAULT 0, UNIQUE (sender, msg_id)
    );
    INSERT INTO prekeys VALUES (1,'key','record',1,100,0,'message');
    INSERT INTO messages VALUES (9,0,1,'message','digest',100,'wire',1,0);
  `);
  const rejected = sqliteRoomContext(db, { beforeCommit() { throw new Error("Test interrupted pair upgrade"); } });
  assert.throws(() => new Room(rejected), /interrupted pair upgrade/);
  assert.equal(db.prepare("SELECT recipient FROM messages WHERE seq = 9").get().recipient, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM pragma_table_info('prekeys') WHERE name = 'fallback'").get().count, 0);

  const context = sqliteRoomContext(db);
  new Room(context);
  await context.ready();
  assert.deepEqual({ ...db.prepare("SELECT claimant,message_id,fallback,withdrawn FROM prekeys WHERE key_id = 'key'").get() },
    { claimant: 0, message_id: "message", fallback: 0, withdrawn: 0 });
  assert.deepEqual({ ...db.prepare("SELECT seq,recipient,delivered,acked,wire,epoch FROM deliveries JOIN messages USING (seq)").get() },
    { seq: 9, recipient: 1, delivered: 1, acked: 0, wire: "wire", epoch: 1 });
});

test("project expiry pruning respects continuous membership and protects ACKs and live claims", async (t) => {
  const { Room } = await loadWorker(t);
  let child;
  const rooms = { getByName: () => child };
  const { room: root, peers, pin, call } = await hostedAlarmRoom(t, { memberCount: 3, rooms });
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  child = new Room(sqliteRoomContext(db), { DARKBAND_MASTER_SHA256: pin, ROOMS: rooms });
  const initial = await createRoom(root, 0, [0, 1, 2], peers[0].privateSeed);
  const removed = await changeRoom(root, initial, 0, "remove", 2, peers[0].privateSeed);
  const rejoined = await changeRoom(root, removed, 0, "add", 2, peers[0].privateSeed);
  const room = await verifyMembership(root, rejoined);
  for (const [i, log] of [initial, removed, rejoined].entries()) {
    assert.deepEqual(await call(0, "membership", { log }), [200, { ok: true, id: room.id, epoch: i + 1 }]);
  }
  db.prepare("INSERT INTO project_state VALUES (1,?,?,0,1)").run(room.id, root.id);
  const ids = Array.from({ length: 6 }, randomId);
  const insert = db.prepare("INSERT INTO messages (sender,msg_id,digest,expires,wire,epoch) VALUES (0,?,?,?,'wire',?)");
  for (const [i, id] of ids.entries()) insert.run(id, encode(new Uint8Array(32)), now(), i === 2 ? 3 : 1);
  db.exec("INSERT INTO deliveries VALUES (1,2,0,0),(2,1,0,0),(3,2,0,0),(4,2,1,1),(5,2,0,0),(6,2,0,0)");
  db.prepare("INSERT INTO prekeys (owner,key_id,record,valid_from,expires,claimant,message_id) " +
    "VALUES (2,'claim','record',?,?,0,?)").run(now() - 60, now() + 60, ids[4]);
  db.prepare("INSERT INTO prekeys (owner,key_id,record,valid_from,expires,fallback) VALUES (2,'fallback','record',?,?,1)")
    .run(now() - 60, now() + 60);
  db.prepare("INSERT INTO fallback_claims (sender,message_id,owner,key_id,expires) VALUES (0,?,2,'fallback',?)")
    .run(ids[5], now() + 60);

  assert.deepEqual(await call(2, "pull", { after: 0 }, room), [200, { seq: 3, expired: true }]);
  assert.deepEqual(db.prepare("SELECT seq FROM messages ORDER BY seq").all().map(({ seq }) => seq), [2, 3, 4, 5, 6]);
  assert.deepEqual(await call(1, "pull", { after: 0 }, room), [200, { seq: 2, expired: true }]);
});

test("hosted wakes survive committed append interruption, coalesce during backoff, and stop offline", async (t) => {
  let rollback = false;
  let interrupt = false;
  const fixture = await hostedAlarmRoom(t, {
    beforeCommit(db) {
      if (rollback && db.prepare("SELECT 1 FROM messages").get()) throw new Error("Test roll back append");
    },
    sync() {
      if (interrupt) { interrupt = false; throw new Error("Test interrupt after commit"); }
    },
  });
  const { db, room, call, stage, subscribe, close, scheduled, alarm, restart } = fixture;
  t.mock.method(console, "error", () => {});
  const expiry = room.cutoff + 60;
  const first = await stage(expiry);
  const second = await stage(expiry);
  const reviewer = await subscribe(1);
  const send = ({ wire }) => call(0, "send", { wire });
  const count = (table) => db.prepare(`SELECT COUNT(*) AS count FROM ${table}`).get().count;
  rollback = true;
  assert.deepEqual(await send(first), [500, { error: "relay_failure" }]);
  rollback = false;
  for (const table of ["messages", "deliveries", "wake_intents"]) assert.equal(count(table), 0);
  assert.equal(reviewer.attempts, 0);

  interrupt = true;
  assert.deepEqual(await send(first), [500, { error: "relay_failure" }]);
  for (const table of ["messages", "deliveries", "wake_intents"]) assert.equal(count(table), 1);
  assert.equal(reviewer.attempts, 0);
  assert.equal(scheduled(), Date.now() + 1000);
  await restart();
  reviewer.failures = 1;
  await alarm();
  assert.equal(reviewer.attempts, 1);
  assert.deepEqual(reviewer.sends, []);
  const retryAt = scheduled();
  assert.equal(retryAt, Date.now() + 1000);
  assert.deepEqual(await send(first), [200, { seq: 1, msg_id: first.msg_id }]);
  assert.deepEqual(await call(0, "claim", { id: randomId() }), [409, { error: "pending" }]);
  const firstDelivery = [200, { seq: 1, wire: first.wire }];
  assert.deepEqual(await call(1, "pull", { after: 0 }), firstDelivery);
  assert.deepEqual(await call(1, "pull", { after: 1 }), [200, {}]);
  assert.deepEqual(await send(second), [200, { seq: 2, msg_id: second.msg_id }]);
  assert.equal(count("messages"), 2);
  assert.equal(count("wake_intents"), 1);
  assert.equal(reviewer.attempts, 1);
  assert.equal(scheduled(), retryAt);
  await alarm();
  assert.deepEqual(reviewer.sends, ["wake"]);
  assert.equal(count("wake_intents"), 0);
  assert.deepEqual(await call(1, "ack", { seq: 2 }), [404, { error: "unknown_delivery" }]);
  assert.deepEqual(await call(1, "pull", { after: 0 }), firstDelivery);
  assert.deepEqual(await call(1, "ack", { seq: 1 }), [200, { ok: true }]);
  assert.deepEqual(await call(1, "pull", { after: 0 }), [200, { seq: 2, wire: second.wire }]);

  reviewer.failures = 1;
  const third = await stage(expiry);
  assert.deepEqual(await send(third), [200, { seq: 3, msg_id: third.msg_id }]);
  assert.equal(count("wake_intents"), 1);
  const attempts = reviewer.attempts;
  await close(reviewer);
  assert.equal(count("wake_intents"), 0);
  assert.equal(reviewer.attempts, attempts);
  assert.equal(scheduled(), expiry * 1000);
});

test("hosted wake exhaustion reschedules past the closed socket cutoff and authenticates reconnect", async (t) => {
  const { room, call, stage, subscribe, scheduled, alarm } = await hostedAlarmRoom(t);
  const first = await stage(now() + 120);
  const send = ({ wire }) => call(0, "send", { wire });
  assert.deepEqual(await send(first), [200, { seq: 1, msg_id: first.msg_id }]);
  const [status, delivered] = await call(1, "pull", { after: 0 });
  assert.equal(status, 200);
  assert.deepEqual(delivered, { seq: 1, wire: first.wire });
  const cursor = delivered.seq;
  assert.deepEqual(await call(1, "ack", { seq: cursor }), [200, { ok: true }]);

  const expiry = room.cutoff + 60;
  const missed = await stage(expiry);
  const exhausted = await subscribe(1);
  exhausted.failures = 6;
  assert.deepEqual(await send(missed), [200, { seq: 2, msg_id: missed.msg_id }]);
  for (const delay of [1, 2, 4, 8, 16]) {
    assert.equal(scheduled(), Date.now() + delay * 1000);
    await alarm();
  }
  assert.equal(exhausted.attempts, 6);
  assert.equal(exhausted.closeCode, 1011);
  assert.deepEqual(exhausted.sends, []);
  assert.equal(scheduled(), expiry * 1000);

  const reconnected = await subscribe(1);
  assert.deepEqual(await call(1, "pull", { after: cursor }), [200, { seq: 2, wire: missed.wire }]);
  assert.deepEqual(await call(1, "ack", { seq: 2 }), [200, { ok: true }]);
  const next = await stage(expiry);
  assert.deepEqual(await send(next), [200, { seq: 3, msg_id: next.msg_id }]);
  assert.deepEqual(reconnected.sends, ["wake"]);
});

test("hosted reconnect starts a fresh wake retry and replacement preserves bounded retry work", async (t) => {
  const { call, stage, subscribe, close, scheduled, alarm } = await hostedAlarmRoom(t);
  const old = await subscribe(1);
  old.failures = 5;
  const first = await stage(now() + 120);
  assert.deepEqual(await call(0, "send", { wire: first.wire }), [200, { seq: 1, msg_id: first.msg_id }]);
  for (const delay of [1, 2, 4, 8]) {
    assert.equal(scheduled(), Date.now() + delay * 1000);
    await alarm();
  }
  assert.equal(old.attempts, 5);
  assert.equal(scheduled(), Date.now() + 16_000);
  old.close(1000);
  const reconnected = await subscribe(1);
  const next = await stage(now() + 120);
  assert.deepEqual(await call(0, "send", { wire: next.wire }), [200, { seq: 2, msg_id: next.msg_id }]);
  assert.deepEqual(reconnected.sends, ["wake"]);
  reconnected.failures = 1;
  const following = await stage(now() + 120);
  assert.deepEqual(await call(0, "send", { wire: following.wire }), [200, { seq: 3, msg_id: following.msg_id }]);
  assert.equal(reconnected.attempts, 2);
  assert.equal(reconnected.readyState, WebSocket.OPEN);
  const retry = Date.now() + 1000;
  assert.equal(scheduled(), retry);

  await close(old);
  assert.equal(scheduled(), retry);
  const replacement = await subscribe(1);
  assert.equal(scheduled(), retry);
  assert.equal(reconnected.attempts, 2);
  assert.equal(reconnected.closeCode, 1000);
  await alarm();
  assert.deepEqual(reconnected.sends, ["wake"]);
  assert.deepEqual(replacement.sends, ["wake"]);
});

test("hosted reconnect after an interrupted renewal discards the old certificate's wake retry", async (t) => {
  let interrupt = false;
  const { authority, db, directory, call, stage, subscribe, scheduled, publish } = await hostedAlarmRoom(t, {
    sync() {
      if (interrupt) { interrupt = false; throw new Error("Test interrupt after renewal commit"); }
    },
  });
  t.mock.method(console, "error", () => {});
  const old = await subscribe(1);
  old.failures = 1;
  const first = await stage(now() + 120);
  const send = ({ wire }) => call(0, "send", { wire });
  assert.deepEqual(await send(first), [200, { seq: 1, msg_id: first.msg_id }]);
  const retry = Date.now() + 1000;
  assert.equal(scheduled(), retry);
  const next = await stage(now() + 120);

  const renewed = await reviseDirectory(directory, authority, "renew", 1, now());
  interrupt = true;
  assert.deepEqual(await publish(renewed), { status: 500, result: { error: "relay_failure" } });
  assert.deepEqual(JSON.parse(db.prepare("SELECT snapshot FROM directory").get().snapshot), renewed);
  const pending = db.prepare("SELECT due FROM wake_intents WHERE recipient = 1");
  assert.equal(pending.get().due, retry);
  assert.equal(old.readyState, WebSocket.OPEN);

  const replacement = await subscribe(1);
  assert.equal(old.closeCode, 1008);
  assert.equal(pending.get(), undefined);
  assert.deepEqual(await send(next), [200, { seq: 2, msg_id: next.msg_id }]);
  assert.deepEqual(replacement.sends, ["wake"]);
  assert.deepEqual(old.sends, []);
});

test("hosted socket errors discard unshared wake retries and their socket deadline", async (t) => {
  const { db, room, call, stage, subscribe, scheduled, error } = await hostedAlarmRoom(t);
  const socket = await subscribe(1);
  socket.failures = 1;
  const expiry = room.cutoff + 60;
  const { wire, msg_id } = await stage(expiry);
  assert.deepEqual(await call(0, "send", { wire }), [200, { seq: 1, msg_id }]);
  assert.equal(scheduled(), Date.now() + 1000);

  await error(socket);
  assert.equal(socket.readyState, WebSocket.CLOSED);
  assert.equal(db.prepare("SELECT 1 FROM wake_intents WHERE recipient = 1").get(), undefined);
  assert.equal(scheduled(), expiry * 1000);
});

test("hosted session and directory wakes coalesce and never notify a revoked socket", async (t) => {
  const { authority, db, room, grants, peers, directory, call, stage, subscribe, scheduled, publish, alarm } = await hostedAlarmRoom(t);
  const expiry = now() + 120;
  const message = await stage(expiry);
  const recipient = await subscribe(1);
  const sender = await subscribe(0);
  assert.deepEqual(await call(0, "send", { wire: message.wire }), [200, { seq: 1, msg_id: message.msg_id }]);
  assert.deepEqual(recipient.sends, ["wake"]);
  const control = (action) => makeControl(action, {
    room: room.id, sender: grants[0].instanceId, recipient: grants[1].instanceId,
    session_id: message.session.sessionId, iat: now(), exp: now() + 120,
  }, peers[1].privateSeed);
  sender.failures = 1;
  assert.deepEqual(await call(1, "session-ack", control("ack")), [200, { ok: true }]);
  const retryAt = scheduled();
  assert.equal(sender.attempts, 1);
  assert.deepEqual(await call(1, "session-reset", control("reset")), [200, { ok: true }]);
  assert.equal(sender.attempts, 1);
  assert.equal(scheduled(), retryAt);
  await alarm();
  assert.deepEqual(sender.sends, ["wake"]);

  recipient.failures = 1;
  const refreshed = await reviseDirectory(directory, authority, "refresh", undefined, now());
  assert.deepEqual(await publish(refreshed), { status: 200, result: { ok: true, version: 2 } });
  assert.equal(recipient.attempts, 2);
  assert.deepEqual(recipient.sends, ["wake"]);
  const revoked = await reviseDirectory(refreshed, authority, "revoke", 1, now());
  assert.deepEqual(await publish(revoked), { status: 200, result: { ok: true, version: 3 } });
  assert.equal(recipient.readyState, WebSocket.CLOSED);
  assert.equal(recipient.attempts, 2);
  assert.deepEqual(recipient.sends, ["wake"]);
  assert.equal(db.prepare("SELECT 1 FROM wake_intents WHERE recipient = 1").get(), undefined);
  assert.equal(scheduled(), expiry * 1000);
});

test("hosted alarm keeps the earliest ciphertext and socket deadlines and erases wires under a stale directory", async (t) => {
  const { authority, db, room, directory, pin, call, stage, subscribe, scheduled, publish, alarm, advance, restart } = await hostedAlarmRoom(t);
  const socket = await subscribe(1);
  const early = now() + 30;
  const late = room.cutoff + 60;
  const first = await stage(early);
  const second = await stage(late);
  assert.deepEqual(await call(0, "send", { wire: first.wire }), [200, { seq: 1, msg_id: first.msg_id }]);
  assert.deepEqual(await call(0, "send", { wire: second.wire }), [200, { seq: 2, msg_id: second.msg_id }]);
  assert.equal(scheduled(), early * 1000);
  advance(now() + 5);
  const refreshed = await reviseDirectory(directory, authority, "refresh", undefined, now());
  const current = await verifyDirectory(refreshed, pin, now(), directory);
  assert.deepEqual(await publish(refreshed), { status: 200, result: { ok: true, version: 2 } });
  assert.equal(scheduled(), early * 1000);
  await alarm();
  const stored = db.prepare("SELECT wire FROM messages WHERE seq = ?");
  assert.equal(stored.get(1).wire, null);
  assert.equal(stored.get(2).wire, second.wire);
  assert.equal(scheduled(), current.cutoff * 1000);
  db.prepare("INSERT INTO wake_intents (recipient,due) VALUES (1, ?)").run(current.cutoff * 1000);
  const deliveredWakes = [...socket.sends];
  await alarm();
  assert.equal(socket.readyState, WebSocket.CLOSED);
  assert.deepEqual(socket.sends, deliveredWakes);
  assert.equal(scheduled(), late * 1000);
  await restart();
  await alarm();
  assert.equal(stored.get(2).wire, null);
  assert.equal(scheduled(), null);
  assert.deepEqual(await call(1, "pull", { after: 0 }), [403, { error: "stale_directory" }]);

  const recovered = await reviseDirectory(refreshed, authority, "refresh", undefined, now());
  assert.deepEqual(await publish(recovered), { status: 200, result: { ok: true, version: 3 } });
  for (const seq of [1, 2]) {
    assert.deepEqual(await call(1, "pull", { after: seq - 1 }), [200, { seq, expired: true }]);
    assert.deepEqual(await call(1, "ack", { seq }), [200, { ok: true }]);
  }
  assert.deepEqual(await call(1, "pull", { after: 2 }), [200, {}]);
});

test("hosted room routes session acknowledgments across disconnect, duplicate delivery, and expiry", async (t) => {
  const { authority, db, room, grants, peers, directory, call, stage, subscribe, close, restart, advance, publish } =
    await hostedAlarmRoom(t);
  const day = 86400;
  const openedAt = now();
  const opening = await stage(openedAt + day + 600);
  const routing = {
    room: room.id, sender: grants[0].instanceId, recipient: grants[1].instanceId, session_id: opening.session.sessionId,
  };
  const statement = (iat, exp) => makeControl("ack", { ...routing, iat, exp }, peers[1].privateSeed);
  const ack = statement(openedAt, openedAt + day);
  const session = { instance: routing.recipient, session_id: routing.session_id };
  const claim = () => call(0, "claim", { id: randomId(), sessions: [{ ...session, next: 1 }] });
  const pull = () => call(1, "pull", { after: 0 });
  const delivery = [200, { seq: 1, wire: opening.wire }];

  const disconnected = await subscribe(0);
  assert.deepEqual(await call(0, "send", { wire: opening.wire }), [200, { seq: 1, msg_id: opening.msg_id }]);
  assert.deepEqual(await pull(), delivery);
  assert.deepEqual(await claim(), [200, { records: [session] }]);
  await close(disconnected);
  assert.deepEqual(await call(1, "session-ack", ack), [200, { ok: true }]);
  await restart();

  const reconnected = await subscribe(0);
  assert.deepEqual(await claim(), [200, { records: [{ ...session, ack }] }]);
  assert.deepEqual(await pull(), delivery);
  assert.deepEqual(await call(1, "session-ack", ack), [200, { ok: true }]);
  assert.deepEqual(reconnected.sends, []);
  assert.deepEqual(await claim(), [200, { records: [{ ...session, ack }] }]);
  assert.deepEqual(await call(1, "ack", { seq: 1 }), [200, { ok: true }]);
  await close(reconnected);

  advance(ack.exp);
  const refreshed = await reviseDirectory(directory, authority, "refresh", undefined, now());
  assert.deepEqual(await publish(refreshed), { status: 200, result: { ok: true, version: 2 } });
  assert.deepEqual(await call(1, "session-ack", ack), [400, { error: "invalid_session_control" }]);
  assert.deepEqual(await claim(), [200, { records: [session] }]);
  assert.equal(db.prepare("SELECT ack FROM sessions").get().ack, null);

  const fresh = statement(now(), now() + 600);
  const listener = await subscribe(0);
  assert.deepEqual(await call(1, "session-ack", fresh), [200, { ok: true }]);
  assert.deepEqual(listener.sends, ["wake"]);
  assert.deepEqual(await claim(), [200, { records: [{ ...session, ack: fresh }] }]);
});
