import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { setTimeout } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { generateSigningKeyPair } from "../src/crypto/mldsa.ts";
import { Receiver, Sender } from "../src/crypto/pairwise.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { XWING_SUITE, generateKeyPair } from "../src/crypto/xwing.ts";
import { authenticate, decode, encode, issue, prove, verifyRoom } from "../src/local.ts";
import { refill } from "../cli/relay.ts";
import { openState } from "../cli/state.ts";

const launcher = fileURLToPath(new URL("../relay/serve.mjs", import.meta.url));
const now = () => Math.floor(Date.now() / 1000);
const id = () => encode(crypto.getRandomValues(new Uint8Array(16)));

async function start(dataDir, port = 0) {
  const child = spawn(process.execPath, [launcher, "--port", String(port), "--data-dir", dataDir], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  const exit = once(child, "exit");
  const output = createInterface({ input: child.stdout });
  let diagnostics = "";
  child.stderr.setEncoding("utf8").on("data", (chunk) => { diagnostics += chunk; });
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
    await exit;
  };
  try {
    const line = once(output, "line", { signal: AbortSignal.timeout(10000) }).then(([line]) => line);
    const ready = await Promise.race([line, exit.then(() => { throw new Error(diagnostics); })]);
    const relay = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:\d+)$/.exec(ready)?.[1];
    assert.ok(relay, "Expected the relay to listen on loopback");
    return { relay, stop };
  } catch (error) {
    await stop();
    throw error;
  } finally {
    output.close();
  }
}

async function enrolled(relay) {
  const [master, admin, revoker, ...peers] = Array.from({ length: 5 }, () => generateSigningKeyPair());
  const at = now() - 30;
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay, agentId: id(), instanceId: id(), nonce: id(), expiresAt: at + 500,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, at));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, at);
  const room = await verifyRoom(manifest, now());
  const path = (operation) => `/v1/${room.id}/${operation}`;
  async function prepare(caller, operation, input, timestamp = now(), seed = peers[caller].privateSeed) {
    const body = JSON.stringify(input);
    return { body, auth: await authenticate(path(operation), body, grants[caller].instanceId, seed, timestamp) };
  }
  async function post(operation, request) {
    const response = await fetch(relay + path(operation), {
      method: "POST", body: JSON.stringify(request), headers: { "content-type": "application/json" },
    });
    return [response.status, await response.json()];
  }
  async function prekey(owner, kind = "one-time", expiresAt = now() + 500) {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    const record = await signPrekey(publicKey, kind, now() - 30, expiresAt, peers[owner].privateSeed);
    return { record: encode(record), secretKey };
  }
  function pairFor(sender, record) {
    return {
      room: decode(room.id, 32), epoch: 1, sender: room.peers[sender], recipient: room.peers[1 - sender],
      prekey: decode(record, 4575), strict: true,
    };
  }
  const call = async (caller, operation, input) => post(operation, await prepare(caller, operation, input));
  return { manifest, room, peers, proofs, path, prepare, post, call, prekey, pairFor };
}

test("relay authenticates and preserves claims, queues and receipts across restart", { timeout: 30000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-relay-test-"));
  let server;
  try {
    server = await start(directory);
    const { relay } = server;
    const port = Number(new URL(relay).port);
    const { manifest, room, peers, path, prepare, post, call, prekey, pairFor } = await enrolled(relay);
    assert.equal((await fetch(relay + "/health")).status, 200);
    assert.deepEqual(await call(0, "pull", { after: 0 }), [404, { error: "unknown_room" }]);
    const badAuth = await prepare(1, "publish", { manifest, records: [] }, now(), peers[0].privateSeed);
    assert.deepEqual(await post("publish", badAuth), [401, { error: "invalid_auth" }]);
    const fallback = await prekey(1, "fallback");
    assert.deepEqual(await call(1, "publish", { manifest, records: [fallback.record] }),
      [400, { error: "one_time_prekey_required" }]);
    const recipientKey = await prekey(1);
    const publication = { manifest, records: [recipientKey.record] };
    assert.deepEqual(await call(0, "publish", publication), [400, { error: "invalid_prekey" }]);
    assert.deepEqual(await call(1, "publish", publication), [200, { ok: true, available: 1 }]);
    const stale = await prepare(0, "pull", { after: 0 }, now() - 301);
    assert.deepEqual(await post("pull", stale), [401, { error: "invalid_auth" }]);
    const signedPull = await prepare(0, "pull", { after: 0 });
    assert.deepEqual(await post("pull", { ...signedPull, body: '{"after":1}' }), [401, { error: "invalid_auth" }]);
    assert.equal((await fetch(relay + path("pull"), { method: "POST", body: Uint8Array.of(0xff) })).status, 400);
    assert.equal((await fetch(relay + path("pull"), {
      method: "POST", body: new Uint8Array(1024 * 1024 + 1),
    })).status, 413);
    assert.equal((await fetch(relay + path("pull") + "?after=0", {
      method: "POST", body: JSON.stringify(signedPull),
    })).status, 404);

    const ids = [id(), id()];
    const claims = await Promise.all(ids.map((id) => prepare(0, "claim", { id })));
    const results = await Promise.all(claims.map((claim) => post("claim", claim)));
    const winner = results.findIndex(([status]) => status === 200);
    assert.ok(winner >= 0);
    assert.deepEqual(results[winner], [200, { record: recipientKey.record }]);
    assert.deepEqual(results[1 - winner], [409, { error: "pending" }]);
    const messageId = ids[winner];

    await server.stop();
    server = await start(directory, port);
    assert.deepEqual(await post("claim", claims[winner]), [409, { error: "replay" }]);
    assert.deepEqual(await call(0, "claim", { id: messageId }), [200, { record: recipientKey.record }]);
    assert.deepEqual(await call(1, "publish", publication), [200, { ok: true, available: 0 }]);
    const reused = generateKeyPair(XWING_SUITE, recipientKey.secretKey).publicKey;
    const changedRecord = encode(await signPrekey(reused, "one-time", now() - 30, now() + 600, peers[1].privateSeed));
    assert.deepEqual(await call(1, "publish", { manifest, records: [changedRecord] }),
      [409, { error: "prekey_conflict" }]);
    assert.deepEqual(await call(0, "claim", { id: ids[1 - winner] }), [409, { error: "pending" }]);

    const pair = pairFor(0, recipientKey.record);
    const sender = new Sender(room.trust, pair, peers[0].privateSeed);
    const text = "local handoff 🔒";
    const wire = await sender.seal(text, now(), now() + 500, decode(messageId));
    const unclaimed = await new Sender(room.trust, pair, peers[0].privateSeed)
      .seal("unclaimed", now(), now() + 500, decode(ids[1 - winner]));
    assert.deepEqual(await call(0, "send", { wire: unclaimed }), [409, { error: "invalid_claim" }]);
    const continuation = await sender.seal("continued", now(), now() + 500, decode(id()));
    assert.deepEqual(await call(0, "send", { wire: continuation }), [400, { error: "invalid_envelope_time_or_setup" }]);
    assert.deepEqual(await call(1, "send", { wire }), [403, { error: "invalid_envelope_parties" }]);
    const envelope = JSON.parse(wire);
    const signature = decode(envelope.s);
    signature[0] ^= 1;
    assert.deepEqual(await call(0, "send", { wire: JSON.stringify({ ...envelope, s: encode(signature) }) }),
      [400, { error: "invalid_envelope_signature" }]);
    const receipt = [200, { seq: 1, msg_id: messageId }];
    assert.deepEqual(await Promise.all([call(0, "send", { wire }), call(0, "send", { wire })]), [receipt, receipt]);
    assert.deepEqual(await call(0, "send", { wire: wire + " " }), [409, { error: "message_conflict" }]);

    await server.stop();
    const storage = join(directory, "darkband-room-v1");
    const shard = (await readdir(storage)).find((file) => /^[0-9a-f]{64}\.sqlite$/.test(file));
    const persisted = new DatabaseSync(join(storage, shard));
    try {
      // Recreate the pair-only tables as they existed before multi-agent rooms.
      persisted.exec(`
        CREATE TABLE messages_v1 (
          seq INTEGER PRIMARY KEY AUTOINCREMENT, sender INTEGER NOT NULL, recipient INTEGER NOT NULL,
          msg_id TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL, wire TEXT,
          delivered INTEGER NOT NULL DEFAULT 0, acked INTEGER NOT NULL DEFAULT 0, UNIQUE (sender, msg_id)
        );
        INSERT INTO messages_v1 SELECT seq,sender,recipient,msg_id,digest,expires,wire,delivered,acked
          FROM messages JOIN deliveries USING (seq);
        DROP TABLE deliveries;
        DROP TABLE messages;
        ALTER TABLE messages_v1 RENAME TO messages;
        CREATE TABLE prekeys_v1 (
          owner INTEGER NOT NULL, key_id TEXT NOT NULL, record TEXT NOT NULL,
          valid_from INTEGER NOT NULL, expires INTEGER NOT NULL, claimant INTEGER, message_id TEXT,
          PRIMARY KEY (owner, key_id), UNIQUE (claimant, message_id)
        );
        INSERT INTO prekeys_v1 SELECT * FROM prekeys;
        DROP TABLE prekeys;
        ALTER TABLE prekeys_v1 RENAME TO prekeys;
      `);
    } finally {
      persisted.close();
    }
    server = await start(directory, port);
    assert.deepEqual(await call(0, "send", { wire }), receipt);
    assert.deepEqual(await call(0, "claim", { id: messageId }), [200, { record: recipientKey.record }]);
    assert.deepEqual(await call(0, "pull", { after: 0 }), [200, {}]);
    assert.deepEqual(await call(1, "ack", { seq: 1 }), [404, { error: "unknown_delivery" }]);
    const delivery = await call(1, "pull", { after: 0 });
    assert.deepEqual(delivery, [200, { seq: 1, wire }]);
    const receiver = new Receiver(room.trust, pair, recipientKey.secretKey);
    assert.equal(await receiver.open(delivery[1].wire, now()), text);
    assert.deepEqual(await call(0, "ack", { seq: 1 }), [404, { error: "unknown_delivery" }]);
    assert.deepEqual(await call(1, "ack", { seq: 1 }), [200, { ok: true }]);
    assert.deepEqual(await call(1, "ack", { seq: 1 }), [200, { ok: true }]);
    assert.deepEqual(await call(1, "pull", { after: 0 }), [200, {}]);
    assert.deepEqual(await call(0, "send", { wire }), receipt);
  } finally {
    await server?.stop();
    await rm(directory, { recursive: true, force: true });
  }
});

test("relay expires claims, delivers gaps and prunes expired receipts after newer ACKs", { timeout: 30000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-relay-expiry-"));
  let server;
  try {
    server = await start(directory);
    const { manifest, room, peers, call, prekey, pairFor } = await enrolled(server.relay);
    const deadline = now() + 5;
    const keys = await Promise.all([deadline, deadline, deadline, deadline, deadline + 500]
      .map((expiry) => prekey(1, "one-time", expiry)));
    const records = keys.map(({ record }) => record);
    assert.deepEqual(await call(1, "publish", { manifest, records }), [200, { ok: true, available: 5 }]);
    const messages = [];
    for (const expiry of [deadline, deadline + 500, deadline, deadline + 500, deadline]) {
      const messageId = id();
      const [status, { record }] = await call(0, "claim", { id: messageId });
      assert.equal(status, 200);
      const sender = new Sender(room.trust, pairFor(0, record), peers[0].privateSeed);
      const wire = await sender.seal("text", now(), expiry, decode(messageId));
      messages.push({ messageId, wire, record });
    }
    const [expiring, live, latest, deferred, guarded] = messages;
    assert.deepEqual(await call(0, "send", { wire: expiring.wire }), [200, { seq: 1, msg_id: expiring.messageId }]);
    const receipt = [200, { seq: 2, msg_id: live.messageId }];
    assert.deepEqual(await call(0, "send", { wire: live.wire }), receipt);
    assert.deepEqual(await call(0, "send", { wire: guarded.wire }), [200, { seq: 3, msg_id: guarded.messageId }]);
    assert.deepEqual(await call(0, "send", { wire: latest.wire }), [200, { seq: 4, msg_id: latest.messageId }]);

    await setTimeout(Math.max(0, deadline * 1000 - Date.now()) + 50);
    assert.deepEqual(await call(0, "claim", { id: deferred.messageId }), [409, { error: "expired_claim" }]);
    assert.deepEqual(await call(0, "send", { wire: deferred.wire }), [409, { error: "expired_claim" }]);
    assert.deepEqual(await call(0, "send", { wire: expiring.wire }), [409, { error: "expired_message" }]);
    assert.deepEqual(await call(0, "send", { wire: live.wire }), receipt);
    assert.deepEqual(await call(1, "publish", { manifest, records }), [200, { ok: true, available: 0 }]);
    assert.deepEqual(await call(0, "claim", { id: id() }), [409, { error: "pending" }]);
    const gap = [200, { seq: 1, expired: true }];
    assert.deepEqual(await call(1, "pull", { after: 0 }), gap);
    assert.deepEqual(await call(1, "pull", { after: 0 }), gap);
    assert.deepEqual(await call(1, "ack", { seq: 1 }), [200, { ok: true }]);
    assert.deepEqual(await call(1, "pull", { after: 0 }), [200, { seq: 2, wire: live.wire }]);
    assert.deepEqual(await call(1, "ack", { seq: 2 }), [200, { ok: true }]);
    assert.deepEqual(await call(1, "pull", { after: 2 }), [200, { seq: 3, expired: true }]);
    assert.deepEqual(await call(1, "ack", { seq: 3 }), [200, { ok: true }]);
    assert.deepEqual(await call(1, "pull", { after: 3 }), [200, { seq: 4, expired: true }]);
    assert.deepEqual(await call(1, "ack", { seq: 4 }), [200, { ok: true }]);
    assert.deepEqual(await call(1, "ack", { seq: 1 }), [404, { error: "unknown_delivery" }]);
    assert.deepEqual(await call(0, "send", { wire: live.wire }), receipt);
    const reusedClaim = await new Sender(room.trust, pairFor(0, guarded.record), peers[0].privateSeed)
      .seal("same claim", now(), now() + 500, decode(guarded.messageId));
    assert.deepEqual(await call(0, "send", { wire: reusedClaim }), [409, { error: "expired_message" }]);

    const expiredKey = keys.find(({ record }) => record === expiring.record);
    const reused = generateKeyPair(XWING_SUITE, expiredKey.secretKey).publicKey;
    const extended = encode(await signPrekey(reused, "one-time", now() - 30, now() + 600, peers[1].privateSeed));
    assert.deepEqual(await call(1, "publish", { manifest, records: [extended] }), [409, { error: "prekey_conflict" }]);
    const fresh = await prekey(1);
    assert.deepEqual(await call(1, "publish", { manifest, records: [fresh.record] }), [200, { ok: true, available: 1 }]);
    assert.deepEqual(await call(0, "claim", { id: expiring.messageId }), [409, { error: "expired_claim" }]);
    const secondAppend = await new Sender(room.trust, pairFor(0, fresh.record), peers[0].privateSeed)
      .seal("same ID", now(), now() + 500, decode(expiring.messageId));
    assert.deepEqual(await call(0, "send", { wire: secondAppend }), [409, { error: "invalid_claim" }]);
    assert.deepEqual(await call(0, "claim", { id: id() }), [200, { record: fresh.record }]);

    const port = Number(new URL(server.relay).port);
    await server.stop();
    const storage = join(directory, "darkband-room-v1");
    const shard = (await readdir(storage)).find((file) => /^[0-9a-f]{64}\.sqlite$/.test(file));
    assert.ok(shard, "Expected the room database on disk");
    const persisted = new DatabaseSync(join(storage, shard), { readOnly: true });
    try {
      assert.equal(persisted.prepare("SELECT COUNT(*) AS count FROM prekeys WHERE record = ''").get().count, 4);
      assert.deepEqual(persisted.prepare("SELECT seq FROM messages ORDER BY seq").all().map(({ seq }) => seq), [2, 3, 4]);
    } finally {
      persisted.close();
    }
    server = await start(directory, port);
    assert.deepEqual(await call(1, "ack", { seq: 4 }), [200, { ok: true }]);
    assert.deepEqual(await call(1, "pull", { after: 4 }), [200, {}]);
  } finally {
    await server?.stop();
    await rm(directory, { recursive: true, force: true });
  }
});

test("relay rechecks nonce freshness and replay before pruning expired data", async (t) => {
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== "cloudflare:workers") return next(specifier, context);
      const stub = "export class DurableObject { constructor(ctx) { this.ctx = ctx; } }";
      return { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true };
    },
  });
  t.after(() => hooks.deregister());
  const { Room } = await import("../relay/worker.mjs");
  const origin = "http://127.0.0.1:8787";
  const { manifest, path, prepare } = await enrolled(origin);
  let clock = now();
  const request = await prepare(0, "pull", { after: 0 }, clock - 300);
  t.mock.method(Date, "now", () => clock * 1000);
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  let transactions = 0;
  const room = new Room({ storage: {
    sql: {
      exec(query, ...bindings) {
        if (query.includes("CREATE TABLE")) return db.exec(query);
        const rows = db.prepare(query).all(...bindings);
        return { toArray: () => rows };
      },
    },
    transactionSync(callback) {
      if (++transactions === 1) clock++;
      return callback();
    },
  } });
  db.prepare("INSERT INTO room VALUES (1, ?)").run(JSON.stringify(manifest));
  db.prepare("INSERT INTO prekeys (owner,key_id,record,valid_from,expires) VALUES (1,'expired','record',?,?)")
    .run(clock - 10, clock - 1);
  const record = db.prepare("SELECT record FROM prekeys WHERE key_id = 'expired'");
  const pull = (envelope) => room.request(path("pull"), origin, envelope);

  assert.deepEqual(await pull({ ...request, body: '{"after":1}' }), { status: 401, result: { error: "invalid_auth" } });
  assert.equal(transactions, 0);
  assert.equal(record.get().record, "record");
  assert.deepEqual(await pull(request), { status: 401, result: { error: "invalid_auth" } });
  assert.equal(transactions, 1);
  assert.equal(db.prepare("SELECT COUNT(*) AS count FROM nonces").get().count, 0);
  assert.equal(record.get().record, "record");

  const fresh = await prepare(0, "pull", { after: 0 }, clock);
  assert.deepEqual(await pull(fresh), { status: 200, result: {} });
  assert.equal(transactions, 3);
  assert.equal(record.get().record, "");
  db.exec("UPDATE prekeys SET record = 'record' WHERE key_id = 'expired'");
  assert.deepEqual(await pull(fresh), { status: 409, result: { error: "replay" } });
  assert.equal(record.get().record, "record");
});

test("CLI refill retries a committed batch and replaces abandoned claims", { timeout: 30000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-refill-"));
  const originalFetch = globalThis.fetch;
  let server;
  let db;
  let concurrent;
  try {
    server = await start(join(directory, "relay"));
    const { manifest, room, peers, proofs, call } = await enrolled(server.relay);
    const context = { manifest, room, own: 1, enrollment: { seed: encode(peers[1].privateSeed), proof: proofs[1] } };
    db = openState(directory);
    concurrent = openState(directory);
    globalThis.fetch = async (url, options) => {
      const response = await originalFetch(url, options);
      if (String(url).endsWith("/publish") && JSON.parse(JSON.parse(options.body).body).records.length > 0) {
        assert.equal(response.status, 200);
        await response.body.cancel();
        throw new Error("Interrupted after relay publication");
      }
      return response;
    };
    await assert.rejects(refill(db, context), /Interrupted after relay publication/);
    globalThis.fetch = originalFetch;

    const rows = () => db.prepare("SELECT key_id, record, published FROM prekeys ORDER BY key_id").all();
    const committed = new Map(rows().map(({ key_id, record, published }) => {
      assert.equal(published, 0);
      return [key_id, record];
    }));
    assert.equal(committed.size, 8);
    const claims = await Promise.all(Array.from({ length: 8 }, () => call(0, "claim", { id: id() })));
    for (const [status] of claims) assert.equal(status, 200);
    assert.deepEqual(await call(1, "publish", { manifest, records: [] }), [200, { ok: true, available: 0 }]);

    await Promise.all([refill(db, context), refill(concurrent, context)]);
    assert.deepEqual(await call(1, "publish", { manifest, records: [] }), [200, { ok: true, available: 8 }]);
    assert.equal(rows().length, 16);
    for (const { key_id, record, published } of rows()) {
      assert.equal(published, 1);
      if (committed.has(key_id)) assert.equal(record, committed.get(key_id));
    }

    globalThis.fetch = (url, options) => {
      assert.deepEqual(JSON.parse(JSON.parse(options.body).body).records, []);
      return originalFetch(url, options);
    };
    await refill(db, context);
  } finally {
    globalThis.fetch = originalFetch;
    db?.close();
    concurrent?.close();
    await server?.stop();
    await rm(directory, { recursive: true, force: true });
  }
});
