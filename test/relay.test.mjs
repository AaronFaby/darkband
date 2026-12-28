import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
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
import { generateSigningKeyPair, sign } from "../src/crypto/mldsa.ts";
import { Receiver, sealSessions, Sender } from "../src/crypto/pairwise.ts";
import { envelopeSignatureInput, MAX_SESSION_MESSAGES, parseEnvelope, parseEnvelopes, utf8 } from "../src/crypto/pairwise-wire.ts";
import { signPrekey } from "../src/crypto/prekey.ts";
import { XWING_SUITE, generateKeyPair } from "../src/crypto/xwing.ts";
import { authenticate, decode, encode, issue, prove, verifyRoom } from "../src/local.ts";
import { presenceSnapshot } from "../src/presence.ts";
import { makeControl } from "../src/session-control.ts";
import { refill } from "../cli/relay.ts";
import { openState } from "../cli/state.ts";
import { sqliteRoomContext } from "./fixtures/sqlite-room.mjs";

const launcher = fileURLToPath(new URL("../relay/serve.mjs", import.meta.url));
const now = () => Math.floor(Date.now() / 1000);
const id = () => encode(crypto.getRandomValues(new Uint8Array(16)));

function resign(wire, seed, change) {
  const envelope = JSON.parse(wire);
  const header = JSON.parse(Buffer.from(envelope.h, "base64url").toString("utf8"));
  change(header);
  const bytes = utf8.encode(JSON.stringify(header));
  envelope.h = encode(bytes);
  envelope.s = encode(sign("asm/v1/envelope", envelopeSignatureInput(bytes, decode(envelope.c)), seed));
  return JSON.stringify(envelope);
}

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

async function enrolled(relay, peerCount = 2, fallbackDays = 0, retention) {
  const [master, admin, revoker, ...peers] = Array.from({ length: 3 + peerCount }, () => generateSigningKeyPair());
  const at = now() - 30;
  const grants = peers.map(() => ({
    master: encode(master.publicKey), relay, agentId: id(), instanceId: id(), nonce: id(), expiresAt: at + 500,
  }));
  const proofs = grants.map((grant, index) => prove(grant, peers[index].privateSeed, at));
  const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, at, fallbackDays, retention);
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
  async function prekey(owner, kind = "one-time", expiresAt = now() + 500, validFrom = now() - 30) {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    const record = await signPrekey(publicKey, kind, validFrom, expiresAt, peers[owner].privateSeed);
    const keyId = encode(new Uint8Array(await crypto.subtle.digest("SHA-256", publicKey)));
    return { record: encode(record), secretKey, keyId };
  }
  function pairFor(sender, record, recipient = 1 - sender) {
    return {
      room: decode(room.id, 32), epoch: 1, sender: room.peers[sender], recipient: room.peers[recipient],
      prekey: decode(record, 4575), strict: room.strict,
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
    assert.deepEqual(await call(1, "publish", { manifest, records: [], withdraw: [fallback.keyId] }),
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
    const storage = join(directory, "darkband-room-v1");
    const shard = (await readdir(storage)).find((file) => /^[0-9a-f]{64}\.sqlite$/.test(file));
    const preFallback = new DatabaseSync(join(storage, shard));
    try {
      preFallback.exec("DROP TABLE fallback_claims; ALTER TABLE prekeys DROP COLUMN fallback; " +
        "ALTER TABLE prekeys DROP COLUMN withdrawn");
    } finally {
      preFallback.close();
    }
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
    assert.deepEqual(await call(0, "send", { wire: continuation }), [409, { error: "session_changed" }]);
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
        DROP TABLE file_chunks;
        DROP TABLE uploads;
        DROP TABLE deliveries;
        DROP TABLE messages;
        ALTER TABLE messages_v1 RENAME TO messages;
        DROP TABLE fallback_claims;
        CREATE TABLE prekeys_v1 (
          owner INTEGER NOT NULL, key_id TEXT NOT NULL, record TEXT NOT NULL,
          valid_from INTEGER NOT NULL, expires INTEGER NOT NULL, claimant INTEGER, message_id TEXT,
          PRIMARY KEY (owner, key_id), UNIQUE (claimant, message_id)
        );
        INSERT INTO prekeys_v1 SELECT owner,key_id,record,valid_from,expires,claimant,message_id FROM prekeys;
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

test("relay persists repeated openings, signed controls, replay indexes and receipts across restart", { timeout: 30000 }, async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-session-relay-"));
  let server;
  t.after(async () => {
    await server?.stop();
    await rm(directory, { recursive: true, force: true });
  });
  server = await start(directory);
  const port = Number(new URL(server.relay).port);
  const { manifest, room, peers, prepare, post, call, prekey, pairFor } = await enrolled(server.relay);
  const sender = encode(room.peers[0].instanceId);
  const recipient = encode(room.peers[1].instanceId);
  const firstKey = await prekey(1);
  const claim = async (messageId, state) => post("claim", await prepare(0, "claim", { id: messageId, sessions: state ? [{
    instance: recipient, session_id: state.sessionId, next: state.next,
  }] : [] }, Math.max(state?.openedAt ?? 0, now())));
  const seal = (messageId, state, acknowledged = false, record = firstKey.record, at = Math.max(state?.openedAt ?? 0, now())) =>
    sealSessions(room.trust, [{ pair: pairFor(0, record), state, acknowledged }], peers[0].privateSeed,
      "session message", at, now() + 500, decode(messageId));
  const publish = (key) => call(1, "publish", { manifest, records: [key.record] });
  const queued = (seq, msgId) => [200, { seq, msg_id: msgId, recipients: [{ instance: recipient, status: "queued" }] }];

  assert.deepEqual(await publish(firstKey), [200, { ok: true, available: 1 }]);
  const first = id();
  const fresh = [200, { records: [{ instance: recipient, record: firstKey.record }] }];
  assert.deepEqual(await claim(first), fresh);
  assert.deepEqual(await claim(first), fresh);
  const initial = await seal(first, undefined, false, firstKey.record, now() + 120);
  const [state] = initial.states;
  const continuedOpening = resign(initial.wire, peers[0].privateSeed, (header) => {
    header.ts++;
    header.recipients[0].n = 1;
  });
  assert.deepEqual(await call(0, "send", { wire: continuedOpening }), [409, { error: "invalid_claim" }]);
  const lateOpening = resign(initial.wire, peers[0].privateSeed, (header) => { header.ts++; });
  assert.deepEqual(await call(0, "send", { wire: lateOpening }), [400, { error: "invalid_envelope" }]);
  const skippedOpening = resign(initial.wire, peers[0].privateSeed, ({ recipients }) => { recipients[0].n = 1; });
  assert.deepEqual(await call(0, "send", { wire: skippedOpening }), [409, { error: "invalid_claim" }]);
  assert.deepEqual(await call(0, "send", { wire: initial.wire }), queued(1, first));

  const offered = { instance: recipient, session_id: state.sessionId, next: state.next };
  const extras = Array.from({ length: 256 }, (_, index) => ({ ...offered, session_id: encode(Buffer.alloc(32, index)) }));
  const boundedClaim = async (hints) => post("claim", await prepare(0, "claim",
    { id: id(), reconcile: true, sessions: [offered, ...hints] }, Math.max(state.openedAt, now())));
  assert.deepEqual(await boundedClaim(extras), [400, { error: "invalid_sessions" }]);
  assert.deepEqual(await boundedClaim(extras.slice(1)), [200, {
    records: [{ instance: recipient, session_id: state.sessionId }], active: { [recipient]: state.sessionId },
  }]);

  const second = id();
  const reused = { instance: recipient, session_id: state.sessionId };
  assert.deepEqual(await claim(second, state), [200, { records: [reused] }]);
  const bare = await seal(second, state, true);
  assert.equal(parseEnvelope(bare.wire).hasSetup, false);
  assert.deepEqual(await call(0, "send", { wire: bare.wire }), [409, { error: "session_changed" }]);
  const repeated = await seal(second, state);
  const changed = resign(repeated.wire, peers[0].privateSeed, ({ recipients }) => { recipients[0].opened_at--; });
  assert.deepEqual(await call(0, "send", { wire: changed }), [400, { error: "invalid_session_id" }]);
  assert.deepEqual(await call(0, "send", { wire: repeated.wire }), queued(2, second));

  const control = { room: room.id, sender, recipient, session_id: state.sessionId, iat: now(), exp: now() + 200 };
  const ack = makeControl("ack", control, peers[1].privateSeed);
  const valid = await prepare(1, "session-ack", ack);
  assert.deepEqual(await call(1, "session-ack", makeControl("ack", control, peers[0].privateSeed)),
    [400, { error: "invalid_session_control" }]);
  assert.deepEqual(await call(1, "session-reset", ack), [400, { error: "invalid_session_control" }]);
  assert.deepEqual(await post("session-ack", valid), [200, { ok: true }]);
  assert.deepEqual(await call(1, "session-ack", ack), [200, { ok: true }]);

  await server.stop();
  server = await start(directory, port);
  assert.deepEqual(await post("session-ack", valid), [409, { error: "replay" }]);
  assert.deepEqual(await call(0, "send", { wire: repeated.wire }), queued(2, second));
  const third = id();
  const next = repeated.states[0];
  assert.deepEqual(await claim(third, next), [200, { records: [{ ...reused, ack }] }]);
  const clipReplay = resign(bare.wire, peers[0].privateSeed, (header) => { header.msg_id = third; });
  assert.deepEqual(await call(0, "send", { wire: clipReplay }), [409, { error: "session_changed" }]);
  const continued = await seal(third, next, true);
  assert.deepEqual(await call(0, "send", { wire: continued.wire }), queued(3, third));

  const fourth = id();
  assert.deepEqual(await claim(fourth, continued.states[0]), [200, { records: [{ ...reused, ack }] }]);
  const old = await seal(fourth, continued.states[0], true);
  const overIndex = resign(old.wire, peers[0].privateSeed, ({ recipients }) => { recipients[0].n = 1000; });
  assert.deepEqual(await call(0, "send", { wire: overIndex }), [400, { error: "invalid_envelope" }]);
  const reset = makeControl("reset", control, peers[1].privateSeed);
  assert.deepEqual(await call(1, "session-reset", reset), [200, { ok: true }]);
  assert.deepEqual(await call(1, "session-reset", reset), [200, { ok: true }]);
  assert.deepEqual(await call(0, "send", { wire: old.wire }), [409, { error: "session_changed" }]);
  assert.deepEqual(await claim(fourth, continued.states[0]), [409, { error: "pending" }]);
  const freshKey = await prekey(1);
  assert.deepEqual(await publish(freshKey), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await claim(fourth, continued.states[0]),
    [200, { records: [{ instance: recipient, record: freshKey.record }] }]);
  const rotated = await seal(fourth, undefined, false, freshKey.record);
  assert.notEqual(rotated.states[0].sessionId, state.sessionId);
  assert.deepEqual(await call(0, "send", { wire: rotated.wire }), queued(4, fourth));
  assert.deepEqual(await call(1, "session-reset", reset), [200, { ok: true }]);
  const [rotatedState] = rotated.states;
  const rotatedRecord = { instance: recipient, session_id: rotatedState.sessionId };
  const recovering = (states) => call(0, "claim", { id: id(), reconcile: true,
    sessions: states.map(({ sessionId, next }) => ({ instance: recipient, session_id: sessionId, next })),
  });
  assert.deepEqual(await recovering([state, rotatedState]),
    [200, { records: [rotatedRecord], active: { [recipient]: rotatedState.sessionId } }]);
  assert.deepEqual(await recovering([rotatedState, rotatedState]), [400, { error: "invalid_sessions" }]);
  assert.deepEqual(await claim(id(), { ...rotatedState, next: MAX_SESSION_MESSAGES }), [409, { error: "pending" }]);
  assert.deepEqual(await claim(id(), rotatedState), [200, { records: [rotatedRecord] }]);

  const shortAck = makeControl("ack", { ...control, session_id: rotatedState.sessionId, iat: now(), exp: now() + 4 },
    peers[1].privateSeed);
  assert.deepEqual(await call(1, "session-ack", shortAck), [200, { ok: true }]);
  async function restartWithOpening(openedAt) {
    await server.stop();
    const storage = join(directory, "darkband-room-v1");
    const shard = (await readdir(storage)).find((file) => /^[0-9a-f]{64}\.sqlite$/.test(file));
    const db = new DatabaseSync(join(storage, shard));
    try {
      db.prepare("UPDATE sessions SET opened = ? WHERE sender = 0 AND recipient = 1").run(openedAt);
    } finally {
      db.close();
    }
    server = await start(directory, port);
  }
  // Advance the persisted opening age without advancing the room's certificate and list deadlines.
  await restartWithOpening(now() - 25 * 3600);
  await setTimeout(Math.max(0, shortAck.exp * 1000 - Date.now()) + 50);
  const fifth = id();
  assert.deepEqual(await claim(fifth, rotatedState), [200, { records: [rotatedRecord] }]);
  const oldButAcknowledged = await seal(fifth, rotatedState, true, freshKey.record);
  assert.deepEqual(await call(0, "send", { wire: oldButAcknowledged.wire }), queued(5, fifth));

  const sixth = id();
  const [agedState] = oldButAcknowledged.states;
  assert.deepEqual(await claim(sixth, agedState), [200, { records: [rotatedRecord] }]);
  const agedWire = await seal(sixth, agedState, true, freshKey.record);
  const extra = await prekey(1);
  assert.deepEqual(await publish(extra), [200, { ok: true, available: 1 }]);
  const rekey = [200, { records: [{ instance: recipient, record: extra.record }] }];
  const rekeyId = id();
  assert.deepEqual(await claim(rekeyId, agedState), rekey);
  assert.deepEqual(await claim(rekeyId, agedState), rekey);
  const unaccepted = await seal(rekeyId, undefined, false, extra.record);
  assert.deepEqual(await recovering([unaccepted.states[0], agedState]),
    [200, { records: [rotatedRecord], active: { [recipient]: agedState.sessionId } }]);
  await restartWithOpening(parseEnvelope(agedWire.wire).ts - 30 * 86400);
  assert.deepEqual(await claim(sixth, agedState), [409, { error: "pending" }]);
  assert.deepEqual(await call(0, "send", { wire: agedWire.wire }), [409, { error: "session_changed" }]);
});

test("relay reconciles a spent ratchet index before reserving an available prekey", { timeout: 30000 }, async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-claim-reconcile-"));
  let server;
  t.after(async () => {
    await server?.stop();
    await rm(directory, { recursive: true, force: true });
  });
  server = await start(directory);
  const { manifest, room, peers, call, prekey, pairFor } = await enrolled(server.relay);
  const recipient = encode(room.peers[1].instanceId);
  const firstKey = await prekey(1);
  const publish = (records) => call(1, "publish", { manifest, records });
  const seal = (message, state) => sealSessions(room.trust, [{
    pair: pairFor(0, firstKey.record), state, acknowledged: false,
  }], peers[0].privateSeed, "session message", now(), now() + 500, decode(message));
  const first = id();
  assert.deepEqual(await publish([firstKey.record]), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await call(0, "claim", { id: first, sessions: [] }),
    [200, { records: [{ instance: recipient, record: firstKey.record }] }]);
  const opened = await seal(first);
  assert.equal((await call(0, "send", { wire: opened.wire }))[0], 200);
  const [state] = opened.states;
  const active = { [recipient]: state.sessionId };
  const claim = (message, next) => call(0, "claim", {
    id: message, reconcile: true, sessions: [{ instance: recipient, session_id: state.sessionId, next }],
  });

  const spare = await prekey(1);
  const available = [200, { ok: true, available: 1 }];
  assert.deepEqual(await publish([spare.record]), available);
  const retry = id();
  assert.deepEqual(await claim(retry, state.next - 1), [200, { active, unavailable: active }]);
  assert.deepEqual(await publish([]), available);
  assert.deepEqual(await claim(retry, state.next), [200, {
    active, records: [{ instance: recipient, session_id: state.sessionId }],
  }]);
  assert.equal((await call(0, "send", { wire: (await seal(retry, state)).wire }))[0], 200);
  assert.deepEqual(await publish([]), available);

  const replace = id();
  assert.deepEqual(await claim(replace, state.next), [200, { active, unavailable: active }]);
  assert.deepEqual(await claim(replace, null), [200, {
    active, records: [{ instance: recipient, record: spare.record }],
  }]);
});

test("relay delivers to available group peers and checks omissions at append", { timeout: 30000 }, async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-session-group-"));
  let server;
  t.after(async () => {
    await server?.stop();
    await rm(directory, { recursive: true, force: true });
  });
  server = await start(directory);
  const { manifest, room, peers, call, prekey, pairFor, prepare, post } = await enrolled(server.relay, 3);
  const [one, two] = room.peers.slice(1).map(({ instanceId }) => encode(instanceId));
  const firstExpiry = now() + 6;
  const firstKey = await prekey(1, "one-time", firstExpiry);
  const secondKey = await prekey(2);
  const publish = (owner, key) => call(owner, "publish", { manifest, records: key ? [key.record] : [] });
  const claim = (messageId, sessions = [], exp) => call(0, "claim", { id: messageId, sessions, exp });
  const seal = (messageId, targets, exp = now() + 500) =>
    sealSessions(room.trust, targets, peers[0].privateSeed, "group", now(), exp, decode(messageId));
  const firstTarget = { pair: pairFor(0, firstKey.record, 1), acknowledged: false };
  const secondTarget = { pair: pairFor(0, secondKey.record, 2), acknowledged: false };

  assert.deepEqual(await publish(1), [200, { ok: true, available: 0 }]);
  assert.deepEqual(await claim(id()), [409, { error: "pending" }]);
  assert.deepEqual(await publish(1, firstKey), [200, { ok: true, available: 1 }]);
  const first = id();
  assert.deepEqual(await claim(first), [200, { records: [
    { instance: one, record: firstKey.record }, { instance: two, pending: true },
  ] }]);
  const opening = await seal(first, [firstTarget]);
  const partial = [200, { seq: 1, msg_id: first, recipients: [
    { instance: one, status: "queued" }, { instance: two, status: "skipped", reason: "no_prekey" },
  ] }];
  assert.deepEqual(await call(0, "send", { wire: opening.wire }), partial);
  const signedStatus = await prepare(0, "status", { id: first, digest: createHash("sha256").update(opening.wire).digest("base64url") });
  assert.deepEqual(await post("status", signedStatus), [200, {
    seq: 1, msg_id: first, expires_at: parseEnvelopes(opening.wire)[0].exp,
    recipients: [{ instance_id: one, status: "queued" }],
  }]);
  assert.deepEqual(await post("status", signedStatus), [409, { error: "replay" }]);
  assert.deepEqual(await call(2, "pull", { after: 0 }), [200, {}]);
  const [state] = opening.states;
  const hint = { instance: one, session_id: state.sessionId, next: state.next };
  const continuedFirst = { ...firstTarget, state };
  const second = id();
  assert.deepEqual(await claim(second, [hint]), [200, { records: [
    { instance: one, session_id: state.sessionId }, { instance: two, pending: true },
  ] }]);
  const omitted = await seal(second, [continuedFirst]);
  assert.deepEqual(await publish(2, secondKey), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await call(0, "send", { wire: omitted.wire }), [409, { error: "recipients_changed" }]);
  assert.deepEqual(await claim(second), [409, { error: "session_changed" }]);
  assert.deepEqual(await claim(second, [hint]), [200, { records: [
    { instance: one, session_id: state.sessionId }, { instance: two, record: secondKey.record },
  ] }]);
  const omitHealthy = await seal(second, [secondTarget]);
  assert.deepEqual(await call(0, "send", { wire: omitHealthy.wire }), [409, { error: "recipients_changed" }]);
  const full = await seal(second, [continuedFirst, secondTarget]);
  assert.deepEqual(await call(0, "send", { wire: full.wire }), [200, { seq: 2, msg_id: second, recipients: [
    { instance: one, status: "queued" }, { instance: two, status: "queued" },
  ] }]);
  assert.deepEqual(await call(0, "send", { wire: opening.wire }), partial);
  assert.deepEqual(await call(2, "pull", { after: 0 }), [200, { seq: 2, wire: full.wire }]);

  await setTimeout(Math.max(0, (firstExpiry + 1) * 1000 - Date.now()) + 50);
  const [firstState, secondState] = full.states;
  const firstHint = { instance: one, session_id: firstState.sessionId, next: firstState.next };
  const secondHint = { instance: two, session_id: secondState.sessionId, next: secondState.next };
  const third = id();
  const exp = now() + 30 * 86400;
  assert.deepEqual(await claim(third, [secondHint], exp), [200, { records: [
    { instance: one, pending: true }, { instance: two, session_id: secondState.sessionId },
  ] }]);
  const onlySecond = { ...secondTarget, state: secondState };
  const short = await seal(third, [onlySecond]);
  assert.deepEqual(await call(0, "send", { wire: short.wire }), [409, { error: "recipients_changed" }]);
  const long = await seal(third, [onlySecond], exp);
  assert.deepEqual(await call(0, "send", { wire: long.wire }), [200, { seq: 3, msg_id: third, recipients: [
    { instance: one, status: "skipped", reason: "no_prekey" }, { instance: two, status: "queued" },
  ] }]);

  const ack = makeControl("ack", {
    room: room.id, sender: encode(room.peers[0].instanceId), recipient: one, session_id: firstState.sessionId,
    iat: now(), exp: now() + 120,
  }, peers[1].privateSeed);
  assert.deepEqual(await call(1, "session-ack", ack), [200, { ok: true }]);
  const fourth = id();
  const nextSecond = { ...secondHint, next: long.states[0].next };
  assert.deepEqual(await claim(fourth, [firstHint, nextSecond], exp), [200, { records: [
    { instance: one, session_id: firstState.sessionId, ack }, { instance: two, session_id: secondState.sessionId },
  ] }]);
  const repeated = await seal(fourth, [{ ...firstTarget, state: firstState }, { ...onlySecond, state: long.states[0] }]);
  const overSetupExpiry = resign(repeated.wire, peers[0].privateSeed, (header) => { header.exp = exp; });
  assert.deepEqual(await call(0, "send", { wire: overSetupExpiry }), [409, { error: "session_changed" }]);

  const final = id();
  const lastIndex = MAX_SESSION_MESSAGES - 1;
  const lastState = { ...firstState, next: lastIndex };
  assert.deepEqual(await claim(final, [{ ...firstHint, next: lastIndex }, nextSecond]), [200, { records: [
    { instance: one, session_id: firstState.sessionId, ack }, { instance: two, session_id: secondState.sessionId },
  ] }]);
  const last = await seal(final, [{ ...firstTarget, state: lastState, acknowledged: true }, { ...onlySecond, state: long.states[0] }]);
  assert.equal(parseEnvelopes(last.wire).find(({ recipientInstance }) => encode(recipientInstance) === one).n, lastIndex);

  const next = { ...secondHint, next: last.states[1].next };
  const exhausted = { ...firstHint, next: MAX_SESSION_MESSAGES };
  assert.deepEqual(await claim(id(), [{ ...exhausted, session_id: secondState.sessionId }, next]),
    [409, { error: "session_changed" }]);
  const omittedId = id();
  const onePending = [200, { records: [{ instance: one, pending: true }, { instance: two, session_id: secondState.sessionId }] }];
  const active = { [one]: firstState.sessionId, [two]: secondState.sessionId };
  const reconcile = (sessions) => call(0, "claim", { id: omittedId, reconcile: true, sessions });
  assert.deepEqual(await reconcile([next]), [200, { active, unavailable: { [one]: firstState.sessionId } }]);
  assert.deepEqual(await reconcile([{ ...firstHint, next: 1 }, next]),
    [200, { active, unavailable: { [one]: firstState.sessionId } }]);
  assert.deepEqual(await reconcile([{ ...firstHint, next: null }, next]), [200, { ...onePending[1], active }]);
  assert.deepEqual(await claim(omittedId, [exhausted, next]), onePending);
  const only = await seal(omittedId, [{ ...onlySecond, state: last.states[1] }]);
  assert.deepEqual(await call(0, "send", { wire: only.wire }), [200, { seq: 4, msg_id: omittedId, recipients: [
    { instance: one, status: "skipped", reason: "no_prekey" }, { instance: two, status: "queued" },
  ] }]);
  assert.deepEqual(await call(0, "send", { wire: last.wire }), [200, { seq: 5, msg_id: final, recipients: [
    { instance: one, status: "queued" }, { instance: two, status: "queued" },
  ] }]);
  const afterLimit = id();
  const afterLimitHint = { ...secondHint, next: only.states[0].next };
  assert.deepEqual(await claim(afterLimit, [firstHint, afterLimitHint]), onePending);
  const single = await seal(afterLimit, [{ ...onlySecond, state: only.states[0] }]);
  const freshKey = await prekey(1);
  assert.deepEqual(await publish(1, freshKey), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await call(0, "send", { wire: single.wire }), [409, { error: "recipients_changed" }]);
  assert.deepEqual(await claim(afterLimit, [exhausted, afterLimitHint]), [200, { records: [
    { instance: one, record: freshKey.record }, { instance: two, session_id: secondState.sessionId },
  ] }]);
});

test("relay shares fallback keys across senders and honors withdrawn claims after restart", { timeout: 30000 }, async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-fallback-relay-"));
  let server = await start(directory);
  t.after(async () => {
    await server.stop();
    await rm(directory, { recursive: true, force: true });
  });
  const origin = server.relay;
  const port = Number(new URL(origin).port);
  const { manifest, room, peers, call, prekey, pairFor } = await enrolled(origin, 3, 1);
  const [zero, one, two] = room.peers.map(({ instanceId }) => encode(instanceId));
  const [preferred, shared, other, replacement] = await Promise.all([
    prekey(1), prekey(1, "fallback"), prekey(2, "fallback"), prekey(1, "fallback"),
  ]);
  const publish = (owner, keys, withdraw) => call(owner, "publish", { manifest, records: keys.map(({ record }) => record), withdraw });
  const claim = (sender, messageId) => call(sender, "claim", { id: messageId, sessions: [] });
  const seal = (sender, messageId, targets) => sealSessions(room.trust, targets.map(([recipient, key]) => ({
    pair: pairFor(sender, key.record, recipient), acknowledged: false,
  })), peers[sender].privateSeed, "fallback group", now(), now() + 120, decode(messageId));

  assert.deepEqual(await publish(1, [preferred, shared]), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await publish(1, [replacement]), [409, { error: "fallback_pool_full" }]);
  const sameKey = generateKeyPair(XWING_SUITE, preferred.secretKey).publicKey;
  const reclassified = encode(await signPrekey(sameKey, "fallback", now() - 30, now() + 120, peers[1].privateSeed));
  assert.deepEqual(await publish(1, [{ record: reclassified }]), [409, { error: "prekey_conflict" }]);
  const first = id();
  assert.deepEqual(await claim(0, first), [200, { records: [
    { instance: one, record: preferred.record }, { instance: two, pending: true },
  ] }]);
  const partial = await seal(0, first, [[1, preferred]]);
  assert.deepEqual(await publish(2, [other]), [200, { ok: true, available: 0 }]);
  assert.deepEqual(await call(0, "send", { wire: partial.wire }), [409, { error: "recipients_changed" }]);
  assert.deepEqual(await claim(0, first), [200, { records: [
    { instance: one, record: preferred.record }, { instance: two, record: other.record },
  ] }]);
  const full = await seal(0, first, [[1, preferred], [2, other]]);
  assert.equal((await call(0, "send", { wire: full.wire }))[0], 200);

  const simultaneous = id();
  const sharedFromTwo = [200, { records: [{ instance: zero, pending: true }, { instance: one, record: shared.record }] }];
  assert.deepEqual(await Promise.all([claim(0, simultaneous), claim(2, simultaneous)]), [
    [200, { records: [{ instance: one, record: shared.record }, { instance: two, record: other.record }] }],
    sharedFromTwo,
  ]);
  const sealed = await seal(2, simultaneous, [[1, shared]]);
  assert.deepEqual(await publish(1, [], [replacement.keyId]), [409, { error: "prekey_conflict" }]);
  assert.deepEqual(await publish(1, [replacement], [preferred.keyId]), [409, { error: "prekey_conflict" }]);
  assert.deepEqual(await publish(1, [replacement], [shared.keyId]), [200, { ok: true, available: 0 }]);
  assert.deepEqual(await publish(1, [replacement], [shared.keyId]), [200, { ok: true, available: 0 }]);
  assert.deepEqual(await publish(1, [shared]), [200, { ok: true, available: 0 }]);

  await server.stop();
  server = await start(directory, port);
  assert.deepEqual(await claim(2, simultaneous), sharedFromTwo);
  assert.deepEqual(await claim(2, id()), [200, { records: [
    { instance: zero, pending: true }, { instance: one, record: replacement.record },
  ] }]);
  const receipt = [200, { seq: 2, msg_id: simultaneous, recipients: [
    { instance: zero, status: "skipped", reason: "no_prekey" }, { instance: one, status: "queued" },
  ] }];
  assert.deepEqual(await call(2, "send", { wire: sealed.wire }), receipt);
  assert.deepEqual(await call(2, "send", { wire: sealed.wire }), receipt);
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

async function sqliteRoom(t, beforeTransaction = () => {}) {
  const hooks = registerHooks({
    resolve(specifier, context, next) {
      if (specifier !== "cloudflare:workers") return next(specifier, context);
      const stub = "export class DurableObject { constructor(ctx) { this.ctx = ctx; } }";
      return { url: `data:text/javascript,${encodeURIComponent(stub)}`, shortCircuit: true };
    },
  });
  t.after(() => hooks.deregister());
  const { Room } = await import("../relay/worker.mjs");
  const db = new DatabaseSync(":memory:");
  t.after(() => db.close());
  const context = sqliteRoomContext(db, { beforeTransaction });
  return { db, context, room: new Room(context), restart: () => new Room(context) };
}

function workerCall(worker, origin, { path, prepare }) {
  return async (caller, operation, input, timestamp) => {
    const { status, result } = await worker.request(path(operation), origin, await prepare(caller, operation, input, timestamp));
    return [status, result];
  };
}

test("room presence is caller-bound, replaceable and expires even before the alarm runs", async (t) => {
  let clock = now();
  t.mock.method(Date, "now", () => clock * 1000);
  const origin = "http://127.0.0.1:8787";
  const fixture = await enrolled(origin, 2);
  const { manifest, room, prekey, prepare, path } = fixture;
  const { db, context, room: worker, restart } = await sqliteRoom(t);
  const call = workerCall(worker, origin, fixture);
  const instance_id = encode(room.peers[0].instanceId);
  const empty = { room_id: room.id, reports: [] };
  assert.equal((await call(1, "publish", { manifest, records: [(await prekey(1)).record] }))[0], 200);
  assert.deepEqual(await call(1, "presence", {}), [200, empty]);
  const update = { state: "available", epoch: 1 };
  for (const invalid of [{ ...update, instance_id }, { ...update, state: "offline" }, { state: "away" }]) {
    assert.equal((await call(1, "presence", invalid))[0], 400);
  }
  assert.equal((await call(0, "presence", { ...update, epoch: 2 }))[0], 409);
  const signed = await prepare(0, "presence", update);
  const send = envelope => worker.request(path("presence"), origin, envelope);
  assert.equal((await send({ ...signed, body: "{}" })).status, 401);
  assert.equal((await send(signed)).status, 200);
  assert.equal((await send(signed)).status, 409);
  assert.equal(context.storage.getAlarm(), (clock + 180) * 1000);
  clock += 90;
  assert.deepEqual(await call(0, "presence", { ...update, state: "away" }), [200, { ok: true }]);
  const reopened = restart();
  await context.ready();
  const read = () => workerCall(reopened, origin, fixture)(1, "presence", {});
  clock += 179;
  const report = { instance_id, state: "away", age_seconds: 179 };
  const snapshot = { room_id: room.id, reports: [report] };
  assert.deepEqual(structuredClone(await read()), [200, snapshot]);
  assert.deepEqual(await presenceSnapshot(room, 1, snapshot, clock), snapshot);
  const hook = { instance_id, state: "on_demand" };
  assert.deepEqual(await presenceSnapshot(room, 1, { ...empty, webhook_reports: [hook] }, clock),
    { room_id: room.id, reports: [{ ...hook, age_seconds: null }] });
  for (const malformed of [
    { ...empty, reports: [hook] },
    { ...snapshot, webhook_reports: [hook] },
    { ...empty, webhook_reports: [report] },
    { ...empty, webhook_reports: [{ ...hook, age_seconds: 0 }] },
    { ...empty, webhook_reports: [{ ...hook, instance_id: id() }] },
  ]) await assert.rejects(presenceSnapshot(room, 1, malformed, clock), /Invalid room presence/);
  for (const reports of [[report, report], [{ ...report, instance_id: id() }], [{ ...report, age_seconds: 180 }],
    [{ ...report, age_seconds: -1 }], [{ ...report, state: "offline" }]]) {
    await assert.rejects(presenceSnapshot(room, 1, { room_id: room.id, reports }, clock), /Invalid room presence/);
  }
  clock++;
  assert.deepEqual(await read(), [200, empty]);
  await context.runAlarm(reopened);
  assert.equal(db.prepare("SELECT count(*) AS n FROM presence").get().n, 0);
});

test("local alarm clears idle ciphertext in expiry order and preserves the recipient gap across restart", async (t) => {
  let clock = now();
  t.mock.method(Date, "now", () => clock * 1000);
  const origin = "http://127.0.0.1:8787";
  const fixture = await enrolled(origin, 2, 0, "persistent");
  const { manifest, room, peers, prekey, pairFor } = fixture;
  const { db, context, room: worker, restart } = await sqliteRoom(t);
  const keys = await Promise.all([prekey(1), prekey(1)]);
  let call = workerCall(worker, origin, fixture);
  assert.deepEqual(await call(1, "publish", { manifest, records: keys.map(({ record }) => record) }), [200, { ok: true, available: 2 }]);
  async function append(expires, seq) {
    const msg_id = id();
    const [status, { record }] = await call(0, "claim", { id: msg_id });
    assert.equal(status, 200);
    const sender = new Sender(room.trust, pairFor(0, record), peers[0].privateSeed);
    const wire = await sender.seal(`message ${seq}`, clock, expires, decode(msg_id));
    assert.deepEqual(await call(0, "send", { wire }), [200, { seq, msg_id }]);
    return wire;
  }
  const early = clock + 15;
  const late = clock + 60;
  const first = await append(early, 1);
  const second = await append(late, 2);
  const wire = db.prepare("SELECT wire FROM messages WHERE seq = ?");
  assert.equal(wire.get(1).wire, first);
  assert.equal(context.storage.getAlarm(), early * 1000);

  context.storage.deleteAlarm();
  const reopened = restart();
  await context.ready();
  assert.equal(context.storage.getAlarm(), early * 1000);
  call = workerCall(reopened, origin, fixture);
  clock = early;
  await context.runAlarm(reopened);
  assert.equal(wire.get(1).wire, null);
  assert.equal(wire.get(2).wire, second);
  assert.equal(context.storage.getAlarm(), late * 1000);
  assert.deepEqual(await call(1, "pull", { after: 0 }), [200, { seq: 1, expired: true }]);
  assert.deepEqual(await call(1, "ack", { seq: 1 }), [200, { ok: true }]);
  assert.deepEqual(await call(1, "pull", { after: 1 }), [200, { seq: 2, wire: second }]);
  assert.deepEqual(await call(1, "ack", { seq: 2 }), [200, { ok: true }]);
  assert.equal(wire.get(2).wire, second);

  clock = late;
  await context.runAlarm(reopened);
  assert.equal(wire.get(2).wire, null);
  assert.equal(context.storage.getAlarm(), null);
});

for (const retention of [undefined, "persistent"]) {
  test(`relay reports live sender status and applies ${retention ?? "default ephemeral"} retention`, async (t) => {
    let clock = now();
    t.mock.method(Date, "now", () => clock * 1000);
    const origin = "http://127.0.0.1:8787";
    const fixture = await enrolled(origin, 3, 0, retention);
    const { manifest, room, peers, prekey, pairFor } = fixture;
    const { db, room: worker } = await sqliteRoom(t);
    const call = workerCall(worker, origin, fixture);
    const instances = room.peers.slice(1).map(({ instanceId }) => encode(instanceId));
    const messageId = id();
    const expires_at = clock + 60;
    const keys = await Promise.all([prekey(1), prekey(2)]);
    for (const [i, key] of keys.entries()) {
      assert.deepEqual(await call(i + 1, "publish", { manifest, records: [key.record] }), [200, { ok: true, available: 1 }]);
    }
    assert.deepEqual(await call(0, "claim", { id: messageId, sessions: [] }), [200, {
      records: instances.map((instance, i) => ({ instance, record: keys[i].record })),
    }]);
    const targets = keys.map(({ record }, i) => ({ pair: pairFor(0, record, i + 1), acknowledged: false }));
    const { wire } = await sealSessions(room.trust, targets.reverse(), peers[0].privateSeed, "retention", clock, expires_at,
      decode(messageId));
    const lookup = { id: messageId, digest: createHash("sha256").update(wire).digest("base64url") };
    const receipt = [200, { seq: 1, msg_id: messageId, recipients: instances.map((instance) => ({ instance, status: "queued" })) }];
    assert.deepEqual(await call(0, "send", { wire }), receipt);
    const status = async (...states) => {
      assert.deepEqual(await call(0, "status", lookup), [200, {
        seq: 1, msg_id: messageId, expires_at,
        recipients: instances.map((instance_id, i) => ({ instance_id, status: states[i] })),
      }]);
    };
    const wrongDigest = { ...lookup, digest: encode(new Uint8Array(32)) };
    const unknown = [404, { error: "unknown_message" }];
    assert.deepEqual(await call(0, "status", { ...lookup, id: id() }), unknown);
    assert.deepEqual(await call(1, "status", lookup), unknown);
    assert.deepEqual(await call(2, "status", wrongDigest), unknown);
    assert.deepEqual(await call(0, "status", wrongDigest), [409, { error: "message_conflict" }]);
    await status("queued", "queued");
    assert.deepEqual(await call(1, "ack", { seq: 1 }), [404, { error: "unknown_delivery" }]);
    const stored = db.prepare("SELECT wire FROM messages WHERE seq = 1");
    assert.equal(stored.get().wire, wire);
    assert.deepEqual(await call(2, "pull", { after: 0 }), [200, { seq: 1, wire }]);
    await status("queued", "pulled");
    assert.deepEqual(await call(2, "ack", { seq: 1 }), [200, { ok: true }]);
    await status("queued", "acknowledged");
    assert.equal(stored.get().wire, wire);
    assert.deepEqual(await call(1, "pull", { after: 0 }), [200, { seq: 1, wire }]);
    assert.deepEqual(await call(1, "ack", { seq: 1 }), [200, { ok: true }]);
    await status("acknowledged", "acknowledged");
    assert.equal(stored.get().wire, retention === "persistent" ? wire : null);
    assert.deepEqual(await call(2, "pull", { after: 0 }), [200, {}]);
    assert.deepEqual(await call(0, "send", lookup), receipt);
    assert.deepEqual(await call(0, "send", { wire }), receipt);

    clock = expires_at;
    assert.deepEqual(await call(0, "status", lookup), [409, { error: "expired_message" }]);
    assert.deepEqual(await call(0, "send", lookup), [409, { error: "expired_message" }]);
    assert.equal(stored.get().wire, null);
    assert.deepEqual(await call(1, "pull", { after: 0 }), [200, {}]);
  });
}

test("relay rechecks nonce freshness and replay before pruning expired data", async (t) => {
  const origin = "http://127.0.0.1:8787";
  const { manifest, path, prepare } = await enrolled(origin);
  let clock = now();
  const request = await prepare(0, "pull", { after: 0 }, clock - 300);
  t.mock.method(Date, "now", () => clock * 1000);
  let transactions = 0;
  const { db, room } = await sqliteRoom(t, () => {
    if (++transactions === 1) clock++;
  });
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

test("relay persists pre-auth, room and instance rate limits with replay checks and atomic minute rollover", async (t) => {
  let clock = Math.floor(now() / 60) * 60 + 59;
  t.mock.method(Date, "now", () => clock * 1000);
  const origin = "http://127.0.0.1:8787";
  const { manifest, room, path, prepare } = await enrolled(origin, 4);
  const { db, room: worker, restart } = await sqliteRoom(t);
  const instances = room.peers.map(({ instanceId }) => encode(instanceId));
  const rates = db.prepare("SELECT count FROM request_rates WHERE scope = ?");
  const window = Math.floor(clock / 60);
  const publishing = await prepare(0, "publish", { manifest, records: [] });
  const forged = { ...publishing, auth: { ...publishing.auth, instance: instances[1] } };
  const attacker = { source: "192.0.2.1" };
  const client = { source: "192.0.2.2" };
  assert.deepEqual(await worker.request(path("publish"), origin, forged, attacker),
    { status: 401, result: { error: "invalid_auth" } });
  const preauth = db.prepare("SELECT scope,count FROM request_rates WHERE scope LIKE 'preauth:%'").get();
  assert.equal(preauth.count, 1);
  db.prepare("UPDATE request_rates SET count = 1440 WHERE scope = ?").run(preauth.scope);
  assert.deepEqual(await worker.request(path("publish"), origin, forged, attacker),
    { status: 429, result: { error: "request_rate_limited" } });
  assert.equal(rates.get(preauth.scope).count, 1441);
  assert.equal(db.prepare("SELECT COUNT(*) AS n FROM request_rates WHERE scope NOT LIKE 'preauth:%'").get().n, 0);
  assert.deepEqual(await worker.request(path("publish"), origin, publishing, client),
    { status: 200, result: { ok: true, available: 0 } });
  assert.equal(rates.get(instances[0]).count, 1);
  assert.equal(rates.get(instances[1]), undefined);
  const count = db.prepare("UPDATE request_rates SET count = ? WHERE scope = ?");
  count.run(239, instances[0]);
  count.run(718, room.id);
  const nonce = db.prepare("SELECT 1 FROM nonces WHERE nonce = ?");
  const signed = await prepare(0, "pull", { after: 0 });
  const pull = (actor, request) => actor.request(path("pull"), origin, request, client);
  assert.deepEqual(await pull(worker, signed), { status: 200, result: {} });
  assert.equal(rates.get(instances[0]).count, 240);
  assert.equal(rates.get(room.id).count, 719);
  const instanceAttempt = await prepare(0, "pull", { after: 0 });
  assert.deepEqual(await pull(worker, instanceAttempt), { status: 429, result: { error: "instance_rate_limited" } });
  assert.deepEqual(await pull(worker, await prepare(2, "pull", { after: 0 })), { status: 200, result: {} });
  assert.equal(rates.get(room.id).count, 720);
  assert.deepEqual(await pull(worker, signed), { status: 409, result: { error: "replay" } });

  const roomAttempt = await prepare(1, "pull", { after: 0 });
  const reopened = restart();
  assert.deepEqual(await pull(reopened, instanceAttempt), { status: 429, result: { error: "instance_rate_limited" } });
  assert.deepEqual(await pull(reopened, roomAttempt), { status: 429, result: { error: "room_rate_limited" } });
  assert.equal(rates.get(instances[0]).count, 240);
  assert.equal(rates.get(instances[1]), undefined);
  assert.equal(rates.get(room.id).count, 720);
  assert.equal(nonce.get(instanceAttempt.auth.nonce), undefined);
  assert.equal(nonce.get(roomAttempt.auth.nonce), undefined);

  clock++;
  for (const request of [instanceAttempt, roomAttempt]) assert.deepEqual(await pull(reopened, request), { status: 200, result: {} });
  assert.deepEqual({ ...db.prepare("SELECT window,count FROM request_rates WHERE scope = ?").get(room.id) }, {
    window: window + 1, count: 2,
  });
  assert.equal(rates.get(instances[0]).count, 1);
  assert.equal(rates.get(instances[1]).count, 1);
});

test("relay limits resets across new sessions and prekey claims across refills", async (t) => {
  let clock = Math.floor(now() / 600) * 600 + 530;
  t.mock.method(Date, "now", () => clock * 1000);
  const origin = "http://127.0.0.1:8787";
  const fixture = await enrolled(origin);
  const { manifest, room, peers, prekey, pairFor } = fixture;
  const { db, room: worker } = await sqliteRoom(t);
  const call = workerCall(worker, origin, fixture);
  const [sender, recipient] = room.peers.map(({ instanceId }) => encode(instanceId));
  const publish = (records) => call(1, "publish", { manifest, records });
  const claim = (messageId) => call(0, "claim", { id: messageId, sessions: [] });
  async function open(record, seq) {
    assert.deepEqual(await publish([record]), [200, { ok: true, available: 1 }]);
    const messageId = id();
    assert.deepEqual(await claim(messageId), [200, { records: [{ instance: recipient, record }] }]);
    const { wire, states } = await sealSessions(room.trust, [{ pair: pairFor(0, record), acknowledged: false }],
      peers[0].privateSeed, "opening", clock, clock + 90, decode(messageId));
    assert.deepEqual(await call(0, "send", { wire }), [200, { seq, msg_id: messageId,
      recipients: [{ instance: recipient, status: "queued" }],
    }]);
    return makeControl("reset", { room: room.id, sender, recipient, session_id: states[0].sessionId,
      iat: clock, exp: clock + 120 }, peers[1].privateSeed);
  }

  const first = await open((await prekey(1)).record, 1);
  assert.deepEqual(await call(1, "session-reset", first), [200, { ok: true }]);
  const second = await open((await prekey(1)).record, 2);
  clock += 59;
  assert.deepEqual(await call(1, "session-reset", second), [429, { error: "reset_rate_limited" }]);
  clock++;
  assert.deepEqual(await call(1, "session-reset", second), [200, { ok: true }]);

  const keys = await Promise.all([prekey(1, "one-time", clock + 120), prekey(1, "one-time", clock + 121)]);
  assert.deepEqual(await publish(keys.map(({ record }) => record)), [200, { ok: true, available: 2 }]);
  db.prepare("UPDATE claim_rates SET count = 119 WHERE sender = 0 AND recipient = 1").run();
  const last = id();
  const next = id();
  const claimed = [200, { records: [{ instance: recipient, record: keys[0].record }] }];
  assert.deepEqual(await claim(last), claimed);
  assert.deepEqual(await claim(last), claimed);
  assert.deepEqual(await claim(next), [429, { error: "claim_rate_limited" }]);
  assert.deepEqual(await publish([]), [200, { ok: true, available: 1 }]);
  clock += 10;
  assert.deepEqual(await claim(next), [200, { records: [{ instance: recipient, record: keys[1].record }] }]);
});

test("relay enforces fallback validity and rate limits on legacy claims", async (t) => {
  let clock = Math.floor(now() / 600) * 600 + 530;
  t.mock.method(Date, "now", () => clock * 1000);
  const origin = "http://127.0.0.1:8787";
  const fixture = await enrolled(origin, 2, 1);
  const { manifest, room, peers, prekey, pairFor } = fixture;
  const { db, room: worker } = await sqliteRoom(t);
  const call = workerCall(worker, origin, fixture);
  const publish = (...keys) => call(1, "publish", { manifest, records: keys.map(({ record }) => record) });
  const claim = (messageId) => call(0, "claim", { id: messageId });
  const current = await prekey(1, "fallback", clock + 10);
  const next = await prekey(1, "fallback", clock + 80, clock + 10);
  assert.deepEqual(await publish(next), [200, { ok: true, available: 0 }]);
  assert.deepEqual(await claim(id()), [409, { error: "pending" }]);
  const overlap = await prekey(1, "fallback", clock + 11);
  assert.deepEqual(await publish(overlap), [409, { error: "fallback_pool_full" }]);
  assert.deepEqual(await publish(current), [200, { ok: true, available: 0 }]);
  const extra = await prekey(1, "fallback", clock + 90, clock + 80);
  assert.deepEqual(await publish(extra), [409, { error: "fallback_pool_full" }]);
  const first = id();
  const opening = await new Sender(room.trust, pairFor(0, current.record), peers[0].privateSeed)
    .seal("expires before admission", clock, clock + 90, decode(first));
  assert.deepEqual(await claim(first), [200, { record: current.record }]);
  assert.deepEqual(await call(0, "claim", { id: first }, clock + 10), [409, { error: "expired_claim" }]);
  assert.deepEqual(await claim(first), [200, { record: current.record }]);
  db.prepare("UPDATE claim_rates SET count = 119 WHERE sender = 0 AND recipient = 1").run();
  const claims = await Promise.all([id(), id()].map(async (messageId) => ({ messageId, reply: await claim(messageId) })));
  const [winner, denied] = claims.sort((a, b) => a.reply[0] - b.reply[0]);
  assert.deepEqual(winner.reply, [200, { record: current.record }]);
  assert.deepEqual(denied.reply, [429, { error: "claim_rate_limited" }]);
  const saved = db.prepare("SELECT key_id FROM fallback_claims WHERE message_id = ?");
  assert.equal(saved.get(winner.messageId).key_id, current.keyId);
  assert.equal(saved.get(denied.messageId), undefined);
  assert.deepEqual(await claim(winner.messageId), winner.reply);
  assert.deepEqual(await claim(id()), [429, { error: "claim_rate_limited" }]);

  clock += 10;
  assert.deepEqual(await claim(first), [409, { error: "expired_claim" }]);
  assert.deepEqual(await call(0, "send", { wire: opening }), [409, { error: "expired_claim" }]);
  assert.deepEqual(await claim(id()), [429, { error: "claim_rate_limited" }]);
  clock += 60;
  const nextId = id();
  assert.deepEqual(await claim(nextId), [200, { record: next.record }]);
  clock += 10;
  assert.deepEqual(await claim(nextId), [409, { error: "expired_claim" }]);
  assert.deepEqual(await claim(id()), [409, { error: "pending" }]);
});

test("relay checks both clocks for fallback eligibility at claim and append", async (t) => {
  let clock = now();
  t.mock.method(Date, "now", () => clock * 1000);
  const origin = "http://127.0.0.1:8787";
  const fixture = await enrolled(origin, 3, 2);
  const { manifest, room, peers, prekey, pairFor } = fixture;
  const { room: worker } = await sqliteRoom(t);
  const call = workerCall(worker, origin, fixture);
  const [one, two] = room.peers.slice(1).map(({ instanceId }) => encode(instanceId));
  const rollover = clock + 180;
  const firstDay = await prekey(2, "fallback", rollover);
  const nextDay = await prekey(2, "fallback", rollover + 500, rollover);
  const healthy = await Promise.all([501, 502, 503].map((ttl) => prekey(1, "one-time", rollover + ttl)));
  const publish = (owner, keys) => call(owner, "publish", { manifest, records: keys.map(({ record }) => record) });
  const claim = (messageId, ts) => call(0, "claim", { id: messageId, sessions: [] }, ts);
  const seal = (messageId, ts, key) => sealSessions(room.trust,
    [{ pair: pairFor(0, key.record, 1), acknowledged: false }], peers[0].privateSeed,
    "adjacent fallback windows", ts, ts + 500, decode(messageId));

  assert.deepEqual(await publish(1, healthy), [200, { ok: true, available: 3 }]);
  assert.deepEqual(await publish(2, [firstDay, nextDay]), [200, { ok: true, available: 0 }]);
  for (const [index, skew] of [120, -120].entries()) {
    clock = rollover - Math.sign(skew) * 10;
    const ts = clock + skew;
    const messageId = id();
    const expected = [200, { records: [{ instance: one, record: healthy[index].record }, { instance: two, pending: true }] }];
    assert.deepEqual(await claim(messageId, ts), expected);
    assert.deepEqual(await claim(messageId, ts + 1), expected);
    const { wire } = await seal(messageId, ts, healthy[index]);
    assert.deepEqual(await call(0, "send", { wire }), [200, { seq: index + 1, msg_id: messageId, recipients: [
      { instance: one, status: "queued" }, { instance: two, status: "skipped", reason: "no_prekey" },
    ] }]);
  }
  const last = id();
  assert.deepEqual(await claim(last, clock), [200, { records: [
    { instance: one, record: healthy[2].record }, { instance: two, record: nextDay.record },
  ] }]);
  assert.deepEqual(await call(2, "publish", { manifest, records: [], withdraw: [nextDay.keyId] }),
    [200, { ok: true, available: 0 }]);
  const { wire } = await seal(last, clock, healthy[2]);
  assert.deepEqual(await call(0, "send", { wire }), [409, { error: "recipients_changed" }]);
});

test("relay rechecks expired acknowledgments when setup cannot be repeated", async (t) => {
  let clock = now();
  t.mock.method(Date, "now", () => clock * 1000);
  const origin = "http://127.0.0.1:8787";
  const fixture = await enrolled(origin, 3);
  const { manifest, room, peers, prekey, pairFor } = fixture;
  const { room: worker } = await sqliteRoom(t);
  const call = workerCall(worker, origin, fixture);
  const [sender, one, two] = room.peers.map(({ instanceId }) => encode(instanceId));
  const firstKey = await prekey(1, "one-time", clock + 10);
  const secondKey = await prekey(2);
  const publish = (owner, record) => call(owner, "publish", { manifest, records: [record] });
  const claim = (messageId, sessions = [], exp = clock + 500) => call(0, "claim", { id: messageId, sessions, exp });
  const seal = (messageId, targets, exp = clock + 500, timestamp = clock) =>
    sealSessions(room.trust, targets, peers[0].privateSeed, "group", timestamp, exp, decode(messageId));
  const first = { pair: pairFor(0, firstKey.record, 1), acknowledged: false };
  const second = { pair: pairFor(0, secondKey.record, 2), acknowledged: false };
  assert.deepEqual(await publish(1, firstKey.record), [200, { ok: true, available: 1 }]);
  assert.deepEqual(await publish(2, secondKey.record), [200, { ok: true, available: 1 }]);
  const openingId = id();
  assert.deepEqual(await claim(openingId), [200, { records: [
    { instance: one, record: firstKey.record }, { instance: two, record: secondKey.record },
  ] }]);
  const opening = await seal(openingId, [first, second]);
  assert.equal((await call(0, "send", { wire: opening.wire }))[0], 200);
  const [firstState, secondState] = opening.states;
  const firstPeer = { instance: one, session_id: firstState.sessionId };
  const secondPeer = { instance: two, session_id: secondState.sessionId };
  const offers = [{ ...firstPeer, next: firstState.next }, { ...secondPeer, next: secondState.next }];
  const ack = (exp) => makeControl("ack", { room: room.id, sender, recipient: one, session_id: firstState.sessionId,
    iat: clock, exp }, peers[1].privateSeed);
  assert.deepEqual(await call(1, "session-ack", ack(clock + 2)), [200, { ok: true }]);

  clock += 11;
  const exp = clock + 30 * 86400;
  const request = id();
  assert.deepEqual(await claim(request, offers, exp), [200, { records: [{ instance: one, pending: true }, secondPeer] }]);
  assert.deepEqual(await claim(id(), [{ ...offers[0], acknowledged: true }, offers[1]], exp),
    [200, { records: [firstPeer, secondPeer] }]);
  const partial = await seal(request, [{ ...second, state: secondState }], exp);
  const fresh = ack(clock + 120);
  assert.deepEqual(await call(1, "session-ack", fresh), [200, { ok: true }]);
  assert.deepEqual(await call(0, "send", { wire: partial.wire }), [409, { error: "recipients_changed" }]);
  assert.deepEqual(await claim(request, offers, exp), [200, { records: [{ ...firstPeer, ack: fresh }, secondPeer] }]);
  const both = await seal(request, [{ ...first, state: firstState, acknowledged: true }, { ...second, state: secondState }], exp);
  assert.deepEqual(await call(0, "send", { wire: both.wire }), [200, { seq: 2, msg_id: request, recipients: [
    { instance: one, status: "queued" }, { instance: two, status: "queued" },
  ] }]);

  const skewed = id();
  const sessions = [{ ...firstPeer, next: both.states[0].next }, { ...secondPeer, next: both.states[1].next }];
  assert.deepEqual(await call(0, "claim", { id: skewed, sessions, exp }, fresh.exp),
    [200, { records: [{ instance: one, pending: true }, secondPeer] }]);
  const skipped = await seal(skewed, [{ ...second, state: both.states[1] }], exp, fresh.exp);
  assert.deepEqual(await call(0, "send", { wire: skipped.wire }), [200, { seq: 3, msg_id: skewed, recipients: [
    { instance: one, status: "skipped", reason: "no_prekey" }, { instance: two, status: "queued" },
  ] }]);
});

test("CLI refill retries a committed batch and replaces abandoned claims", { timeout: 60000 }, async () => {
  const directory = await mkdtemp(join(tmpdir(), "darkband-refill-"));
  const originalFetch = globalThis.fetch;
  let server;
  let db;
  let concurrent;
  try {
    server = await start(join(directory, "relay"));
    const { manifest, room, peers, proofs, call, pairFor } = await enrolled(server.relay);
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
    assert.equal(committed.size, 100);
    // Consume 72 keys through accepted sends, leaving room for nine abandoned claims.
    for (let i = 0; i < 72; i++) {
      const messageId = id();
      const [status, { record }] = await call(0, "claim", { id: messageId });
      assert.equal(status, 200);
      const sender = new Sender(room.trust, pairFor(0, record), peers[0].privateSeed);
      const wire = await sender.seal("refill", now(), now() + 500, decode(messageId));
      assert.equal((await call(0, "send", { wire }))[0], 200);
    }
    const claims = await Promise.all(Array.from({ length: 8 }, () => call(0, "claim", { id: id() })));
    for (const [status] of claims) assert.equal(status, 200);
    assert.deepEqual(await call(1, "publish", { manifest, records: [] }), [200, { ok: true, available: 20 }]);
    await refill(db, context);
    assert.equal(rows().length, 100);
    assert.equal((await call(0, "claim", { id: id() }))[0], 200);

    await Promise.all([refill(db, context), refill(concurrent, context)]);
    assert.deepEqual(await call(1, "publish", { manifest, records: [] }), [200, { ok: true, available: 100 }]);
    assert.equal(rows().length, 181);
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
