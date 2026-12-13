import { DurableObject } from "cloudflare:workers";
import { envelopeSignatureInput, MAX_WIRE_BYTES, parseEnvelope, utf8 } from "../src/crypto/pairwise-wire.ts";
import { sessionId } from "../src/crypto/pairwise.ts";
import { verify } from "../src/crypto/mldsa.ts";
import { verifyPrekey } from "../src/crypto/prekey.ts";
import { decode, encode, verifyRequest, verifyRoom } from "../src/local.ts";

const MAX_POST_BYTES = 1024 * 1024;
const MAX_PREKEYS = 100;
const CLOCK_SKEW = 300;
const MAX_MESSAGE_AGE = 30 * 86400;
const routes = /^\/v1\/([A-Za-z0-9_-]{43})\/(publish|claim|send|pull|ack)$/;
const nowSeconds = () => Math.floor(Date.now() / 1000);

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
  }
}

function require(condition, status, code) {
  if (!condition) throw new HttpError(status, code);
}

function fields(value, names) {
  require(value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name)),
  400, "invalid_request");
  return value;
}

function json(text) {
  require(typeof text === "string", 400, "invalid_request");
  try {
    return JSON.parse(text);
  } catch {
    throw new HttpError(400, "invalid_json");
  }
}

function decodeInput(value, length) {
  try {
    return decode(value, length);
  } catch {
    throw new HttpError(400, "invalid_encoding");
  }
}

async function readRequest(request) {
  const reader = request.body?.getReader();
  require(reader, 400, "invalid_request");
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      require(size <= MAX_POST_BYTES, 413, "request_too_large");
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
  } catch (error) {
    await reader.cancel().catch(() => {});
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, "invalid_utf8");
  } finally {
    reader.releaseLock();
  }
  return json(chunks.join(""));
}

async function hash(value) {
  return encode(new Uint8Array(await crypto.subtle.digest("SHA-256", value)));
}

export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS room (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), manifest TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS nonces (
        caller INTEGER NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (caller, nonce)
      );
      CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces (expires);
      CREATE TABLE IF NOT EXISTS prekeys (
        owner INTEGER NOT NULL, key_id TEXT NOT NULL, record TEXT NOT NULL,
        valid_from INTEGER NOT NULL, expires INTEGER NOT NULL, claimant INTEGER, message_id TEXT,
        PRIMARY KEY (owner, key_id), UNIQUE (claimant, message_id)
      );
      CREATE INDEX IF NOT EXISTS prekey_expiry ON prekeys (expires) WHERE record <> '';
      CREATE TABLE IF NOT EXISTS messages (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, sender INTEGER NOT NULL, recipient INTEGER NOT NULL,
        msg_id TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL, wire TEXT,
        delivered INTEGER NOT NULL DEFAULT 0, acked INTEGER NOT NULL DEFAULT 0,
        UNIQUE (sender, msg_id)
      );
      CREATE INDEX IF NOT EXISTS recipient_seq ON messages (recipient, seq) WHERE acked = 0;
      CREATE INDEX IF NOT EXISTS wire_expiry ON messages (expires) WHERE wire IS NOT NULL;
      CREATE INDEX IF NOT EXISTS acked_expiry ON messages (expires) WHERE acked = 1;
    `);
  }

  first(query, ...bindings) {
    return this.sql.exec(query, ...bindings).toArray()[0];
  }

  #pruneExpired(now) {
    this.ctx.storage.transactionSync(() => {
      // Keep the key fingerprint and claim ID after dropping the signed record.
      this.sql.exec("UPDATE prekeys SET record = '' WHERE expires <= ? AND record <> ''", now);
      this.sql.exec("UPDATE messages SET wire = NULL WHERE expires <= ? AND wire IS NOT NULL", now);
      // Keep the last ACK per recipient and prevent another send while its claim is live.
      this.sql.exec(`DELETE FROM messages WHERE acked = 1 AND expires <= ?
        AND seq NOT IN (SELECT MAX(seq) FROM messages WHERE acked = 1 GROUP BY recipient)
        AND NOT EXISTS (SELECT 1 FROM prekeys WHERE claimant = messages.sender
          AND message_id = messages.msg_id AND expires > ?)`, now, now);
    });
  }

  async request(path, origin, envelope) {
    try {
      const [, roomId, operation] = routes.exec(path);
      const { auth, body } = fields(envelope, ["auth", "body"]);
      const input = json(body);
      const saved = this.first("SELECT manifest FROM room WHERE singleton = 1");
      require(saved || operation === "publish", 404, "unknown_room");
      let candidate;
      if (operation === "publish") {
        const { manifest } = fields(input, ["manifest", "records"]);
        const { body, signature } = fields(manifest, ["body", "signature"]);
        candidate = JSON.stringify({ body, signature });
      }
      const now = nowSeconds();
      if (saved) this.#pruneExpired(now);
      let room;
      try {
        room = await verifyRoom(json(saved?.manifest ?? candidate), now);
        if (room.id !== roomId || new URL(room.relay).origin !== origin) throw new Error("Room mismatch");
      } catch {
        throw new HttpError(saved ? 403 : 400, "invalid_room");
      }
      let caller;
      try {
        caller = await verifyRequest(path, body, auth, room, now);
      } catch {
        throw new HttpError(401, "invalid_auth");
      }
      require(caller === 0 || caller === 1, 401, "invalid_auth");

      const authenticatedAt = this.ctx.storage.transactionSync(() => {
        const current = nowSeconds();
        require(Math.abs(auth.ts - current) <= CLOCK_SKEW, 401, "invalid_auth");
        this.sql.exec("DELETE FROM nonces WHERE expires < ?", current);
        const replay = this.first("SELECT 1 FROM nonces WHERE caller = ? AND nonce = ?", caller, auth.nonce);
        require(!replay, 409, "replay");
        this.sql.exec("INSERT INTO nonces VALUES (?, ?, ?)", caller, auth.nonce, auth.ts + CLOCK_SKEW);
        return current;
      });

      let result;
      switch (operation) {
        case "publish":
          result = await this.publish(input.records, candidate, room, caller);
          break;
        case "claim":
          result = this.claim(fields(input, ["id"]).id, caller, nowSeconds());
          break;
        case "send":
          result = await this.send(fields(input, ["wire"]).wire, room, caller, authenticatedAt);
          break;
        case "pull":
          result = this.pull(fields(input, ["after"]).after, caller, nowSeconds());
          break;
        case "ack":
          result = this.ack(fields(input, ["seq"]).seq, caller);
          break;
      }
      return { status: 200, result };
    } catch (error) {
      return error instanceof HttpError
        ? { status: error.status, result: { error: error.message } }
        : { status: 500, result: { error: "relay_failure" } };
    }
  }

  async publish(records, manifest, room, caller) {
    require(Array.isArray(records) && records.length <= MAX_PREKEYS, 400, "invalid_prekey_batch");
    const verified = [];
    for (const record of records) {
      const bytes = decodeInput(record, 4575);
      const validFrom = Number(new DataView(bytes.buffer, bytes.byteOffset).getBigUint64(2));
      let prekey;
      try {
        prekey = await verifyPrekey(bytes, room.keys[caller], validFrom);
      } catch {
        throw new HttpError(400, "invalid_prekey");
      }
      require(prekey.kind === "one-time", 400, "one_time_prekey_required");
      verified.push({ record, id: encode(prekey.keyId), validFrom, expires: prekey.expiresAt });
    }
    return this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      const saved = this.first("SELECT manifest FROM room WHERE singleton = 1");
      require(!saved || saved.manifest === manifest, 409, "manifest_conflict");
      if (!saved) this.sql.exec("INSERT INTO room VALUES (1, ?)", manifest);
      for (const { record, id, validFrom, expires } of verified) {
        const existing = this.first("SELECT record,valid_from,expires FROM prekeys WHERE owner = ? AND key_id = ?", caller, id);
        if (existing) {
          const same = existing.record === record ||
            (existing.record === "" && existing.valid_from === validFrom && existing.expires === expires);
          require(same, 409, "prekey_conflict");
        } else {
          require(expires > now, 400, "expired_prekey");
          this.sql.exec("INSERT INTO prekeys (owner,key_id,record,valid_from,expires) VALUES (?,?,?,?,?)",
            caller, id, record, validFrom, expires);
        }
      }
      const pool = this.first(
        "SELECT COUNT(*) AS total, COUNT(CASE WHEN valid_from <= ? THEN 1 END) AS available " +
        "FROM prekeys WHERE owner = ? AND claimant IS NULL AND expires > ? AND record <> ''",
        now, caller, now,
      );
      require(pool.total <= MAX_PREKEYS, 409, "prekey_pool_full");
      return { ok: true, available: pool.available };
    });
  }

  claim(id, caller, now) {
    decodeInput(id, 16);
    return this.ctx.storage.transactionSync(() => {
      const claimed = this.first("SELECT record,expires FROM prekeys WHERE claimant = ? AND message_id = ?", caller, id);
      if (claimed) {
        require(claimed.record !== "" && claimed.expires > now, 409, "expired_claim");
        return { record: claimed.record };
      }
      const next = this.first(
        "SELECT key_id,record FROM prekeys WHERE owner = ? AND claimant IS NULL AND valid_from <= ? AND expires > ? " +
          "AND record <> '' ORDER BY expires,key_id LIMIT 1",
        1 - caller, now, now,
      );
      require(next, 409, "pending");
      this.sql.exec("UPDATE prekeys SET claimant = ?, message_id = ? WHERE owner = ? AND key_id = ?",
        caller, id, 1 - caller, next.key_id);
      return { record: next.record };
    });
  }

  receipt(caller, id, digest, now) {
    const saved = this.first("SELECT seq,digest,expires FROM messages WHERE sender = ? AND msg_id = ?", caller, id);
    if (!saved) return;
    require(saved.expires > now, 409, "expired_message");
    require(saved.digest === digest, 409, "message_conflict");
    return { seq: saved.seq, msg_id: id };
  }

  async send(wire, room, caller, now) {
    require(typeof wire === "string", 400, "invalid_request");
    const wireBytes = utf8.encode(wire);
    require(wireBytes.length <= MAX_WIRE_BYTES, 413, "wire_too_large");
    let envelope;
    try {
      envelope = parseEnvelope(wire);
    } catch {
      throw new HttpError(400, "invalid_envelope");
    }
    const id = encode(envelope.msgId);
    const digest = await hash(wireBytes);
    const previous = this.receipt(caller, id, digest, now);
    if (previous) return previous;

    const recipient = 1 - caller;
    const from = room.peers[caller];
    const to = room.peers[recipient];
    const { ts, exp, openedAt, n, epoch } = envelope;
    require(epoch === 1 && n === 0 && ts === openedAt && ts <= now + CLOCK_SKEW &&
      exp > now && exp > ts && exp - ts <= MAX_MESSAGE_AGE, 400, "invalid_envelope_time_or_setup");
    require(encode(envelope.room) === room.id && encode(envelope.senderAgent) === encode(from.agentId) &&
      encode(envelope.senderInstance) === encode(from.instanceId) &&
      encode(envelope.recipientInstance) === encode(to.instanceId), 403, "invalid_envelope_parties");
    require(verify("asm/v1/envelope", envelopeSignatureInput(envelope.headerBytes, envelope.ciphertext),
      envelope.signature, room.keys[caller]), 400, "invalid_envelope_signature");
    const credentials = await Promise.all([from, to].map(
      (peer) => room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now),
    ));
    require(credentials.every(({ validFrom, expiresAt }) => openedAt >= validFrom && ts < expiresAt) &&
      encode(envelope.senderCertHash) === encode(credentials[0].certHash) &&
      encode(envelope.recipientCertHash) === encode(credentials[1].certHash), 400, "invalid_envelope_certificates");
    const derived = await sessionId({ sender: from, recipient: to }, envelope.senderCertHash,
      envelope.recipientCertHash, envelope.prekeyId, envelope.kemCiphertext, openedAt);
    require(encode(derived) === encode(envelope.sessionId), 400, "invalid_session_id");

    return this.ctx.storage.transactionSync(() => {
      const acceptedAt = nowSeconds();
      const replay = this.receipt(caller, id, digest, acceptedAt);
      if (replay) return replay;
      // Only advertise a stale wire after ruling out both prior and later commits of it.
      require(ts >= acceptedAt - CLOCK_SKEW, 400, "stale_envelope_timestamp");
      require(ts <= acceptedAt + CLOCK_SKEW, 400, "invalid_envelope_time_or_setup");
      const key = this.first(
        "SELECT valid_from,expires,record <> '' AS live FROM prekeys " +
          "WHERE claimant = ? AND message_id = ? AND owner = ? AND key_id = ?",
        caller, id, recipient, encode(envelope.prekeyId),
      );
      require(key && openedAt >= key.valid_from && openedAt < key.expires &&
        exp - key.expires <= MAX_MESSAGE_AGE, 409, "invalid_claim");
      require(key.live && key.expires > acceptedAt, 409, "expired_claim");
      require(exp > acceptedAt, 409, "expired_message");
      const { seq } = this.sql.exec(
        "INSERT INTO messages (sender,recipient,msg_id,digest,expires,wire) VALUES (?,?,?,?,?,?) RETURNING seq",
        caller, recipient, id, digest, exp, wire,
      ).one();
      return { seq, msg_id: id };
    });
  }

  pull(after, caller, now) {
    require(Number.isSafeInteger(after) && after >= 0, 400, "invalid_cursor");
    return this.ctx.storage.transactionSync(() => {
      const next = this.first(
        "SELECT seq,wire,expires FROM messages WHERE recipient = ? AND seq > ? AND acked = 0 ORDER BY seq LIMIT 1",
        caller, after,
      );
      if (!next) return {};
      const expired = next.wire === null || next.expires <= now;
      this.sql.exec("UPDATE messages SET delivered = 1, wire = CASE WHEN ? THEN NULL ELSE wire END WHERE seq = ?",
        Number(expired), next.seq);
      return expired ? { seq: next.seq, expired: true } : { seq: next.seq, wire: next.wire };
    });
  }

  ack(seq, caller) {
    require(Number.isSafeInteger(seq) && seq > 0, 400, "invalid_cursor");
    return this.ctx.storage.transactionSync(() => {
      const delivery = this.first("SELECT delivered FROM messages WHERE seq = ? AND recipient = ?", seq, caller);
      require(delivery?.delivered === 1, 404, "unknown_delivery");
      this.sql.exec("UPDATE messages SET wire = NULL, acked = 1 WHERE seq = ?", seq);
      return { ok: true };
    });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = request.url.slice(request.url.indexOf("/", request.url.indexOf("://") + 3));
    if (request.method === "GET" && path === "/health") return Response.json({ ok: true });
    const route = routes.exec(path);
    if (request.method !== "POST" || !route) {
      return Response.json({ error: "not_found" }, { status: 404 });
    }
    try {
      decodeInput(route[1], 32);
      const envelope = await readRequest(request);
      const { status, result } = await env.ROOMS.getByName(route[1]).request(path, url.origin, envelope);
      return Response.json(result, { status });
    } catch (error) {
      const status = error instanceof HttpError ? error.status : 500;
      return Response.json({ error: error instanceof HttpError ? error.message : "relay_failure" }, { status });
    }
  },
};
