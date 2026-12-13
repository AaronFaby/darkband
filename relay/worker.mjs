import { DurableObject } from "cloudflare:workers";
import { certificateMetadata, CLOCK_SKEW, RevocationListFreshnessError, Trust } from "../src/crypto/identity.ts";
import { envelopeSignatureInput, MAX_WIRE_BYTES, parseEnvelope, utf8 } from "../src/crypto/pairwise-wire.ts";
import { sessionId } from "../src/crypto/pairwise.ts";
import { verify } from "../src/crypto/mldsa.ts";
import { verifyPrekey } from "../src/crypto/prekey.ts";
import { deliveryRoom, directoryDeadlines, directoryMembers, directoryVersion, verifyDirectory } from "../src/directory.ts";
import { EnrollmentExpiredError, requireFreshInvite, verifyHostedRequest, verifyInviteSignature } from "../src/enrollment.ts";
import { decode, encode, requireProof, verifyRequest, verifyRoom } from "../src/local.ts";

const MAX_POST_BYTES = 1024 * 1024;
const MAX_PREKEYS = 100;
const MAX_MESSAGE_AGE = 30 * 86400;
const routes = /^\/v1\/([A-Za-z0-9_-]{43})\/(publish|claim|send|pull|ack)$/;
const hostedRoutes = /^\/v1\/hosted\/(enroll|pending|publish|directory|deny)$/;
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

function failure(error, component) {
  if (error instanceof HttpError) return { status: error.status, result: { error: error.message } };
  console.error({ event: "relay_failure", component, status: 500 });
  return { status: 500, result: { error: "relay_failure" } };
}

async function verified(check, status, code) {
  try {
    return await check();
  } catch {
    throw new HttpError(status, code);
  }
}

function masterPin(value) {
  return typeof value === "string" && value.length === 64 && /^[0-9a-f]+$/.test(value) ? value : undefined;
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

function hostedEnvelope(input) {
  require(input && typeof input === "object" && Object.hasOwn(input, "auth"), 401, "invalid_auth");
  const { auth, body } = fields(input, ["auth", "body"]);
  return { auth, body, data: json(body) };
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
  #verifiedRoom;

  constructor(ctx, env) {
    super(ctx, env);
    this.pin = masterPin(env?.DARKBAND_MASTER_SHA256);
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
      CREATE TABLE IF NOT EXISTS directory (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), version INTEGER NOT NULL,
        origin TEXT NOT NULL, snapshot TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS enrollments (
        nonce TEXT PRIMARY KEY, instance TEXT NOT NULL UNIQUE, grant_json TEXT NOT NULL,
        proof TEXT, denied INTEGER NOT NULL DEFAULT 0, approved INTEGER NOT NULL DEFAULT 0
      );
    `);
  }

  first(query, ...bindings) {
    return this.sql.exec(query, ...bindings).toArray()[0];
  }

  #directory() {
    return this.first("SELECT version,origin,snapshot FROM directory WHERE singleton = 1");
  }

  #checkRevision(version) {
    require(this.first("SELECT version FROM directory WHERE singleton = 1")?.version === version, 409, "directory_changed");
  }

  async #roomForDirectory(version, now) {
    if (this.#verifiedRoom?.version === version) return this.#verifiedRoom;
    const directory = json(this.first("SELECT snapshot FROM directory WHERE singleton = 1").snapshot);
    const room = await verified(() => verifyDirectory(directory, this.pin, now), 403, "stale_directory");
    this.#checkRevision(version);
    this.#verifiedRoom = { version, directory, room };
    return this.#verifiedRoom;
  }

  #enrollment(grant) {
    const row = this.first("SELECT grant_json,proof,denied,approved FROM enrollments WHERE nonce = ? OR instance = ?",
      grant.nonce, grant.instanceId);
    require(!row || row.grant_json === JSON.stringify(grant), 409, "grant_conflict");
    return row;
  }

  #acceptNonce(caller, { ts, nonce }, now, replayStatus) {
    require(Math.abs(ts - now) <= CLOCK_SKEW, 401, "invalid_auth");
    this.sql.exec("DELETE FROM nonces WHERE expires < ?", now);
    // Hosted scopes use text keys alongside the existing integer room member slots.
    const replay = this.first("SELECT 1 FROM nonces WHERE caller = ? AND nonce = ?", caller, nonce);
    require(!replay, replayStatus, "replay");
    this.sql.exec("INSERT INTO nonces VALUES (?, ?, ?)", caller, nonce, ts + CLOCK_SKEW);
  }

  async #invite(invite, origin) {
    const grant = await verified(() => verifyInviteSignature(invite, this.pin), 400, "invalid_invite");
    require(grant.relay === origin, 403, "invalid_origin");
    return grant;
  }

  async #invites(invites, origin) {
    require(Array.isArray(invites) && invites.length === 2, 400, "invalid_invites");
    const grants = await Promise.all(invites.map((invite) => this.#invite(invite, origin)));
    const [left, right] = grants;
    require(left.master === right.master && left.agentId !== right.agentId && left.instanceId !== right.instanceId &&
      left.nonce !== right.nonce, 400, "invalid_invites");
    return grants;
  }

  async #publishDirectory(input, origin) {
    const { manifest, body, signature } = fields(fields(input, ["directory"]).directory, ["manifest", "body", "signature"]);
    fields(manifest, ["body", "signature"]);
    const directory = { manifest: { body: manifest.body, signature: manifest.signature }, body, signature };
    const snapshot = JSON.stringify(directory);
    const saved = this.#directory();
    require(!saved || origin === saved.origin, 403, "invalid_origin");
    if (saved?.snapshot === snapshot) return { ok: true, version: saved.version };
    const version = await verified(() => directoryVersion(directory), 400, "invalid_directory");
    require(!saved || version > saved.version, 409, "directory_rollback");

    const previous = saved && json(saved.snapshot);
    const now = nowSeconds();
    const room = await verified(async () => {
      try {
        return await verifyDirectory(directory, this.pin, now, previous);
      } catch (error) {
        if (!(error instanceof RevocationListFreshnessError)) throw error;
        const { issuedAt, list } = directoryDeadlines(directory);
        if (now < list - CLOCK_SKEW) throw error;
        return verifyDirectory(directory, this.pin, issuedAt, previous);
      }
    }, 400, "invalid_directory");
    require(room.relay === origin, 403, "invalid_origin");
    require(now < room.cutoff, 403, "stale_directory");
    const members = saved ? undefined : directoryMembers(directory);
    const genesis = JSON.stringify(directory.manifest);
    const result = this.ctx.storage.transactionSync(() => {
      const current = this.#directory();
      if (current?.snapshot === snapshot) return { ok: true, version: current.version };
      require(current?.version === saved?.version, 409, "directory_changed");
      const committedAt = nowSeconds();
      require(committedAt >= now && committedAt < room.cutoff, 403, "stale_directory");
      if (current) {
        this.sql.exec("UPDATE directory SET version = ?, snapshot = ? WHERE singleton = 1", version, snapshot);
      } else {
        for (const { grant, publicKey } of members) {
          requireFreshInvite(grant, committedAt);
          const row = this.#enrollment(grant);
          require(!row?.denied, 403, "enrollment_denied");
          require(row?.proof && json(row.proof).publicKey === publicKey, 409, "missing_enrollment_proof");
          this.sql.exec("UPDATE enrollments SET approved = 1 WHERE nonce = ?", grant.nonce);
        }
        this.sql.exec("INSERT INTO room VALUES (1, ?)", genesis);
        this.sql.exec("INSERT INTO directory VALUES (1, ?, ?, ?)", version, origin, snapshot);
      }
      return { ok: true, version };
    });
    this.#verifiedRoom = { version, directory, room };
    return result;
  }

  async #memberRequest(operation, origin, input) {
    const { auth, body, data } = hostedEnvelope(input);
    const enrolling = operation === "enroll";
    const { invite, proof: submitted } = fields(data, enrolling ? ["invite", "proof"] : ["proof"]);
    const proof = await verified(() => requireProof(submitted), 400, "invalid_proof");
    const { grant, publicKey } = proof;
    require(grant.relay === origin, 403, "invalid_origin");
    if (enrolling) {
      const invited = await this.#invite(invite, origin);
      require(JSON.stringify(grant) === JSON.stringify(invited), 400, "grant_mismatch");
    }
    const signed = await verified(() => verifyHostedRequest(operation, body, auth, decode(publicKey), nowSeconds()), 401, "invalid_auth");
    return this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      if (enrolling) requireFreshInvite(grant, now);
      const directory = this.#directory();
      const row = this.#enrollment(grant);
      require(!row?.denied, 403, "enrollment_denied");
      if (!enrolling) require(directory && row?.approved && json(row.proof).publicKey === publicKey, 404, "unknown_enrollment");
      this.#acceptNonce(`member:${grant.instanceId}`, signed, now, 401);
      if (!enrolling) return { directory: json(directory.snapshot) };
      require(!directory || row?.approved, 403, "enrollment_closed");
      if (!row) {
        this.sql.exec("INSERT INTO enrollments (nonce,instance,grant_json,proof) VALUES (?,?,?,?)",
          grant.nonce, grant.instanceId, JSON.stringify(grant), JSON.stringify(proof));
      } else {
        require(json(row.proof).publicKey === publicKey, 409, "grant_claimed");
      }
      return directory ? { status: "approved", directory: json(directory.snapshot) } : { status: "pending" };
    });
  }

  async #adminRequest(operation, origin, input) {
    const { auth, body, data } = hostedEnvelope(input);
    require(data && typeof data === "object" && Object.hasOwn(data, "adminCert"), 401, "invalid_auth");
    const denying = operation === "deny";
    const { invites, target, adminCert } = fields(data, denying ? ["invites", "target", "adminCert"] : ["invites", "adminCert"]);
    const grants = await this.#invites(invites, origin);
    const now = nowSeconds();
    const { certificate, signed } = await verified(async () => {
      const trust = new Trust(decode(grants[0].master));
      const certificate = await trust.verifyAdminCertificate(decode(adminCert), now);
      const signed = await verifyHostedRequest(operation, body, auth, certificate.publicKey, now);
      return { certificate, signed };
    }, 401, "invalid_auth");
    if (denying) require(target === 0 || target === 1, 400, "invalid_target");
    return this.ctx.storage.transactionSync(() => {
      const committedAt = nowSeconds();
      require(committedAt >= certificate.validFrom && committedAt < certificate.expiresAt, 401, "invalid_auth");
      for (const grant of grants) requireFreshInvite(grant, committedAt);
      this.#acceptNonce(`admin:${encode(certificate.serial)}`, signed, committedAt, 401);
      if (!denying) return { proofs: grants.map((grant) => {
        const row = this.#enrollment(grant);
        return row?.proof && !row.denied ? json(row.proof) : null;
      }) };
      require(!this.#directory(), 409, "enrollment_closed");
      const grant = grants[target];
      this.#enrollment(grant);
      this.sql.exec("INSERT INTO enrollments (nonce,instance,grant_json,denied) VALUES (?,?,?,1) " +
        "ON CONFLICT(nonce) DO UPDATE SET denied = 1", grant.nonce, grant.instanceId, JSON.stringify(grant));
      return { ok: true };
    });
  }

  async directoryRequest(operation, origin, input) {
    try {
      require(this.pin, 503, "unconfigured_relay");
      let result;
      switch (operation) {
        case "enroll":
        case "directory":
          result = await this.#memberRequest(operation, origin, input);
          break;
        case "pending":
        case "deny":
          result = await this.#adminRequest(operation, origin, input);
          break;
        case "publish":
          result = await this.#publishDirectory(input, origin);
          break;
        default:
          throw new HttpError(404, "not_found");
      }
      return { status: 200, result };
    } catch (error) {
      if (error instanceof EnrollmentExpiredError) return { status: 403, result: { error: "enrollment_expired" } };
      return failure(error, "hosted");
    }
  }

  #pruneExpired(now) {
    // Keep the key fingerprint and claim ID after dropping the signed record.
    this.sql.exec("UPDATE prekeys SET record = '' WHERE expires <= ? AND record <> ''", now);
    this.sql.exec("UPDATE messages SET wire = NULL WHERE expires <= ? AND wire IS NOT NULL", now);
    // Keep the last ACK per recipient and prevent another send while its claim is live.
    this.sql.exec(`DELETE FROM messages WHERE acked = 1 AND expires <= ?
      AND seq NOT IN (SELECT MAX(seq) FROM messages WHERE acked = 1 GROUP BY recipient)
      AND NOT EXISTS (SELECT 1 FROM prekeys WHERE claimant = messages.sender
        AND message_id = messages.msg_id AND expires > ?)`, now, now);
  }

  async request(path, origin, envelope) {
    try {
      const [, roomId, operation] = routes.exec(path);
      const { auth, body } = fields(envelope, ["auth", "body"]);
      const input = json(body);
      const saved = this.first("SELECT manifest FROM room WHERE singleton = 1");
      const revision = this.pin && this.first("SELECT version,origin FROM directory WHERE singleton = 1");
      require(this.pin ? saved && revision : saved || operation === "publish", 404, "unknown_room");
      require(!revision || revision.origin === origin, 403, "invalid_origin");
      let candidate;
      if (operation === "publish") {
        const { manifest } = fields(input, ["manifest", "records"]);
        const { body, signature } = fields(manifest, ["body", "signature"]);
        candidate = JSON.stringify({ body, signature });
      }
      const now = nowSeconds();
      const hosted = revision && await this.#roomForDirectory(revision.version, now);
      const directory = hosted?.directory;
      const room = hosted?.room ?? await verified(() => verifyRoom(json(saved?.manifest ?? candidate), now),
        saved ? 403 : 400, "invalid_room");
      require(room.id === roomId && new URL(room.relay).origin === origin, saved ? 403 : 400, "invalid_room");
      require(!directory || now < room.cutoff, 403, "stale_directory");
      const caller = await verified(() => verifyRequest(path, body, auth, room, now), 401, "invalid_auth");
      require(caller === 0 || caller === 1, 401, "invalid_auth");

      let checkAccess;
      if (revision) {
        const own = certificateMetadata(room.peers[caller].chain.instance);
        const { chain, agentId, instanceId } = room.peers[1 - caller];
        const peer = operation === "claim" || operation === "send"
          ? await verified(() => room.trust.verify(chain, agentId, instanceId, now), 403, "invalid_recipient") : undefined;
        checkAccess = (current) => {
          this.#checkRevision(revision.version);
          require(current >= now && current < room.cutoff, 403, "stale_directory");
          require(Math.abs(auth.ts - current) <= CLOCK_SKEW && current < own.expiresAt, 401, "invalid_auth");
          require(!peer || current < peer.expiresAt, 403, "invalid_recipient");
        };
      }

      const authenticatedAt = this.ctx.storage.transactionSync(() => {
        const current = nowSeconds();
        checkAccess?.(current);
        this.#acceptNonce(caller, auth, current, 409);
        if (saved) this.#pruneExpired(current);
        return current;
      });

      let result;
      switch (operation) {
        case "publish":
          result = await this.publish(input.records, candidate, room, caller, checkAccess);
          break;
        case "claim":
          result = this.claim(fields(input, ["id"]).id, caller, nowSeconds(), checkAccess);
          break;
        case "send":
          result = await this.send(fields(input, ["wire"]).wire, room, caller, authenticatedAt, directory, checkAccess);
          break;
        case "pull":
          result = this.pull(fields(input, ["after"]).after, caller, nowSeconds(), checkAccess);
          break;
        case "ack":
          result = this.ack(fields(input, ["seq"]).seq, caller, checkAccess);
          break;
      }
      return { status: 200, result };
    } catch (error) {
      return failure(error, "room");
    }
  }

  async publish(records, manifest, room, caller, checkAccess) {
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
      checkAccess?.(now);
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

  claim(id, caller, now, checkAccess) {
    decodeInput(id, 16);
    return this.ctx.storage.transactionSync(() => {
      checkAccess?.(nowSeconds());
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

  async send(wire, room, caller, now, directory, checkAccess) {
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
    checkAccess?.(nowSeconds());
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
    if (directory) {
      await verified(() => deliveryRoom(directory, room, wire, now), 400, "invalid_envelope_certificates");
    } else {
      const credentials = await Promise.all([from, to].map(
        (peer) => room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now),
      ));
      require(credentials.every(({ validFrom, expiresAt }) => openedAt >= validFrom && ts < expiresAt) &&
        encode(envelope.senderCertHash) === encode(credentials[0].certHash) &&
        encode(envelope.recipientCertHash) === encode(credentials[1].certHash), 400, "invalid_envelope_certificates");
    }
    const derived = await sessionId({ sender: from, recipient: to }, envelope.senderCertHash,
      envelope.recipientCertHash, envelope.prekeyId, envelope.kemCiphertext, openedAt);
    require(encode(derived) === encode(envelope.sessionId), 400, "invalid_session_id");

    return this.ctx.storage.transactionSync(() => {
      const acceptedAt = nowSeconds();
      checkAccess?.(acceptedAt);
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

  pull(after, caller, now, checkAccess) {
    require(Number.isSafeInteger(after) && after >= 0, 400, "invalid_cursor");
    return this.ctx.storage.transactionSync(() => {
      checkAccess?.(nowSeconds());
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

  ack(seq, caller, checkAccess) {
    require(Number.isSafeInteger(seq) && seq > 0, 400, "invalid_cursor");
    return this.ctx.storage.transactionSync(() => {
      checkAccess?.(nowSeconds());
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
    const pin = masterPin(env.DARKBAND_MASTER_SHA256);
    const loopback = typeof DARKBAND_LOOPBACK_RELAY !== "undefined" && DARKBAND_LOOPBACK_RELAY &&
      url.protocol === "http:" && url.hostname === "127.0.0.1";
    const headers = { "cache-control": "no-store" };
    try {
      require(pin || (loopback && env.DARKBAND_MASTER_SHA256 === undefined), 503, "unconfigured_relay");
      require(loopback || url.protocol === "https:", 403, "https_required");
      if (request.method === "GET" && path === "/health") return Response.json({ ok: true }, { headers });
      const route = routes.exec(path);
      const hosted = pin && hostedRoutes.exec(path);
      require(request.method === "POST" && (route || hosted), 404, "not_found");
      if (route) decodeInput(route[1], 32);
      const envelope = await readRequest(request);
      const stub = env.ROOMS.getByName(pin ? `hosted:${pin}` : route[1]);
      const { status, result } = hosted
        ? await stub.directoryRequest(hosted[1], url.origin, envelope)
        : await stub.request(path, url.origin, envelope);
      return Response.json(result, { status, headers });
    } catch (error) {
      const { status, result } = failure(error, "worker");
      return Response.json(result, { status, headers });
    }
  },
};
