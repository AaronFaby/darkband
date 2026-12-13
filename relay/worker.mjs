import { DurableObject } from "cloudflare:workers";
import { certificateMetadata, CLOCK_SKEW, RevocationListFreshnessError, Trust } from "../src/crypto/identity.ts";
import { envelopeSignatureInput, MAX_WIRE_BYTES, parseEnvelopes, utf8 } from "../src/crypto/pairwise-wire.ts";
import { sessionId } from "../src/crypto/pairwise.ts";
import { verify } from "../src/crypto/mldsa.ts";
import { verifyPrekey } from "../src/crypto/prekey.ts";
import { deliveryRoom, directoryDeadlines, directoryMembers, directoryVersion, eligibleRecipients, verifyDirectory } from "../src/directory.ts";
import { EnrollmentExpiredError, requireFreshInvite, verifyHostedRequest, verifyInviteSignature } from "../src/enrollment.ts";
import { decode, encode, requireProof, verifyRequest, verifyRoom } from "../src/local.ts";

const MAX_POST_BYTES = 1024 * 1024;
const MAX_PREKEYS = 100;
const MAX_MESSAGE_AGE = 30 * 86400;
const routes = /^\/v1\/([A-Za-z0-9_-]{43})\/(publish|claim|send|pull|ack)$/;
const eventRoutes = /^\/v1\/([A-Za-z0-9_-]{43})\/events$/;
const hostedRoutes = /^\/v1\/hosted\/(enroll|pending|publish|directory|deny|monitor)$/;
const EVENTS_PROTOCOL = "darkband.v1";
const decoder = new TextDecoder("utf-8", { fatal: true });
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

function hexSecret(value) {
  return typeof value === "string" && value.length === 64 && !/[^0-9a-f]/.test(value) ? value : undefined;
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
    this.pin = hexSecret(env?.DARKBAND_MASTER_SHA256);
    if (this.pin && ctx.setWebSocketAutoResponse) ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS room (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), manifest TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS nonces (
        caller INTEGER NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (caller, nonce)
      );
      CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces (expires);
      CREATE TABLE IF NOT EXISTS directory (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), version INTEGER NOT NULL,
        origin TEXT NOT NULL, snapshot TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS enrollments (
        nonce TEXT PRIMARY KEY, instance TEXT NOT NULL UNIQUE, grant_json TEXT NOT NULL,
        proof TEXT, denied INTEGER NOT NULL DEFAULT 0, approved INTEGER NOT NULL DEFAULT 0
      );
    `);
    const prekeys = `CREATE TABLE IF NOT EXISTS prekeys (
        owner INTEGER NOT NULL, key_id TEXT NOT NULL, record TEXT NOT NULL,
        valid_from INTEGER NOT NULL, expires INTEGER NOT NULL, claimant INTEGER, message_id TEXT,
        PRIMARY KEY (owner, key_id)
      );`;
    const messages = `CREATE TABLE IF NOT EXISTS messages (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, sender INTEGER NOT NULL,
        msg_id TEXT NOT NULL, digest TEXT NOT NULL, expires INTEGER NOT NULL, wire TEXT,
        UNIQUE (sender, msg_id)
      );`;
    const deliveries = `CREATE TABLE IF NOT EXISTS deliveries (
        seq INTEGER NOT NULL REFERENCES messages(seq) ON DELETE CASCADE, recipient INTEGER NOT NULL,
        delivered INTEGER NOT NULL DEFAULT 0, acked INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (seq, recipient)
      );`;
    // Existing pairs keep their receipt sequence, outstanding claims and per-recipient delivery state.
    if (this.sql.exec("PRAGMA table_info(messages)").toArray().some(({ name }) => name === "recipient")) {
      ctx.storage.transactionSync(() => this.sql.exec(`
        ALTER TABLE prekeys RENAME TO prekeys_v1;
        ALTER TABLE messages RENAME TO messages_v1;
        ${prekeys}
        ${messages}
        ${deliveries}
        INSERT INTO prekeys SELECT * FROM prekeys_v1;
        INSERT INTO messages (seq,sender,msg_id,digest,expires,wire)
          SELECT seq,sender,msg_id,digest,expires,wire FROM messages_v1;
        INSERT INTO deliveries SELECT seq,recipient,delivered,acked FROM messages_v1;
        DROP TABLE prekeys_v1;
        DROP TABLE messages_v1;
      `));
    }
    this.sql.exec(`${prekeys}${messages}${deliveries}
      CREATE INDEX IF NOT EXISTS prekey_expiry ON prekeys (expires) WHERE record <> '';
      CREATE UNIQUE INDEX IF NOT EXISTS prekey_claim ON prekeys (claimant, message_id, owner) WHERE claimant IS NOT NULL;
      CREATE INDEX IF NOT EXISTS recipient_seq ON deliveries (recipient, seq) WHERE acked = 0;
      CREATE INDEX IF NOT EXISTS wire_expiry ON messages (expires) WHERE wire IS NOT NULL;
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

  #requestAccess(room, caller, auth, now, revision) {
    const { expiresAt } = certificateMetadata(room.peers[caller].chain.instance);
    return (current) => {
      if (revision) this.#checkRevision(revision.version);
      require(current >= now && current < room.cutoff, 403, "stale_directory");
      require(Math.abs(auth.ts - current) <= CLOCK_SKEW && current < expiresAt, 401, "invalid_auth");
    };
  }

  #refreshSockets(room, wake = []) {
    const now = nowSeconds();
    let deadline = Infinity;
    for (const socket of this.ctx.getWebSockets()) {
      if (socket.readyState !== WebSocket.OPEN) continue;
      const { caller, serial } = socket.deserializeAttachment() ?? {};
      const peer = room?.peers[caller];
      const cert = peer && certificateMetadata(peer.chain.instance);
      const revocations = room?.trust.revocations;
      const cutoff = cert && Math.min(room.cutoff, cert.expiresAt);
      try {
        if (!cert || now < cert.validFrom || now >= cutoff || serial !== encode(cert.serial) ||
          revocations.deniedInstanceIds.some((id) => encode(id) === encode(peer.instanceId)) ||
          revocations.revokedSerials.some((revoked) => encode(revoked.serial) === serial)) {
          socket.close(1008, "access changed");
        } else {
          deadline = Math.min(deadline, cutoff);
          if (wake.includes(caller)) socket.send("wake");
        }
      } catch {
        // A disconnected subscriber can recover through signed pull after reconnecting.
      }
    }
    return deadline;
  }

  async fetch(request) {
    try {
      const url = new URL(request.url);
      const route = eventRoutes.exec(url.pathname);
      require(this.pin && request.method === "GET" && route && !url.search, 404, "not_found");
      require(request.headers.get("Upgrade")?.toLowerCase() === "websocket", 426, "upgrade_required");
      const [protocol, encodedAuth, extra] = request.headers.get("Sec-WebSocket-Protocol")?.split(",").map((value) => value.trim()) ?? [];
      require(protocol === EVENTS_PROTOCOL && encodedAuth && encodedAuth.length <= 8192 && extra === undefined, 401, "invalid_auth");
      const auth = await verified(() => JSON.parse(decoder.decode(decode(encodedAuth))), 401, "invalid_auth");
      const revision = this.#directory();
      require(revision, 404, "unknown_room");
      require(revision.origin === url.origin, 403, "invalid_origin");
      const now = nowSeconds();
      const { room } = await this.#roomForDirectory(revision.version, now);
      require(now < room.cutoff, 403, "stale_directory");
      require(room.id === route[1], 403, "invalid_room");
      const caller = await verified(() => verifyRequest(url.pathname, "", auth, room, now), 401, "invalid_auth");
      const checkAccess = this.#requestAccess(room, caller, auth, now, revision);
      this.ctx.storage.transactionSync(() => {
        const current = nowSeconds();
        checkAccess(current);
        this.#acceptNonce(caller, auth, current, 409);
      });
      const { serial } = certificateMetadata(room.peers[caller].chain.instance);
      const { 0: client, 1: server } = new WebSocketPair();
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({ caller, serial: encode(serial) });
      const deadline = this.#refreshSockets(room);
      if (Number.isFinite(deadline)) await this.ctx.storage.setAlarm(deadline * 1000);
      return new Response(null, { status: 101, webSocket: client, headers: { "Sec-WebSocket-Protocol": EVENTS_PROTOCOL } });
    } catch (error) {
      const { status, result } = failure(error, "events");
      return Response.json(result, { status, headers: { "cache-control": "no-store" } });
    }
  }

  webSocketMessage(socket) {
    socket.close(1008, "unexpected message");
  }

  webSocketClose(socket) {
    if (socket.readyState !== WebSocket.CLOSED) socket.close();
  }

  async alarm() {
    if (!this.ctx.getWebSockets().length) return;
    const revision = this.#directory();
    let room;
    try {
      if (revision) ({ room } = await this.#roomForDirectory(revision.version, nowSeconds()));
    } catch (error) {
      if (!(error instanceof HttpError) || error.status !== 403 && error.status !== 409) throw error;
    }
    if (this.#directory()?.version !== revision?.version) return;
    const deadline = this.#refreshSockets(room);
    if (Number.isFinite(deadline)) await this.ctx.storage.setAlarm(deadline * 1000);
  }

  async #recipientAccess(room, caller, now) {
    const recipients = await verified(() => eligibleRecipients(room, caller, now), 403, "invalid_recipient");
    let nextChange = Infinity;
    for (const [index, { chain }] of room.peers.entries()) {
      if (index === caller) continue;
      const { validFrom, expiresAt } = certificateMetadata(chain.instance);
      if (recipients.includes(index)) nextChange = Math.min(nextChange, expiresAt);
      else if (validFrom > now) nextChange = Math.min(nextChange, validFrom);
    }
    const group = room.peers.length > 2;
    return { recipients, check: (current) => require(current < nextChange,
      group ? 409 : 403, group ? "recipients_changed" : "invalid_recipient") };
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
    require(Array.isArray(invites) && invites.length >= 2 && invites.length <= 4, 400, "invalid_invites");
    const grants = await Promise.all(invites.map((invite) => this.#invite(invite, origin)));
    require(grants.every(({ master }) => master === grants[0].master) &&
      ["agentId", "instanceId", "nonce"].every((field) => new Set(grants.map((grant) => grant[field])).size === grants.length),
    400, "invalid_invites");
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
    if (this.ctx.getWebSockets?.().length) {
      await this.ctx.storage.sync();
      if (this.#directory().version === version) {
        const deadline = this.#refreshSockets(room, room.peers.map((_, index) => index));
        if (Number.isFinite(deadline)) await this.ctx.storage.setAlarm(deadline * 1000);
      }
    }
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
    if (denying) require(Number.isInteger(target) && target >= 0 && target < grants.length, 400, "invalid_target");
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
        case "monitor": {
          fields(input, []);
          const directory = this.#directory();
          require(directory, 404, "unknown_room");
          require(directory.origin === origin, 403, "invalid_origin");
          result = { directory: json(directory.snapshot) };
          break;
        }
        default:
          throw new HttpError(404, "not_found");
      }
      return { status: 200, result };
    } catch (error) {
      if (error instanceof EnrollmentExpiredError) return { status: 403, result: { error: "enrollment_expired" } };
      return failure(error, "hosted");
    }
  }

  #pruneExpired(now, room) {
    // Keep the key fingerprint and claim ID after dropping the signed record.
    this.sql.exec("UPDATE prekeys SET record = '' WHERE expires <= ? AND record <> ''", now);
    this.sql.exec("UPDATE messages SET wire = NULL WHERE expires <= ? AND wire IS NOT NULL", now);
    const denied = new Set(room.trust.revocations.deniedInstanceIds.map(encode));
    const gapRecipients = room.peers.flatMap(({ instanceId }, index) => denied.has(encode(instanceId)) ? [] : [index]);
    // A denied instance will never pull its gap. Keep the last ACKs and guard live claims.
    this.sql.exec(`DELETE FROM messages WHERE expires <= ?
      AND NOT EXISTS (SELECT 1 FROM deliveries WHERE seq = messages.seq AND acked = 0
        AND recipient IN (${gapRecipients.map(() => "?").join(", ")}))
      AND seq NOT IN (SELECT MAX(seq) FROM deliveries WHERE acked = 1 GROUP BY recipient)
      AND NOT EXISTS (SELECT 1 FROM prekeys WHERE claimant = messages.sender
        AND message_id = messages.msg_id AND expires > ?)`, now, ...gapRecipients, now);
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
      const checkAccess = this.#requestAccess(room, caller, auth, now, revision);
      const lookup = operation === "send" && !Object.hasOwn(input ?? {}, "wire");
      const pairSend = room.peers.length === 2 && operation === "send" && !lookup;
      const eligibility = operation === "claim" || pairSend ? await this.#recipientAccess(room, caller, now) : undefined;

      const authenticatedAt = this.ctx.storage.transactionSync(() => {
        const current = nowSeconds();
        checkAccess(current);
        eligibility?.check(current);
        this.#acceptNonce(caller, auth, current, 409);
        if (saved) this.#pruneExpired(current, room);
        return current;
      });

      let result;
      switch (operation) {
        case "publish":
          result = await this.publish(input.records, candidate, room, caller, checkAccess);
          break;
        case "claim":
          result = this.claim(fields(input, ["id"]).id, room, caller, eligibility, checkAccess);
          break;
        case "send":
          if (lookup) {
            const { id, digest } = fields(input, ["id", "digest"]);
            decodeInput(id, 16);
            decodeInput(digest, 32);
            const current = nowSeconds();
            checkAccess(current);
            result = this.receipt(caller, id, digest, current) ?? {};
            break;
          }
          result = await this.send(fields(input, ["wire"]).wire, room, caller, authenticatedAt, hosted, eligibility, checkAccess);
          break;
        case "pull":
          result = this.pull(fields(input, ["after"]).after, caller, checkAccess);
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
      checkAccess(now);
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

  claim(id, room, caller, { recipients, check }, checkAccess) {
    decodeInput(id, 16);
    return this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      checkAccess(now);
      check(now);
      const records = recipients.map((recipient) => {
        const claimed = this.first("SELECT record,expires FROM prekeys WHERE claimant = ? AND message_id = ? AND owner = ?",
          caller, id, recipient);
        if (claimed) {
          require(claimed.record !== "" && claimed.expires > now, 409, "expired_claim");
          return claimed.record;
        }
        const next = this.first(
          "SELECT key_id,record FROM prekeys WHERE owner = ? AND claimant IS NULL AND valid_from <= ? AND expires > ? " +
          "AND record <> '' ORDER BY expires,key_id LIMIT 1",
          recipient, now, now,
        );
        require(next, 409, "pending");
        this.sql.exec("UPDATE prekeys SET claimant = ?, message_id = ? WHERE owner = ? AND key_id = ?",
          caller, id, recipient, next.key_id);
        return next.record;
      });
      if (room.peers.length === 2) return { record: records[0] };
      return { records: recipients.map((recipient, index) => ({
        instance: encode(room.peers[recipient].instanceId), record: records[index],
      })) };
    });
  }

  receipt(caller, id, digest, now) {
    const saved = this.first("SELECT seq,digest,expires FROM messages WHERE sender = ? AND msg_id = ?", caller, id);
    if (!saved) return;
    require(saved.expires > now, 409, "expired_message");
    require(saved.digest === digest, 409, "message_conflict");
    return { seq: saved.seq, msg_id: id };
  }

  async send(wire, room, caller, now, hosted, eligibility, checkAccess) {
    require(typeof wire === "string", 400, "invalid_request");
    const wireBytes = utf8.encode(wire);
    require(wireBytes.length <= MAX_WIRE_BYTES, 413, "wire_too_large");
    let envelopes;
    try {
      envelopes = parseEnvelopes(wire);
    } catch {
      throw new HttpError(400, "invalid_envelope");
    }
    const { msgId, ts, exp, epoch, senderAgent, senderInstance, room: wireRoom, headerBytes, ciphertext, signature } = envelopes[0];
    const id = encode(msgId);
    const digest = await hash(wireBytes);
    const receivedAt = nowSeconds();
    checkAccess(receivedAt);
    eligibility?.check(receivedAt);
    const previous = this.receipt(caller, id, digest, receivedAt);
    if (previous) return previous;

    const group = room.peers.length > 2;
    const { recipients, check } = eligibility ?? await this.#recipientAccess(room, caller, now);
    const from = room.peers[caller];
    require(epoch === 1 && envelopes.every(({ n, openedAt }) => n === 0 && ts === openedAt) && ts <= now + CLOCK_SKEW &&
      exp > now && exp > ts && exp - ts <= MAX_MESSAGE_AGE, 400, "invalid_envelope_time_or_setup");
    require(encode(wireRoom) === room.id && encode(senderAgent) === encode(from.agentId) &&
      encode(senderInstance) === encode(from.instanceId), 403, "invalid_envelope_parties");
    const addressed = new Map(envelopes.map((envelope) => [encode(envelope.recipientInstance), envelope]));
    require(envelopes.length === recipients.length && recipients.every((index) => addressed.has(encode(room.peers[index].instanceId))),
      group ? 409 : 403, group ? "recipients_changed" : "invalid_envelope_parties");
    require(verify("asm/v1/envelope", envelopeSignatureInput(headerBytes, ciphertext), signature, room.keys[caller]),
      400, "invalid_envelope_signature");
    if (hosted) await verified(() => deliveryRoom(hosted.directory, room, wire, now), 400, "invalid_envelope_certificates");
    for (const recipient of recipients) {
      const to = room.peers[recipient];
      const envelope = addressed.get(encode(to.instanceId));
      if (!hosted) {
        const credentials = await Promise.all([from, to].map(
          (peer) => room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now),
        ));
        require(credentials.every(({ validFrom, expiresAt }) => ts >= validFrom && ts < expiresAt) &&
          encode(envelope.senderCertHash) === encode(credentials[0].certHash) &&
          encode(envelope.recipientCertHash) === encode(credentials[1].certHash), 400, "invalid_envelope_certificates");
      }
      const derived = await sessionId({ sender: from, recipient: to }, envelope.senderCertHash,
        envelope.recipientCertHash, envelope.prekeyId, envelope.kemCiphertext, ts);
      require(encode(derived) === encode(envelope.sessionId), 400, "invalid_session_id");
    }
    let isNew = false;
    const receipt = this.ctx.storage.transactionSync(() => {
      const acceptedAt = nowSeconds();
      checkAccess(acceptedAt);
      eligibility?.check(acceptedAt);
      const replay = this.receipt(caller, id, digest, acceptedAt);
      if (replay) return replay;
      check(acceptedAt);
      // Only advertise a stale wire after ruling out both prior and later commits of it.
      require(ts >= acceptedAt - CLOCK_SKEW, 400, "stale_envelope_timestamp");
      require(ts <= acceptedAt + CLOCK_SKEW, 400, "invalid_envelope_time_or_setup");
      for (const recipient of recipients) {
        const envelope = addressed.get(encode(room.peers[recipient].instanceId));
        const key = this.first(
          "SELECT valid_from,expires,record <> '' AS live FROM prekeys " +
            "WHERE claimant = ? AND message_id = ? AND owner = ? AND key_id = ?",
          caller, id, recipient, encode(envelope.prekeyId),
        );
        require(key && ts >= key.valid_from && ts < key.expires &&
          exp - key.expires <= MAX_MESSAGE_AGE, 409, "invalid_claim");
        require(key.live && key.expires > acceptedAt, 409, "expired_claim");
      }
      require(exp > acceptedAt, 409, "expired_message");
      const { seq } = this.sql.exec(
        "INSERT INTO messages (sender,msg_id,digest,expires,wire) VALUES (?,?,?,?,?) RETURNING seq",
        caller, id, digest, exp, wire,
      ).one();
      for (const recipient of recipients) this.sql.exec("INSERT INTO deliveries (seq,recipient) VALUES (?,?)", seq, recipient);
      isNew = true;
      return { seq, msg_id: id };
    });
    if (isNew && hosted && this.ctx.getWebSockets?.().length) {
      await this.ctx.storage.sync();
      if (this.#directory().version === hosted.version) this.#refreshSockets(room, recipients);
    }
    return receipt;
  }

  pull(after, caller, checkAccess) {
    require(Number.isSafeInteger(after) && after >= 0, 400, "invalid_cursor");
    return this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      checkAccess(now);
      const next = this.first(
        "SELECT seq,wire,expires FROM deliveries JOIN messages USING (seq) " +
          "WHERE recipient = ? AND seq > ? AND acked = 0 ORDER BY seq LIMIT 1",
        caller, after,
      );
      if (!next) return {};
      const expired = next.wire === null || next.expires <= now;
      this.sql.exec("UPDATE deliveries SET delivered = 1 WHERE seq = ? AND recipient = ?", next.seq, caller);
      if (expired) this.sql.exec("UPDATE messages SET wire = NULL WHERE seq = ?", next.seq);
      return expired ? { seq: next.seq, expired: true } : { seq: next.seq, wire: next.wire };
    });
  }

  ack(seq, caller, checkAccess) {
    require(Number.isSafeInteger(seq) && seq > 0, 400, "invalid_cursor");
    return this.ctx.storage.transactionSync(() => {
      checkAccess(nowSeconds());
      const delivery = this.first("SELECT delivered FROM deliveries WHERE seq = ? AND recipient = ?", seq, caller);
      require(delivery?.delivered === 1, 404, "unknown_delivery");
      this.sql.exec("UPDATE deliveries SET acked = 1 WHERE seq = ? AND recipient = ?", seq, caller);
      this.sql.exec("UPDATE messages SET wire = NULL WHERE seq = ? AND NOT EXISTS (SELECT 1 FROM deliveries WHERE seq = ? AND acked = 0)",
        seq, seq);
      return { ok: true };
    });
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = request.url.slice(request.url.indexOf("/", request.url.indexOf("://") + 3));
    const pin = hexSecret(env.DARKBAND_MASTER_SHA256);
    const loopback = typeof DARKBAND_LOOPBACK_RELAY !== "undefined" && DARKBAND_LOOPBACK_RELAY &&
      url.protocol === "http:" && url.hostname === "127.0.0.1";
    const headers = { "cache-control": "no-store" };
    try {
      require(pin || (loopback && env.DARKBAND_MASTER_SHA256 === undefined), 503, "unconfigured_relay");
      require(loopback || url.protocol === "https:", 403, "https_required");
      if (request.method === "GET" && path === "/health") return Response.json({ ok: true }, { headers });
      const events = pin && eventRoutes.exec(path);
      if (events && request.method === "GET") {
        decodeInput(events[1], 32);
        return await env.ROOMS.getByName(`hosted:${pin}`).fetch(request);
      }
      const route = routes.exec(path);
      const hosted = pin && hostedRoutes.exec(path);
      require(request.method === "POST" && (route || hosted), 404, "not_found");
      if (route) decodeInput(route[1], 32);
      if (hosted?.[1] === "monitor") {
        const secret = hexSecret(env.DARKBAND_MONITOR_TOKEN);
        const token = /^Bearer ([0-9a-f]{64})$/.exec(request.headers.get("Authorization") ?? "")?.[1];
        require(secret && token && crypto.subtle.timingSafeEqual(utf8.encode(secret), utf8.encode(token)), 401, "invalid_auth");
      }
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
