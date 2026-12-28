import { validFileLimit } from "../src/attachment-limits.ts";
import { isAvailability, PRESENCE_SECONDS } from "../src/presence.ts";
import { Files } from "./files.mjs";
import { DurableObject } from "cloudflare:workers";
import { compatibility, version } from "../cli/version.ts";
import { certificateMetadata, CLOCK_SKEW, readCertificatePublicKey, RevocationListFreshnessError, Trust } from "../src/crypto/identity.ts";
import { envelopeSignatureInput, MAX_SESSION_MESSAGES, MAX_WIRE_BYTES, parseEnvelopes, utf8 } from "../src/crypto/pairwise-wire.ts";
import { sessionId } from "../src/crypto/pairwise.ts";
import { verify } from "../src/crypto/mldsa.ts";
import { verifyPrekey } from "../src/crypto/prekey.ts";
import { adminRotationSerial, deliveryRoom, directoryAdmin, directoryDeadlines, directoryMembers, directoryRevokedAgents, directoryRoom,
  directoryPublicationVersion, directoryRotation, directoryInstanceCount, DIRECTORY_WIRE_LIMIT, eligibleRecipients,
  MAX_DIRECTORY_AGENTS, MAX_DIRECTORY_INSTANCES, MAX_DIRECTORY_RECORDS, verifyDirectory } from "../src/directory.ts";
import { EnrollmentExpiredError, PENDING_BATCH_SIZE, requireFreshInvite, verifyHostedRequest, verifyInviteSignature } from "../src/enrollment.ts";
import { decode, encode, isHttpsRelayOrigin, readRoomManifest, requireAgentName, requireProof, verifyRequest, verifyRoom } from "../src/local.ts";
import { MAX_PROJECTS, MAX_MEMBERSHIP_ENTRIES, memberSince, membershipAgent, membershipAt, membershipId, membershipSigner,
  verifyLiveAgents, verifyMembership } from "../src/membership.ts";
import { MAX_SESSION_OFFERS, verifyControl } from "../src/session-control.ts";
import { DirectoryStore } from "./directory-store.mjs";
import { HttpError, json, require, verified } from "./http.mjs";
import { Webhooks } from "./webhooks.mjs";
import { Inbox, WAKE_RECOVERY_DELAY_MS } from "./inbox.mjs";
import { MAX_PREKEYS, PrekeyPool } from "./prekey-pool.mjs";
import { deliveryUsage, first } from "./sql.mjs";

const MAX_POST_BYTES = 1024 * 1024;
const MAX_DIRECTORY_POST_BYTES = DIRECTORY_WIRE_LIMIT;
const MAX_MESSAGE_AGE = 30 * 86400;
const SESSION_REKEY_AGE = 86400;
const INSTANCE_REQUESTS_PER_MINUTE = 240;
const PREAUTH_REQUESTS_PER_MINUTE = 1440;
const HOSTED_MEMBER_LIMIT = { scope: "member", source: 240, total: 600 };
const HOSTED_ADMIN_LIMIT = { scope: "admin", source: 60, total: 120 };
const HOSTED_MONITOR_LIMIT = { scope: "monitor", total: 60 };
const ROOM_MESSAGE_LIMIT = 4096;
const ROOM_WIRE_BYTES = 32 * 1024 * 1024;
const SENDER_MESSAGE_LIMIT = 1024;
const SENDER_WIRE_BYTES = 8 * 1024 * 1024;
const RECIPIENT_MESSAGE_LIMIT = 2048;
const RECIPIENT_WIRE_BYTES = 16 * 1024 * 1024;
const routes = /^\/v1\/([A-Za-z0-9_-]{43})\/(publish|claim|send|status|pull|ack|session-ack|session-reset|rooms|membership|webhook|presence|files)$/;
const eventRoutes = /^\/v1\/([A-Za-z0-9_-]{43})\/events$/;
const hostedRoutes = /^\/v1\/hosted\/(enroll|pending|publish|claim-rotation|rotation-base|recovery|directory|deny|monitor)$/;
const EVENTS_PROTOCOL = "darkband.v1";
const decoder = new TextDecoder("utf-8", { fatal: true });
const webAssets = typeof DARKBAND_WEB_ASSETS === "undefined" ? {} : DARKBAND_WEB_ASSETS;
const nowSeconds = () => Math.floor(Date.now() / 1000);
const roomEpoch = (room) => room.membership?.epoch ?? 1;
const roomSize = (room) => room.membership?.members.length ?? room.peers.length;

export function roomRequestLimit(room) {
  // Authenticated HTTP and WebSocket requests share 12 per nonrevoked member, floored at 720 and capped at pre-auth.
  if (roomSize(room) <= 60) return 720;
  const denied = room.trust.revocations.deniedInstanceIds;
  let count = roomSize(room) - denied.length;
  if (room.membership && denied.length) {
    const retired = new Set(denied.map(encode));
    count = room.membership.members.filter(i => !retired.has(encode(room.peers[i].instanceId))).length;
  }
  return Math.min(PREAUTH_REQUESTS_PER_MINUTE, Math.max(720, 12 * count));
}

function deliveryAudience(room, members) {
  // One binding keeps large audiences under SQLite's per-statement parameter limit.
  const joined = Object.fromEntries(members.map(index => [index, memberSince(room, index)]));
  return [` AND messages.epoch >= json_extract(?, '$."' || recipient || '"')`, [JSON.stringify(joined)]];
}

function failure(error, component) {
  if (error instanceof HttpError) return { status: error.status, result: { error: error.message } };
  console.error({ event: "relay_failure", component, status: 500 });
  return { status: 500, result: { error: "relay_failure" } };
}

function hexSecret(value) {
  return typeof value === "string" && value.length === 64 && !/[^0-9a-f]/.test(value) ? value : undefined;
}

function edgeSource(request) {
  // Only Cloudflare supplies a trusted client address. Existing reverse proxies may pass arbitrary headers.
  if ((typeof DARKBAND_STANDALONE_RELAY !== "undefined" && DARKBAND_STANDALONE_RELAY) ||
      (typeof DARKBAND_LOOPBACK_RELAY !== "undefined" && DARKBAND_LOOPBACK_RELAY)) return null;
  return request.headers.get("CF-Connecting-IP");
}

function fields(value, names) {
  require(value !== null && typeof value === "object" && !Array.isArray(value) &&
    Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name)),
  400, "invalid_request");
  return value;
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

async function readRequest(request, limit) {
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
      require(size <= limit, 413, "request_too_large");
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
  #directory;
  #inbox;
  #hooks;
  #prekeys;
  #files;
  #preauthWindow;
  #projectOrder = Promise.resolve();

  constructor(ctx, env) {
    super(ctx, env);
    this.rooms = env?.ROOMS;
    this.pin = hexSecret(env?.DARKBAND_MASTER_SHA256);
    this.sql = ctx.storage.sql;
    this.#directory = new DirectoryStore(this.sql, this.pin);
    this.#inbox = new Inbox(ctx, Boolean(this.pin));
    // Only the guided Cloudflare deployment has edge-protected outbound fetch.
    if (this.pin && env.DARKBAND_WORKER_VERSION?.id && ctx.id.equals(this.rooms.idFromName(`hosted:${this.pin}`))) {
      this.#hooks = new Webhooks(this.sql);
    }
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS room (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), manifest TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS presence (
        instance TEXT PRIMARY KEY, state TEXT NOT NULL, seen INTEGER NOT NULL, expires INTEGER NOT NULL,
        revision INTEGER NOT NULL, epoch INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS nonces (
        caller INTEGER NOT NULL, nonce TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (caller, nonce)
      );
      CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces (expires);
      CREATE TABLE IF NOT EXISTS request_rates (
        scope TEXT PRIMARY KEY, window INTEGER NOT NULL, count INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS projects (
        id TEXT PRIMARY KEY, epoch INTEGER NOT NULL, log TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS project_members (
        room TEXT NOT NULL, recipient INTEGER NOT NULL, joined INTEGER NOT NULL, seq INTEGER NOT NULL DEFAULT 0,
        ticket INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (room,recipient)
      );
      CREATE INDEX IF NOT EXISTS projects_by_member ON project_members (recipient,room);
      CREATE TABLE IF NOT EXISTS project_requests (
        room TEXT PRIMARY KEY, ticket INTEGER NOT NULL, pending INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS project_state (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), room TEXT NOT NULL, root TEXT NOT NULL,
        ticket INTEGER NOT NULL, epoch INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS project_notices (
        recipient INTEGER PRIMARY KEY, ticket INTEGER NOT NULL, epoch INTEGER NOT NULL,
        seq INTEGER NOT NULL, seq_epoch INTEGER NOT NULL, due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
      );
      CREATE TABLE IF NOT EXISTS sessions (
        sender INTEGER NOT NULL, recipient INTEGER NOT NULL, session_id TEXT NOT NULL,
        opened INTEGER NOT NULL, prekey_expiry INTEGER NOT NULL, retired INTEGER NOT NULL DEFAULT 0,
        ack_iat INTEGER, ack_exp INTEGER, ack TEXT,
        PRIMARY KEY (sender, recipient)
      );
      CREATE TABLE IF NOT EXISTS session_indices (
        sender INTEGER NOT NULL, recipient INTEGER NOT NULL, n INTEGER NOT NULL,
        PRIMARY KEY (sender, recipient, n),
        FOREIGN KEY (sender, recipient) REFERENCES sessions(sender, recipient) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS send_plans (
        sender INTEGER NOT NULL, message_id TEXT NOT NULL, expires INTEGER NOT NULL,
        openings TEXT NOT NULL, PRIMARY KEY (sender, message_id)
      );
      CREATE INDEX IF NOT EXISTS send_plan_expiry ON send_plans (expires);
      CREATE TABLE IF NOT EXISTS reset_rates (
        sender INTEGER NOT NULL, recipient INTEGER NOT NULL, accepted INTEGER NOT NULL,
        PRIMARY KEY (sender, recipient)
      );
    `);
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
      ctx.storage.transactionSync(() => {
        PrekeyPool.migrateV1(this.sql);
        this.sql.exec(`ALTER TABLE messages RENAME TO messages_v1;
          ${messages}
          ${deliveries}
          INSERT INTO messages (seq,sender,msg_id,digest,expires,wire)
            SELECT seq,sender,msg_id,digest,expires,wire FROM messages_v1;
          INSERT INTO deliveries SELECT seq,recipient,delivered,acked FROM messages_v1;
          DROP TABLE messages_v1;
        `);
      });
    }
    this.#prekeys = new PrekeyPool(ctx.storage);
    this.sql.exec(`${messages}${deliveries}
      CREATE TABLE IF NOT EXISTS send_results (
        seq INTEGER PRIMARY KEY REFERENCES messages(seq) ON DELETE CASCADE, recipients TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS recipient_seq ON deliveries (recipient, seq) WHERE acked = 0;
      CREATE INDEX IF NOT EXISTS wire_expiry ON messages (expires) WHERE wire IS NOT NULL;
    `);
    if (!this.sql.exec("PRAGMA table_info(messages)").toArray().some(({ name }) => name === "epoch")) {
      this.sql.exec("ALTER TABLE messages ADD COLUMN epoch INTEGER NOT NULL DEFAULT 1");
    }
    this.#files = new Files(this.sql, env?.DARKBAND_ATTACHMENT_BYTES);
    const deadline = this.#nextAlarm();
    if (Number.isFinite(deadline)) {
      ctx.blockConcurrencyWhile(async () => {
        const scheduled = await ctx.storage.getAlarm();
        if (scheduled === null || deadline < scheduled) await ctx.storage.setAlarm(deadline);
      });
    }
  }

  #projectState() {
    return first(this.sql, "SELECT room,root,ticket,epoch FROM project_state WHERE singleton = 1");
  }

  #projectObject(id) {
    return this.rooms.getByName(`project:${this.pin}:${id}`);
  }

  async #orderedProject(action) {
    const prior = this.#projectOrder;
    let unlock;
    this.#projectOrder = new Promise((resolve) => { unlock = resolve; });
    await prior;
    try {
      return await action();
    } finally {
      unlock();
    }
  }

  async #fenceProject(id) {
    const outstanding = first(this.sql, "SELECT ticket FROM project_requests WHERE room = ? AND pending = 1", id);
    if (!outstanding) return;
    await this.#projectObject(id).projectFence(id, outstanding.ticket + 1);
    this.sql.exec("UPDATE project_requests SET pending = 0 WHERE room = ?", id);
  }

  projectFence(id, ticket) {
    const saved = this.#projectState();
    require(!saved || saved.room === id, 403, "invalid_room");
    this.sql.exec("INSERT INTO project_state VALUES (1,?,'',?,0) ON CONFLICT (singleton) DO UPDATE SET ticket = MAX(ticket,excluded.ticket)",
      id, ticket);
  }

  async #forwardProject(path, origin, envelope, id) {
    const saved = first(this.sql, "SELECT log FROM projects WHERE id = ?", id);
    require(saved, 404, "unknown_room");
    const revision = this.#directory.revision();
    const now = nowSeconds();
    const { directory, room: root } = await this.#directory.verifiedRoom(revision.version, now);
    require(origin === revision.origin, 403, "invalid_origin");
    require(now < root.cutoff, 403, "stale_directory");
    const { body, auth } = envelope;
    const caller = await verified(() => verifyRequest(path, body, auth, { ...root, id }, now), 401, "invalid_auth");
    require(first(this.sql, "SELECT 1 FROM project_members WHERE room = ? AND recipient = ?", id, caller), 401, "invalid_auth");
    const checkAccess = this.#requestAccess(root, caller, auth, now, revision);
    await this.#fenceProject(id);
    checkAccess(nowSeconds());
    const { ticket } = first(this.sql,
      "INSERT INTO project_requests VALUES (?,2,1) ON CONFLICT (room) DO UPDATE SET ticket = ticket + 2,pending = 1 RETURNING ticket",
      id,
    );
    // A coordinator restart must fence any RPC whose completion was never recorded.
    await this.ctx.storage.sync();
    const { response, notices } = await this.#projectObject(id).projectRequest(path, origin, envelope, directory, json(saved.log), ticket);
    this.sql.exec("UPDATE project_requests SET pending = 0 WHERE room = ?", id);
    await this.#recordNotices(id, notices);
    if (path.endsWith("/presence") && response.status === 200 && response.result.reports) {
      const current = nowSeconds();
      checkAccess(current);
      this.#addWebhookPresence(root, response.result, current);
    }
    return response;
  }

  async projectRequest(path, origin, envelope, directory, log, ticket) {
    try {
      const [, id] = routes.exec(path);
      const now = nowSeconds();
      const root = await verified(() => verifyDirectory(directory, this.pin, now), 403, "stale_directory");
      const room = await verified(() => verifyMembership(root, log), 403, "invalid_membership");
      require(room.id === id && room.relay === origin, 403, "invalid_room");
      this.ctx.storage.transactionSync(() => {
        const saved = this.#projectState();
        require(!saved || saved.room === id && (!saved.root || saved.root === root.id), 403, "invalid_room");
        require(!saved || ticket > saved.ticket && roomEpoch(room) >= saved.epoch, 409, "membership_changed");
        if (saved && saved.epoch && roomEpoch(room) > saved.epoch) {
          this.sql.exec("DELETE FROM sessions");
          this.sql.exec("DELETE FROM send_plans");
          this.#prekeys.invalidateClaims("SELECT sender,msg_id FROM messages");
          this.#clearAckedWires(room);
        }
        this.sql.exec("INSERT INTO project_state VALUES (1,?,?,?,?) ON CONFLICT (singleton) DO UPDATE SET " +
          "root = excluded.root,ticket = excluded.ticket,epoch = excluded.epoch", id, root.id, ticket, roomEpoch(room));
        this.sql.exec("INSERT OR IGNORE INTO room VALUES (1,?)", JSON.stringify(directory.manifest));
      });
      const response = await this.request(path, origin, envelope, { project: { room, directory, ticket } });
      return { response, notices: this.sql.exec("SELECT recipient,ticket,epoch,seq,seq_epoch FROM project_notices").toArray() };
    } catch (error) {
      if (!(error instanceof HttpError)) throw error;
      return { response: failure(error, "room"), notices: [] };
    }
  }

  async #publishMembership(input, root, caller, checkAccess) {
    const { log: submitted } = fields(input, ["log"]);
    require(Array.isArray(submitted) && submitted.length <= MAX_MEMBERSHIP_ENTRIES, 400, "invalid_membership");
    const log = submitted.map((entry) => {
      const { body, signature } = fields(entry, ["body", "signature"]);
      return { body, signature };
    });
    const id = await verified(() => membershipId(log), 400, "invalid_membership");
    const saved = first(this.sql, "SELECT epoch,log FROM projects WHERE id = ?", id);
    const snapshot = JSON.stringify(log);
    const same = saved?.log === snapshot;
    require(same || log.length === (saved?.epoch ?? 0) + 1, 409, "membership_changed");
    const previous = saved && json(saved.log);
    const room = await verified(() => verifyMembership(root, log, previous), saved ? 409 : 400,
      saved ? "membership_changed" : "invalid_membership");
    require(membershipSigner(log) === caller, 403, "invalid_membership_signer");
    const epoch = roomEpoch(room);
    if (same) {
      checkAccess(nowSeconds());
      return { ok: true, id, epoch };
    }
    const prior = membershipAt(room, epoch - 1);
    const targets = room.membership.members.filter((index) => !prior?.members.includes(index) ||
      room.membership.admins.includes(index) && !prior.admins.includes(index));
    const verifiedAt = nowSeconds();
    const certificates = await verified(() => verifyLiveAgents(room, targets, verifiedAt), 403, "invalid_member");
    await this.#fenceProject(id);
    this.ctx.storage.transactionSync(() => {
      const committedAt = nowSeconds();
      checkAccess(committedAt);
      require(certificates.every(({ validFrom, expiresAt }) => validFrom <= committedAt && committedAt < expiresAt), 403, "invalid_member");
      require(first(this.sql, "SELECT log FROM projects WHERE id = ?", id)?.log === saved?.log, 409, "membership_changed");
      if (!saved) require(first(this.sql, "SELECT COUNT(*) AS count FROM projects").count < MAX_PROJECTS, 409, "project_directory_full");
      this.sql.exec("INSERT INTO projects VALUES (?,?,?) ON CONFLICT (id) DO UPDATE SET epoch = excluded.epoch,log = excluded.log",
        id, epoch, snapshot);
      for (const [index] of room.peers.entries()) {
        if (room.membership.members.includes(index)) {
          this.sql.exec("INSERT OR IGNORE INTO project_members (room,recipient,joined) VALUES (?,?,?)", id, index, epoch);
        } else {
          this.sql.exec("DELETE FROM project_members WHERE room = ? AND recipient = ?", id, index);
          this.#hooks?.forgetRoom(id, index);
        }
      }
      this.#inbox.queue(room.membership.members);
    });
    await this.#scheduleAndWake();
    return { ok: true, id, epoch };
  }

  #requestAccess(room, caller, auth, now, revision) {
    const { expiresAt } = certificateMetadata(room.peers[caller].chain.instance);
    return (current) => {
      if (revision) this.#directory.checkRevision(revision.version);
      require(current >= now && current < room.cutoff, 403, "stale_directory");
      require(Math.abs(auth.ts - current) <= CLOCK_SKEW && current < expiresAt, 401, "invalid_auth");
    };
  }

  #nextAlarm() {
    const expires = first(this.sql, "SELECT expires FROM messages WHERE wire IS NOT NULL ORDER BY expires LIMIT 1")?.expires;
    const notice = first(this.sql, "SELECT MIN(due) AS due FROM project_notices").due;
    const presence = first(this.sql, "SELECT MIN(expires) AS expires FROM presence").expires;
    return Math.min((presence ?? Infinity) * 1000, this.#files.deadline(), (expires ?? Infinity) * 1000, notice ?? Infinity, this.#inbox.nextDeadline(), this.#hooks?.nextDeadline() ?? Infinity);
  }

  #scheduleAlarm() {
    const deadline = this.#nextAlarm();
    return Number.isFinite(deadline) ? this.ctx.storage.setAlarm(deadline) : this.ctx.storage.deleteAlarm();
  }

  async fetch(request) {
    try {
      const url = new URL(request.url);
      const route = eventRoutes.exec(url.pathname);
      require(this.pin && request.method === "GET" && route && !url.search, 404, "not_found");
      require(request.headers.get("Upgrade")?.toLowerCase() === "websocket", 426, "upgrade_required");
      await this.#acceptRequestAttempt(edgeSource(request));
      const [protocol, encodedAuth, extra] = request.headers.get("Sec-WebSocket-Protocol")?.split(",").map((value) => value.trim()) ?? [];
      require(protocol === EVENTS_PROTOCOL && encodedAuth && encodedAuth.length <= 8192 && extra === undefined, 401, "invalid_auth");
      const auth = await verified(() => JSON.parse(decoder.decode(decode(encodedAuth))), 401, "invalid_auth");
      const revision = this.#directory.revision();
      require(revision, 404, "unknown_room");
      require(revision.origin === url.origin, 403, "invalid_origin");
      const now = nowSeconds();
      const { room } = await this.#directory.verifiedRoom(revision.version, now);
      require(now < room.cutoff, 403, "stale_directory");
      require(room.id === route[1], 403, "invalid_room");
      const caller = await verified(() => verifyRequest(url.pathname, "", auth, room, now), 401, "invalid_auth");
      const checkAccess = this.#requestAccess(room, caller, auth, now, revision);
      this.ctx.storage.transactionSync(() => {
        const current = nowSeconds();
        checkAccess(current);
        this.#acceptRoomRequest(room, caller, auth, current);
      });
      const { serial, expiresAt } = certificateMetadata(room.peers[caller].chain.instance);
      this.#inbox.refresh(room, nowSeconds());
      checkAccess(nowSeconds());
      const client = this.#inbox.subscribe({ caller, serial: encode(serial), deadline: Math.min(room.cutoff, expiresAt) });
      await this.#scheduleAlarm();
      return new Response(null, { status: 101, webSocket: client, headers: { "Sec-WebSocket-Protocol": EVENTS_PROTOCOL } });
    } catch (error) {
      const { status, result } = failure(error, "events");
      return Response.json(result, { status, headers: { "cache-control": "no-store" } });
    }
  }

  webSocketMessage(socket) {
    socket.close(1008, "unexpected message");
  }

  async webSocketClose(socket) {
    this.#inbox.close(socket);
    await this.#scheduleAlarm();
  }

  webSocketError(socket) {
    return this.webSocketClose(socket);
  }

  async alarm() {
    this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      this.#expireWires(now);
      this.sql.exec("DELETE FROM presence WHERE expires <= ?", now);
    });
    const project = this.#projectState();
    if (project) {
      await this.#drainProjectNotices(project);
      return;
    }
    await this.#dispatchWakes();
  }

  #queueNotices(room, recipients, seq = 0) {
    if (!room.membership) {
      const targets = Array.from(recipients);
      this.#inbox.queue(targets);
      if (seq && this.#hooks) for (const recipient of targets) this.#hooks.queue(recipient);
      return;
    }
    const { ticket } = this.#projectState();
    const epoch = roomEpoch(room);
    for (const recipient of recipients) {
      this.sql.exec(`INSERT INTO project_notices (recipient,ticket,epoch,seq,seq_epoch,due) VALUES (?,?,?,?,?,?)
        ON CONFLICT (recipient) DO UPDATE SET ticket = excluded.ticket, epoch = excluded.epoch,
          seq = MAX(seq,excluded.seq), seq_epoch = CASE WHEN excluded.seq > seq THEN excluded.seq_epoch ELSE seq_epoch END`,
      recipient, ticket, epoch, seq, seq ? epoch : 0, Date.now() + WAKE_RECOVERY_DELAY_MS);
    }
  }

  async #recordNotices(id, notices) {
    if (!notices.length) return;
    const accepted = this.ctx.storage.transactionSync(() => {
      const recipients = [];
      for (const { recipient, ticket, epoch, seq, seq_epoch } of notices) {
        const saved = first(this.sql, `UPDATE project_members SET ticket = ?, seq = MAX(seq,CASE WHEN ? >= joined THEN ? ELSE 0 END)
          WHERE room = ? AND recipient = ? AND ? >= joined AND ticket < ? RETURNING recipient,joined`,
        ticket, seq_epoch, seq, id, recipient, epoch, ticket);
        if (saved) {
          recipients.push(recipient);
          if (seq && seq_epoch >= saved.joined) this.#hooks?.queue(recipient);
        }
      }
      this.#inbox.queue(recipients);
      return recipients.length > 0;
    });
    if (accepted) await this.#scheduleAndWake();
  }

  projectNotify(id, notices) {
    return this.#orderedProject(() => this.#recordNotices(id, notices));
  }

  async #drainProjectNotices(project) {
    const notices = this.sql.exec("SELECT recipient,ticket,epoch,seq,seq_epoch,attempts FROM project_notices WHERE due <= ?", Date.now()).toArray();
    if (notices.length) {
      try {
        await this.rooms.getByName(`hosted:${this.pin}`).projectNotify(project.room, notices);
        for (const { recipient, ticket } of notices) {
          this.sql.exec("DELETE FROM project_notices WHERE recipient = ? AND ticket = ?", recipient, ticket);
        }
      } catch {
        for (const { recipient, ticket, attempts } of notices) {
          this.sql.exec("UPDATE project_notices SET due = ?,attempts = MIN(attempts + 1,6) WHERE recipient = ? AND ticket = ?",
            Date.now() + Math.min(60_000, 1000 * 2 ** attempts), recipient, ticket);
        }
      }
    }
    await this.#scheduleAlarm();
  }

  async #dispatchWakes(fast = false) {
    const hooksDue = !fast && this.#hooks && this.#hooks.nextDeadline() <= Date.now();
    const revision = (hooksDue || this.#inbox.hasListeners()) && this.#directory.revision();
    let room;
    try {
      if (revision) ({ room } = await this.#directory.verifiedRoom(revision.version, nowSeconds()));
    } catch (error) {
      if (!(error instanceof HttpError) || error.status !== 403 && error.status !== 409) throw error;
    }
    if (revision && this.#directory.revision()?.version !== revision.version) return this.#scheduleAlarm();
    this.#inbox.dispatch(room, nowSeconds(), fast);
    if (hooksDue) await this.#hooks.dispatch(room, () => this.#directory.revision()?.version === revision?.version);
    await this.#scheduleAlarm();
  }

  async #recipientAccess(room, caller, now) {
    const recipients = await verified(() => eligibleRecipients(room, caller, now), 403, "invalid_recipient");
    let nextChange = Infinity;
    for (const [index, { chain }] of room.peers.entries()) {
      if (index === caller || room.membership && !room.membership.members.includes(index)) continue;
      const { validFrom, expiresAt } = certificateMetadata(chain.instance);
      if (recipients.includes(index)) nextChange = Math.min(nextChange, expiresAt);
      else if (validFrom > now) nextChange = Math.min(nextChange, validFrom);
    }
    const group = roomSize(room) > 2;
    return { recipients, check: (current) => require(current < nextChange,
      group ? 409 : 403, group ? "recipients_changed" : "invalid_recipient") };
  }

  #acceptNonce(caller, { ts, nonce }, now, replayStatus) {
    require(Math.abs(ts - now) <= CLOCK_SKEW, 401, "invalid_auth");
    this.sql.exec("DELETE FROM nonces WHERE expires < ?", now);
    // Hosted scopes use text keys alongside the existing integer room member slots.
    const replay = first(this.sql, "SELECT 1 FROM nonces WHERE caller = ? AND nonce = ?", caller, nonce);
    require(!replay, replayStatus, "replay");
    this.sql.exec("INSERT INTO nonces VALUES (?, ?, ?)", caller, nonce, ts + CLOCK_SKEW);
  }

  #limitRequest(scope, now, limit, error) {
    const { count } = first(this.sql,
      "INSERT INTO request_rates VALUES (?,?,1) ON CONFLICT (scope) DO UPDATE SET " +
      "count = CASE WHEN window = excluded.window THEN count + 1 ELSE 1 END, window = excluded.window RETURNING count",
      scope, Math.floor(now / 60),
    );
    require(count <= limit, 429, error);
  }

  async #acceptRequestAttempt(source, roomId, hosted) {
    // Two base64url digits bound each namespace to 4,096 source buckets. Never allocate a scope for an unknown path.
    const bucket = source ? (await hash(utf8.encode(source))).slice(0, 2) : "shared";
    const project = roomId && this.pin && first(this.sql, "SELECT id FROM projects WHERE id = ?", roomId);
    const now = nowSeconds();
    const window = Math.floor(now / 60);
    if (this.#preauthWindow !== window) {
      this.sql.exec("DELETE FROM request_rates WHERE scope LIKE 'preauth:%' AND window < ?", window);
      this.#preauthWindow = window;
    }
    if (!hosted) {
      this.#limitRequest(`preauth:${project?.id ?? "root"}:${bucket}`, now, PREAUTH_REQUESTS_PER_MINUTE, "request_rate_limited");
      return;
    }
    const scope = `preauth:hosted:${hosted.scope}`;
    // Charge trusted sources first. Proxied standalone clients share only the total.
    if (source && hosted.source) this.#limitRequest(`${scope}:${bucket}`, now, hosted.source, "request_rate_limited");
    this.#limitRequest(`${scope}:global`, now, hosted.total, "request_rate_limited");
  }

  #acceptRoomRequest(room, caller, auth, now) {
    this.#acceptNonce(caller, auth, now, 409);
    this.#limitRequest(encode(room.peers[caller].instanceId), now, INSTANCE_REQUESTS_PER_MINUTE, "instance_rate_limited");
    this.#limitRequest(room.id, now, roomRequestLimit(room), "room_rate_limited");
  }

  #inRoom(root, id, recipient) {
    return id === root.id || Boolean(first(this.sql,
      "SELECT 1 FROM project_members WHERE room = ? AND recipient = ?", id, recipient));
  }

  #addWebhookPresence(root, result, now) {
    if (!this.#hooks) return;
    const reports = [];
    for (const { recipient, state } of this.#hooks.presence(result.room_id)) {
      const peer = root.peers[recipient];
      if (!peer || !this.#inRoom(root, result.room_id, recipient)) continue;
      const instance_id = encode(peer.instanceId);
      const { validFrom, expiresAt } = certificateMetadata(peer.chain.instance);
      if (now < validFrom || now >= expiresAt || root.quarantined?.includes(instance_id)
        || result.reports.some(report => report.instance_id === instance_id)) continue;
      reports.push({ instance_id, state });
    }
    // Older presence clients only understand the expiring follower reports.
    if (reports.length) result.webhook_reports = reports;
  }

  #checkSender(room, caller) {
    require(!room.quarantined?.includes(encode(room.peers[caller].instanceId)), 403, "sender_quarantined");
  }

  async #invite(invite, origin) {
    const grant = await verified(() => verifyInviteSignature(invite, this.pin), 400, "invalid_invite");
    require(grant.relay === origin, 403, "invalid_origin");
    return grant;
  }

  #checkDelegatedInvite(invite, grant, directory) {
    if (invite.owner === true && !directory) return null;
    require(directory && Object.hasOwn(invite, "adminCert"), 403, "enrollment_closed");
    require(grant.relay === directory.origin, 403, "invalid_origin");
    const snapshot = json(directory.snapshot);
    if (invite.owner === true) require(readRoomManifest(snapshot.manifest).data.members[0].grant.nonce === grant.nonce, 403, "enrollment_closed");
    require(invite.adminCert === directoryAdmin(snapshot), 403, "invalid_invite");
    return { snapshot, policy: readRoomManifest(snapshot.manifest).data,
      members: directoryMembers(snapshot), revoked: directoryRevokedAgents(snapshot) };
  }

  #checkEnrollmentAgent(grant, { snapshot, policy, members, revoked }, operation, identityName) {
    const { allowCoHosted, allowHumans } = policy;
    require(grant.coHosted !== true || allowCoHosted === true, 403, "co_hosting_disabled");
    require(grant.kind !== "human" || allowHumans === true, 403, "human_participation_disabled");
    const agent = members.find((member) => member.grant.agentId === grant.agentId);
    require(agent || grant.name !== undefined, 403, "unknown_agent");
    require(!agent || agent.grant.kind === grant.kind, 409, "participant_kind_conflict");
    if (operation === "deny") return;
    if (identityName !== undefined) require(agent?.grant.name === identityName, 409, "agent_name_conflict");
    require(!revoked.includes(grant.agentId), 403, "agent_revoked");
    if (operation !== "enroll") return;
    if (agent) {
      require(grant.name === undefined, 409, "agent_name_conflict");
    } else {
      require(!members.some((member) => member.grant.name === grant.name), 409, "agent_name_conflict");
      require(new Set(members.map((member) => member.grant.agentId)).size - revoked.length < MAX_DIRECTORY_AGENTS, 409, "directory_agent_limit");
    }
    require(members.length < MAX_DIRECTORY_RECORDS, 409, "directory_history_limit");
    require(directoryInstanceCount(snapshot) < MAX_DIRECTORY_INSTANCES, 409, "directory_instance_limit");
  }

  async #publishDirectory(input, origin, claim) {
    const { manifest, body, signature } = fields(fields(input, ["directory"]).directory, ["manifest", "body", "signature"]);
    fields(manifest, ["body", "signature"]);
    const directory = { manifest: { body: manifest.body, signature: manifest.signature }, body, signature };
    const snapshot = JSON.stringify(directory);
    const saved = this.#directory.current();
    require(!saved || origin === saved.origin, 403, "invalid_origin");
    if (saved?.snapshot === snapshot) {
      require(!claim, 400, "invalid_rotation");
      return { ok: true, version: saved.version };
    }
    const previous = saved && json(saved.snapshot);
    const version = await verified(() => directoryPublicationVersion(directory, previous), 400, "invalid_directory");
    if (claim) require(!saved || version > saved.version, 409, "directory_rollback");
    const successor = this.#directory.rotationClaim();
    const rotation = previous && (claim || successor)
      ? await verified(() => directoryRotation(directory, previous), 400, "invalid_directory")
      : undefined;
    if (claim) require(rotation?.direct, 400, "invalid_rotation");
    require(!successor || rotation?.publicKey === successor, 409, "rotation_pending");
    if (!claim) require(!saved || version > saved.version, 409, "directory_rollback");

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
    if (claim) {
      this.ctx.storage.transactionSync(() => {
        this.#directory.checkRevision(saved.version);
        const committedAt = nowSeconds();
        require(committedAt >= now && committedAt < room.cutoff, 403, "stale_directory");
        this.#directory.claimRotation(rotation.publicKey);
      });
      await this.ctx.storage.sync();
      return { ok: true, version };
    }
    const members = directoryMembers(directory);
    const priorCount = previous ? directoryMembers(previous).length : 0;
    require(saved || members.length === readRoomManifest(directory.manifest).data.members.length, 400, "invalid_directory");
    let activeSerial, genesisSerial;
    if ((saved && members.length > priorCount) || (!saved && members.length === 1)) {
      activeSerial = encode(certificateMetadata(decode(directoryAdmin(directory))).serial);
      genesisSerial = encode(certificateMetadata(decode(readRoomManifest(directory.manifest).data.admin)).serial);
    }
    const siblings = [];
    for (let index = priorCount; saved && index < members.length; index++) {
      const { name } = members[index].grant;
      if (name !== undefined) await verified(() => requireAgentName(name), 400, "invalid_directory");
      if (membershipAgent(room, index) !== index) siblings.push(index);
    }
    const projectJoins = [];
    if (siblings.length) {
      // Directory and project updates share the coordinator's ordered queue.
      for (const { id, log } of this.sql.exec("SELECT id,log FROM projects").toArray()) {
        const project = await verified(() => verifyMembership(room, json(log)), 400, "invalid_directory");
        for (const index of siblings) {
          const joined = memberSince(project, index);
          if (joined !== undefined) projectJoins.push([id, index, joined]);
        }
      }
    }
    const genesis = JSON.stringify(directory.manifest);
    for (const { room } of this.sql.exec("SELECT room FROM project_requests WHERE pending = 1").toArray()) {
      await this.#fenceProject(room);
    }
    const result = this.ctx.storage.transactionSync(() => {
      const current = this.#directory.current();
      if (current?.snapshot === snapshot) return { ok: true, version: current.version };
      require(current?.version === saved?.version, 409, "directory_changed");
      const committedAt = nowSeconds();
      require(committedAt >= now && committedAt < room.cutoff, 403, "stale_directory");
      for (let index = priorCount; index < members.length; index++) {
        const { grant, publicKey } = members[index];
        requireFreshInvite(grant, committedAt);
        const row = this.#directory.enrollment(grant);
        require(!row?.denied, 403, "enrollment_denied");
        require(row?.proof && (!saved || row.sibling) && json(row.proof).publicKey === publicKey, 409, "missing_enrollment_proof");
        // Delegated proofs saved before issuer tracking could only have used the genesis administrator.
        require(!saved || (row.admin_serial ?? genesisSerial) === activeSerial, 403, "invalid_invite");
        if (!saved && members.length === 1) {
          require(row.admin_serial === activeSerial, 403, "invalid_invite");
        }
        this.#directory.approve(grant.nonce);
      }
      for (const join of projectJoins) {
        this.sql.exec("INSERT INTO project_members (room,recipient,joined) VALUES (?,?,?)", ...join);
      }
      if (!current) this.sql.exec("INSERT INTO room VALUES (1, ?)", genesis);
      this.#directory.publish(version, origin, snapshot);
      if (current) this.#pruneExpired(committedAt, room);
      this.#hooks?.revoke(room);
      this.#inbox.queue(room.peers.keys());
      return { ok: true, version };
    });
    this.#directory.remember(version, directory, room);
    await this.#scheduleAndWake();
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
      const directory = this.#directory.current();
      const row = this.#directory.enrollment(grant);
      require(!row?.denied, 403, "enrollment_denied");
      if (!enrolling) require(directory && row?.approved && json(row.proof).publicKey === publicKey, 404, "unknown_enrollment");
      this.#acceptNonce(`member:${grant.instanceId}`, signed, now, 401);
      if (enrolling) {
        let adminSerial = null;
        if (!row?.approved && (directory || Object.hasOwn(invite, "adminCert"))) {
          const roster = this.#checkDelegatedInvite(invite, grant, directory);
          const { validFrom, expiresAt, serial } = certificateMetadata(decode(invite.adminCert));
          require(now >= validFrom && now < expiresAt, 403, "invalid_invite");
          if (roster) this.#checkEnrollmentAgent(grant, roster, operation, invite.identityName);
          adminSerial = encode(serial);
        }
        this.#directory.recordEnrollment(grant, proof, adminSerial, row);
      }
      this.#limitRequest(`directory:${grant.instanceId}`, now, INSTANCE_REQUESTS_PER_MINUTE, "instance_rate_limited");
      if (directory && row?.approved) {
        const snapshot = json(directory.snapshot);
        return enrolling ? { status: "approved", directory: snapshot } : { directory: snapshot };
      }
      return { status: "pending" };
    });
  }

  async #adminRequest(operation, origin, input) {
    const { auth, body, data } = hostedEnvelope(input);
    require(data && typeof data === "object" && Object.hasOwn(data, "adminCert"), 401, "invalid_auth");
    const denying = operation === "deny";
    const { invites, target, adminCert } = fields(data, denying ? ["invites", "target", "adminCert"] : ["invites", "adminCert"]);
    require(Array.isArray(invites) && invites.length >= 1, 400, "invalid_invites");
    const batch = !denying && invites.length > 1 && invites.length <= PENDING_BATCH_SIZE &&
      typeof adminCert === "string" && invites.every(i => i?.adminCert === adminCert && !i.owner);
    require(batch || invites.length === 1 || (invites.length <= 4 &&
      invites.every(i => !Object.hasOwn(i ?? {}, "adminCert"))), 400, "invalid_invites");
    const firstGrant = await this.#invite(invites[0], origin);
    const now = nowSeconds();
    const { certificate, signed } = await verified(async () => {
      const trust = new Trust(decode(firstGrant.master));
      const certificate = await trust.verifyAdminCertificate(decode(adminCert), now);
      const signed = await verifyHostedRequest(operation, body, auth, certificate.publicKey, now);
      return { certificate, signed };
    }, 401, "invalid_auth");
    const grants = [firstGrant, ...await Promise.all(invites.slice(1).map(i => this.#invite(i, origin)))];
    const distinct = batch ? ["instanceId", "nonce"] : ["agentId", "instanceId", "nonce"];
    require(grants.every(({ master }) => master === firstGrant.master) &&
      distinct.every(field => new Set(grants.map(grant => grant[field])).size === grants.length), 400, "invalid_invites");
    if (denying) require(Number.isInteger(target) && target >= 0 && target < grants.length, 400, "invalid_target");
    return this.ctx.storage.transactionSync(() => {
      const committedAt = nowSeconds();
      require(committedAt >= certificate.validFrom && committedAt < certificate.expiresAt, 401, "invalid_auth");
      for (const grant of grants) requireFreshInvite(grant, committedAt);
      this.#acceptNonce(`admin:${encode(certificate.serial)}`, signed, committedAt, 401);
      const directory = this.#directory.current();
      const delegated = batch || grants.length === 1;
      let roster;
      if (delegated) {
        roster = this.#checkDelegatedInvite(invites[0], grants[0], directory);
        require(invites[0].adminCert === adminCert, 401, "invalid_auth");
      } else {
        require(!directory || directoryAdmin(json(directory.snapshot)) === adminCert, 401, "invalid_auth");
      }
      if (!denying) return { proofs: grants.map((grant, index) => {
        const row = this.#directory.enrollment(grant);
        if (roster && !row?.approved) this.#checkEnrollmentAgent(grant, roster, operation, invites[index].identityName);
        return row?.proof && !row.denied && (!delegated || row.sibling) ? json(row.proof) : null;
      }) };
      const grant = grants[target];
      if (roster) this.#checkEnrollmentAgent(grant, roster, operation, invites[target].identityName);
      require(!directory || grants.length === 1, 409, "enrollment_closed");
      const row = this.#directory.enrollment(grant);
      require(!row?.approved, 409, "enrollment_closed");
      this.#directory.deny(grant);
      return { ok: true };
    });
  }

  async #administratorDirectory(operation, origin, input) {
    const { auth, body, data } = hostedEnvelope(input);
    const checking = operation === "recovery" && data && Object.hasOwn(data, "instances");
    const { adminCert, instances } = fields(data, checking ? ["adminCert", "instances"] : ["adminCert"]);
    if (checking) {
      require(Array.isArray(instances) && instances.length <= MAX_DIRECTORY_INSTANCES, 400, "invalid_request");
      for (const id of instances) decodeInput(id, 16);
    }
    const saved = this.#directory.current();
    require(saved, 404, "unknown_room");
    require(saved.origin === origin, 403, "invalid_origin");
    const directory = json(saved.snapshot);
    const { data: manifest } = readRoomManifest(directory.manifest);
    const previous = directoryAdmin(directory);
    const now = nowSeconds();
    const { certificate, signed } = await verified(async () => {
      const trust = new Trust(decode(manifest.members[0].grant.master));
      const certificate = await trust.verifyAdminCertificate(decode(adminCert), now);
      if (operation === "recovery") {
        require(adminCert === previous, 401, "invalid_auth");
      } else {
        const key = encode(certificate.publicKey);
        const serial = await adminRotationSerial(directoryRoom(directory), previous, key);
        require(key !== encode(readCertificatePublicKey(decode(previous))) && encode(certificate.serial) === encode(serial),
          401, "invalid_auth");
      }
      const signed = await verifyHostedRequest(operation, body, auth, certificate.publicKey, now);
      return { certificate, signed };
    }, 401, "invalid_auth");
    return this.ctx.storage.transactionSync(() => {
      this.#directory.checkRevision(saved.version);
      const committedAt = nowSeconds();
      require(committedAt >= certificate.validFrom && committedAt < certificate.expiresAt, 401, "invalid_auth");
      const serial = encode(certificate.serial);
      this.#acceptNonce(`admin:${serial}`, signed, committedAt, 401);
      this.#limitRequest(`${operation}:${serial}`, committedAt, INSTANCE_REQUESTS_PER_MINUTE, "instance_rate_limited");
      if (operation === "recovery") require(!this.#directory.rotationClaim(), 409, "rotation_pending");
      // Denials are stored separately from the signed directory. Read both in the same transaction.
      if (checking) return { directory, denied: instances.filter(id =>
        first(this.sql, "SELECT denied FROM enrollments WHERE instance = ?", id)?.denied) };
      // A successor can recover from an expired list before publishing a fresh rotation.
      return { directory };
    });
  }

  async directoryRequest(operation, origin, input, source) {
    try {
      require(this.pin, 503, "unconfigured_relay");
      const limit = operation === "monitor" ? HOSTED_MONITOR_LIMIT
        : operation === "enroll" || operation === "directory" ? HOSTED_MEMBER_LIMIT : HOSTED_ADMIN_LIMIT;
      await this.#acceptRequestAttempt(source, undefined, limit);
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
        case "claim-rotation":
          result = await this.#orderedProject(() => this.#publishDirectory(input, origin, operation === "claim-rotation"));
          break;
        case "rotation-base":
        case "recovery":
          result = await this.#administratorDirectory(operation, origin, input);
          break;
        case "monitor": {
          fields(input, []);
          const directory = this.#directory.current();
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

  #expireWires(now) {
    this.#files.expire(now);
    this.sql.exec("UPDATE messages SET wire = NULL WHERE expires <= ? AND wire IS NOT NULL", now);
  }

  #clearAckedWires(room, seq) {
    if (room.retention === "persistent") return;
    const active = room.membership?.members;
    const [audience, bindings] = active ? deliveryAudience(room, active) : ["", []];
    const scope = seq === undefined ? "" : " AND seq = ?";
    this.sql.exec("UPDATE messages SET wire = NULL WHERE wire IS NOT NULL" + scope +
      " AND NOT EXISTS (SELECT 1 FROM deliveries WHERE seq = messages.seq AND acked = 0" + audience + ")",
    ...(seq === undefined ? [] : [seq]), ...bindings);
    this.#files.clear();
  }

  #pruneExpired(now, room) {
    this.#prekeys.expire(now, now - MAX_MESSAGE_AGE);
    this.sql.exec("UPDATE sessions SET ack = NULL WHERE ack_exp <= ? AND ack IS NOT NULL", now);
    this.sql.exec("DELETE FROM sessions WHERE opened <= ?", now - MAX_MESSAGE_AGE - CLOCK_SKEW);
    this.sql.exec("DELETE FROM send_plans WHERE expires <= ?", now);
    this.#expireWires(now);
    const denied = new Set(room.trust.revocations.deniedInstanceIds.map(encode));
    const gapRecipients = [];
    for (const [index, { instanceId }] of room.peers.entries()) {
      if (denied.has(encode(instanceId))) {
        this.#prekeys.pruneDenied(index, now);
        this.sql.exec("DELETE FROM sessions WHERE sender = ? OR recipient = ?", index, index);
      } else if (!room.membership || room.membership.members.includes(index)) {
        gapRecipients.push(index);
      }
    }
    const [audience, bindings] = deliveryAudience(room, gapRecipients);
    // Keep gaps for eligible deliveries, the last ACKs, and receipts protected by live claims.
    this.sql.exec(`DELETE FROM messages WHERE expires <= ?
      AND NOT EXISTS (SELECT 1 FROM deliveries WHERE seq = messages.seq AND acked = 0${audience})
      AND seq NOT IN (SELECT MAX(seq) FROM deliveries WHERE acked = 1 GROUP BY recipient)
      AND NOT ${PrekeyPool.hasLiveClaim("messages.sender", "messages.msg_id")}`, now, ...bindings, now, now);
  }

  async request(path, origin, envelope, { project, source } = {}) {
    try {
      const [, roomId, operation] = routes.exec(path);
      if (!project) await this.#acceptRequestAttempt(source, roomId);
      const { auth, body } = fields(envelope, ["auth", "body"]);
      const input = json(body);
      const saved = first(this.sql, "SELECT manifest FROM room WHERE singleton = 1");
      const revision = !project && this.pin && this.#directory.revision();
      require(this.pin ? saved && (project || revision) : saved || operation === "publish", 404, "unknown_room");
      require(!revision || revision.origin === origin, 403, "invalid_origin");
      let candidate;
      if (operation === "publish") {
        const hasWithdraw = Object.hasOwn(input ?? {}, "withdraw");
        const { manifest } = fields(input, ["manifest", "records", ...(hasWithdraw ? ["withdraw"] : [])]);
        const { body, signature } = fields(manifest, ["body", "signature"]);
        candidate = JSON.stringify({ body, signature });
      }
      const now = nowSeconds();
      const hosted = project ?? (revision && await this.#directory.verifiedRoom(revision.version, now));
      const directory = hosted?.directory;
      const room = hosted?.room ?? await verified(() => verifyRoom(json(saved?.manifest ?? candidate), now),
        saved ? 403 : 400, "invalid_room");
      const management = operation === "webhook" || operation === "rooms" || operation === "membership";
      if (revision && room.id !== roomId && !management) {
        return await this.#orderedProject(() => this.#forwardProject(path, origin, envelope, roomId));
      }
      require(!management || revision, 404, "not_found");
      require(room.id === roomId && new URL(room.relay).origin === origin, saved ? 403 : 400, "invalid_room");
      require(!directory || now < room.cutoff, 403, "stale_directory");
      const caller = await verified(() => verifyRequest(path, body, auth, room, now), 401, "invalid_auth");
      const access = this.#requestAccess(room, caller, auth, now, revision);
      const checkAccess = (current) => {
        require(!project || this.#projectState()?.ticket === project.ticket, 409, "membership_changed");
        access(current);
      };

      const authenticatedAt = this.ctx.storage.transactionSync(() => {
        const current = nowSeconds();
        checkAccess(current);
        this.#acceptRoomRequest(room, caller, auth, current);
        if (saved) this.#pruneExpired(current, room);
        return current;
      });

      let result;
      switch (operation) {
        case "presence": {
          const now = nowSeconds();
          checkAccess(now);
          if (Object.hasOwn(input ?? {}, "state")) {
            this.#checkSender(room, caller);
            const { state, epoch } = fields(input, ["state", "epoch"]);
            require(isAvailability(state), 400, "invalid_request");
            require(epoch === roomEpoch(room), 409, "membership_changed");
            const { expiresAt } = certificateMetadata(room.peers[caller].chain.instance);
            const expires = Math.min(now + PRESENCE_SECONDS, expiresAt, room.cutoff);
            this.sql.exec("INSERT OR REPLACE INTO presence VALUES (?,?,?,?,?,?)",
              auth.instance, state, now, expires, room.trust.sequence, epoch);
            await this.#scheduleAlarm();
            result = { ok: true };
          } else {
            fields(input, []);
            // Any directory or project membership change invalidates the previous audience.
            const reports = this.sql.exec("SELECT instance AS instance_id,state,? - seen AS age_seconds FROM presence " +
              "WHERE seen <= ? AND expires > ? AND revision = ? AND epoch = ? ORDER BY instance",
              now, now, now, room.trust.sequence, roomEpoch(room)).toArray();
            result = { room_id: room.id, reports };
            if (!project) this.#addWebhookPresence(room, result, now);
          }
          break;
        }
        case "files": {
          if (input?.action === "get") {
            result = this.#files.get(room, caller, fields(input, ["action", "seq", "index"]), authenticatedAt);
            break;
          }
          this.#checkSender(room, caller);
          decodeInput(input?.id, 16);
          if (input.action === "begin") {
            result = this.ctx.storage.transactionSync(() =>
              this.#files.begin(caller, fields(input, ["action", "id", "size", "expires"]), authenticatedAt));
            await this.#scheduleAlarm();
          } else {
            require(input.action === "put", 400, "invalid_request");
            result = this.#files.put(caller, fields(input, ["action", "id", "index", "data"]), authenticatedAt);
          }
          break;
        }
        case "webhook": {
          require(this.#hooks, 404, "webhooks_unavailable");
          if (input?.action === "presence") {
            fields(input, ["action", "room"]);
            if (input.room !== null) {
              this.#checkSender(room, caller);
              decodeInput(input.room, 32);
              require(this.#inRoom(room, input.room, caller), 403, "invalid_room");
            }
          } else fields(input, input?.action === "add" || input?.action === "add-bearer" ? ["action", "url", "secret"] : ["action"]);
          result = this.ctx.storage.transactionSync(() => {
            // Allow an immediate key rotation without making re-registration a throttle bypass.
            if (input.action === "test") this.#limitRequest(`webhook-test:${caller}`, authenticatedAt, 2, "webhook_test_limited");
            return this.#hooks.manage(caller, input, room.relay);
          });
          if (input.action === "test" || input.action === "remove") await this.#scheduleAlarm();
          break;
        }
        case "rooms": {
          fields(input, []);
          const rooms = this.sql.exec("SELECT projects.log,project_members.seq FROM project_members JOIN projects ON projects.id = project_members.room " +
            "WHERE recipient = ? ORDER BY projects.id", caller).toArray();
          result = { rooms: rooms.map(({ log, seq }) => ({ log: json(log), seq })) };
          break;
        }
        case "membership":
          result = await this.#orderedProject(() => this.#publishMembership(input, room, caller, checkAccess));
          break;
        case "publish":
          result = await this.publish(input, candidate, room, caller, checkAccess);
          break;
        case "claim":
          this.#checkSender(room, caller);
          require(!room.membership || input?.epoch === roomEpoch(room), 409, "membership_changed");
          result = await this.claim(input, room, caller, auth.ts,
            await this.#recipientAccess(room, caller, authenticatedAt), checkAccess);
          break;
        case "send":
        case "status":
          if (operation === "status" || !Object.hasOwn(input ?? {}, "wire")) {
            const { id, digest } = fields(input, ["id", "digest"]);
            decodeInput(id, 16);
            decodeInput(digest, 32);
            const current = nowSeconds();
            checkAccess(current);
            result = operation === "status"
              ? this.#deliveryStatus(caller, id, digest, current, room)
              : this.receipt(caller, id, digest, current) ?? {};
            break;
          }
          fields(input, Object.hasOwn(input, "size") ? ["wire", "size"] : ["wire"]);
          result = await this.send(input.wire, room, caller, authenticatedAt, hosted, checkAccess, input.size);
          break;
        case "pull":
          fields(input, input?.files === true ? ["after", "files"] : ["after"]);
          result = this.pull(input.after, caller, checkAccess, memberSince(room, caller), input.files);
          break;
        case "ack":
          result = await this.ack(fields(input, ["seq"]).seq, caller, checkAccess, room);
          break;
        case "session-ack":
        case "session-reset":
          result = await this.sessionControl(operation === "session-ack" ? "ack" : "reset", input,
            room, caller, authenticatedAt, checkAccess);
          break;
      }
      return { status: 200, result };
    } catch (error) {
      return failure(error, "room");
    }
  }

  async publish({ records, withdraw = [] }, manifest, room, caller, checkAccess) {
    require(Array.isArray(records) && records.length <= MAX_PREKEYS, 400, "invalid_prekey_batch");
    require(Array.isArray(withdraw) && withdraw.length <= MAX_PREKEYS, 400, "invalid_prekey_batch");
    require(!room.strict || withdraw.length === 0, 400, "one_time_prekey_required");
    for (const id of withdraw) decodeInput(id, 32);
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
      const fallback = Number(prekey.kind === "fallback");
      require(!room.strict || !fallback, 400, "one_time_prekey_required");
      verified.push({ record, id: encode(prekey.keyId), validFrom, expires: prekey.expiresAt, fallback });
    }
    return this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      checkAccess(now);
      const saved = first(this.sql, "SELECT manifest FROM room WHERE singleton = 1");
      require(!saved || saved.manifest === manifest, 409, "manifest_conflict");
      if (!saved) this.sql.exec("INSERT INTO room VALUES (1, ?)", manifest);
      return this.#prekeys.publish(caller, verified, withdraw, room.fallbackDays, now, now - MAX_MESSAGE_AGE);
    });
  }

  #activeSession(caller, recipient) {
    return first(this.sql, "SELECT * FROM sessions WHERE sender = ? AND recipient = ?", caller, recipient);
  }

  #usableSession(session, ts, exp = ts) {
    return session && !session.retired && ts >= session.opened && ts - session.opened < MAX_MESSAGE_AGE &&
      (session.ack_iat !== null || exp - session.prekey_expiry <= MAX_MESSAGE_AGE);
  }

  #validAck(session, ts, now) {
    return session?.ack_exp > Math.max(ts, now) && session.ack_iat <= Math.min(ts, now) + CLOCK_SKEW && session.ack;
  }

  #hasNextIndex(caller, recipient, next = MAX_SESSION_MESSAGES - 1) {
    return !first(this.sql, "SELECT 1 FROM session_indices WHERE sender = ? AND recipient = ? AND n IN (?, ?) LIMIT 1",
      caller, recipient, next, MAX_SESSION_MESSAGES - 1);
  }

  async claim(input, room, caller, ts, { recipients, check }, checkAccess) {
    const persistent = Object.hasOwn(input ?? {}, "sessions");
    const hasExpiry = persistent && Object.hasOwn(input, "exp");
    const hasReconcile = persistent && Object.hasOwn(input, "reconcile");
    const epochField = room.membership ? ["epoch"] : [];
    const { id, sessions, exp, reconcile } = fields(input, persistent
      ? ["id", "sessions", ...epochField, ...(hasExpiry ? ["exp"] : []), ...(hasReconcile ? ["reconcile"] : [])] : ["id", ...epochField]);
    decodeInput(id, 16);
    const offered = new Map();
    if (persistent) {
      require(Array.isArray(sessions) && sessions.length <= MAX_SESSION_OFFERS && (!hasReconcile || reconcile === true),
        400, "invalid_sessions");
      const members = new Set((room.membership?.members ?? room.peers.map((_, i) => i)).map((i) => encode(room.peers[i].instanceId)));
      members.delete(encode(room.peers[caller].instanceId));
      for (const entry of sessions) {
        const hasAck = Object.hasOwn(entry ?? {}, "acknowledged");
        const { instance, session_id: sessionId, next, acknowledged } = fields(entry,
          ["instance", "session_id", "next", ...(hasAck ? ["acknowledged"] : [])]);
        decodeInput(instance, 16);
        decodeInput(sessionId, 32);
        const binding = `${instance}:${sessionId}`;
        const validNext = next === null ? reconcile : Number.isSafeInteger(next) && next >= 0 && next <= MAX_SESSION_MESSAGES;
        require(members.has(instance) && !offered.has(binding) && validNext && (!hasAck || acknowledged === true),
          400, "invalid_sessions");
        offered.set(binding, { next, acknowledged });
      }
    }
    const refill = [];
    const result = this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      checkAccess(now);
      check(now);
      require(!hasExpiry || Number.isSafeInteger(exp) && exp > now && exp - now <= MAX_MESSAGE_AGE + CLOCK_SKEW,
        400, "invalid_message_expiry");
      const openings = { room_size: roomSize(room) };
      const live = {};
      const unavailable = {};
      const claims = [];
      let planExpiry = now + 2 * CLOCK_SKEW;
      const records = recipients.map((recipient) => {
        const instance = encode(room.peers[recipient].instanceId);
        const active = persistent && this.#activeSession(caller, recipient);
        if (reconcile && active && !active.retired) live[instance] = active.session_id;
        const claimed = this.#prekeys.claimed(caller, id, recipient);
        if (claimed) {
          require(claimed.record !== "" && claimed.expires > Math.max(now, ts), 409, "expired_claim");
          if (persistent) {
            openings[recipient] = { key: claimed.key_id, prior: active?.session_id ?? null };
            planExpiry = Math.max(planExpiry, claimed.expires);
          }
          return { instance, record: claimed.record };
        }
        const proposal = active && offered.get(`${instance}:${active.session_id}`);
        const ack = this.#validAck(active, ts, now);
        const usable = this.#usableSession(active, ts, exp);
        const cannotContinue = proposal?.next === MAX_SESSION_MESSAGES || proposal?.next === null;
        const needsAck = usable && proposal && !proposal.acknowledged && !ack && exp - active.prekey_expiry > MAX_MESSAGE_AGE;
        const reusable = usable && proposal && !cannotContinue && !needsAck && this.#hasNextIndex(caller, recipient, proposal.next);
        // A concurrent send may have advanced the caller's saved index since it made the offer.
        const canReconcile = usable && !cannotContinue && !needsAck && !reusable && this.#hasNextIndex(caller, recipient);
        if (reconcile && canReconcile) {
          unavailable[instance] = active.session_id;
          return { instance, pending: true };
        }
        const rotate = reusable && active.ack_iat !== null && ts - active.opened >= SESSION_REKEY_AGE;
        const key = (!reusable || rotate) && this.#prekeys.available(recipient, now, ts, room.strict);
        if (key) {
          claims.push([recipient, key]);
          if (persistent) {
            openings[recipient] = { key: key.key_id, prior: active?.session_id ?? null };
            planExpiry = Math.max(planExpiry, key.expires);
          }
          return { instance, record: key.record };
        }
        if (reusable) {
          return { instance, session_id: active.session_id, ...(ack ? { ack: json(ack) } : {}) };
        }
        require(persistent, 409, "pending");
        if (usable && cannotContinue) openings[recipient] = { unusable: active.session_id };
        else if (needsAck) openings[recipient] = { needsAck: active.session_id };
        else require(!canReconcile, 409, "session_changed");
        return { instance, pending: true };
      });
      if (Object.keys(unavailable).length) return { active: live, unavailable };
      require(records.some(({ pending }) => !pending), 409, "pending");
      for (const [recipient, key] of claims) {
        if (this.#prekeys.recordClaim(caller, id, recipient, key, now)) refill.push(recipient);
      }
      let response;
      if (persistent) {
        this.sql.exec("INSERT INTO send_plans VALUES (?,?,?,?) ON CONFLICT (sender,message_id) DO UPDATE SET " +
          "expires = excluded.expires, openings = excluded.openings", caller, id, planExpiry, JSON.stringify(openings));
        response = { records, ...(reconcile ? { active: live } : {}) };
      } else {
        response = roomSize(room) === 2 ? { record: records[0].record } : { records };
      }
      if (refill.length) this.#queueNotices(room, refill);
      return response;
    });
    if (refill.length) await this.#scheduleAndWake();
    return result;
  }

  async sessionControl(kind, input, room, caller, authenticatedAt, checkAccess) {
    const currentRecipients = !room.membership && await this.#recipientAccess(room, caller, authenticatedAt);
    const now = nowSeconds();
    require(verifyControl(kind, input, room.keys[caller], now), 400, "invalid_session_control");
    const sender = room.peers.findIndex(({ instanceId }) => encode(instanceId) === input.sender);
    require(input.room === room.id && input.recipient === encode(room.peers[caller].instanceId) &&
      sender >= 0 && sender !== caller, 403, "invalid_session_parties");
    if (room.membership) {
      checkAccess(nowSeconds());
      // A prior-epoch delivery can be acknowledged after its relay session is gone.
      if (this.#activeSession(sender, caller)?.session_id !== input.session_id) return { ok: true };
    }
    const { recipients, check } = currentRecipients || await this.#recipientAccess(room, caller, authenticatedAt);
    require(recipients.includes(sender), 403, "invalid_session_parties");
    const wake = this.ctx.storage.transactionSync(() => {
      const committedAt = nowSeconds();
      checkAccess(committedAt);
      check(committedAt);
      require(input.exp > committedAt, 400, "invalid_session_control");
      const active = this.#activeSession(sender, caller);
      if (!active || active.retired || active.session_id !== input.session_id) return false;
      require(input.iat >= active.opened - CLOCK_SKEW, 400, "invalid_session_control");
      if (kind === "ack") {
        if (active.ack_iat !== null && input.iat <= active.ack_iat) return false;
        this.sql.exec("UPDATE sessions SET ack_iat = ?, ack_exp = ?, ack = ? WHERE sender = ? AND recipient = ?",
          input.iat, input.exp, JSON.stringify(input), sender, caller);
      } else {
        const last = first(this.sql, "SELECT accepted FROM reset_rates WHERE sender = ? AND recipient = ?", sender, caller);
        require(!last || committedAt - last.accepted >= 60, 429, "reset_rate_limited");
        this.sql.exec("INSERT INTO reset_rates VALUES (?,?,?) ON CONFLICT (sender,recipient) DO UPDATE SET accepted = excluded.accepted",
          sender, caller, committedAt);
        this.sql.exec("UPDATE sessions SET retired = 1, ack = NULL WHERE sender = ? AND recipient = ?", sender, caller);
      }
      this.#queueNotices(room, [sender]);
      return true;
    });
    if (wake) await this.#scheduleAndWake();
    return { ok: true };
  }

  async #scheduleAndWake() {
    // Schedule in the same turn as the SQLite writes, before the first await.
    await this.#scheduleAlarm();
    if (this.#inbox.hasListeners()) {
      await this.ctx.storage.sync();
      await this.#dispatchWakes(true);
    }
  }

  #message(caller, id, digest, now) {
    const saved = first(this.sql, "SELECT seq,digest,expires,recipients FROM messages LEFT JOIN send_results USING (seq) " +
      "WHERE sender = ? AND msg_id = ?", caller, id);
    if (!saved) return;
    require(saved.expires > now, 409, "expired_message");
    require(saved.digest === digest, 409, "message_conflict");
    return saved;
  }

  receipt(caller, id, digest, now) {
    const saved = this.#message(caller, id, digest, now);
    if (!saved) return;
    return { seq: saved.seq, msg_id: id, ...(saved.recipients === null ? {} : { recipients: json(saved.recipients) }) };
  }

  #deliveryStatus(caller, id, digest, now, room) {
    const saved = this.#message(caller, id, digest, now);
    require(saved, 404, "unknown_message");
    const recipients = this.sql.exec("SELECT recipient,delivered,acked FROM deliveries WHERE seq = ? ORDER BY recipient", saved.seq)
      .toArray().map(({ recipient, delivered, acked }) => ({
        instance_id: encode(room.peers[recipient].instanceId),
        status: acked ? "acknowledged" : delivered ? "pulled" : "queued",
      }));
    return { seq: saved.seq, msg_id: id, expires_at: saved.expires, recipients };
  }

  #requireMessageCapacity(sender, recipients, wireBytes) {
    const usage = (where = "", ...bindings) => first(this.sql,
      `SELECT COUNT(*) AS messages,COALESCE(SUM(octet_length(wire)),0) AS bytes FROM messages${where}`,
      ...bindings,
    );
    const room = usage();
    require(room.messages < ROOM_MESSAGE_LIMIT && room.bytes + wireBytes <= ROOM_WIRE_BYTES,
      507, "relay_storage_quota");
    const caller = usage(" WHERE sender = ?", sender);
    require(caller.messages < SENDER_MESSAGE_LIMIT && caller.bytes + wireBytes <= SENDER_WIRE_BYTES,
      507, "relay_storage_quota");
    const list = [...recipients];
    const saved = new Map(deliveryUsage(this.sql, list).map((row) => [row.recipient, row]));
    for (const recipient of list) {
      const current = saved.get(recipient);
      require((current?.messages ?? 0) < RECIPIENT_MESSAGE_LIMIT &&
        (current?.bytes ?? 0) + wireBytes <= RECIPIENT_WIRE_BYTES, 507, "relay_storage_quota");
    }
  }

  async send(wire, room, caller, now, hosted, checkAccess, size) {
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
    const previous = this.receipt(caller, id, digest, receivedAt);
    if (previous) return previous;
    this.#checkSender(room, caller);
    if (room.membership) require(epoch === roomEpoch(room), 409, "membership_changed");

    const group = roomSize(room) > 2;
    const { recipients, check } = await this.#recipientAccess(room, caller, now);
    const from = room.peers[caller];
    require(epoch === roomEpoch(room) && ts <= now + CLOCK_SKEW && exp > now && exp > ts && exp - ts <= MAX_MESSAGE_AGE,
      400, "invalid_envelope_time_or_setup");
    require(encode(wireRoom) === room.id && encode(senderAgent) === encode(from.agentId) &&
      encode(senderInstance) === encode(from.instanceId), 403, "invalid_envelope_parties");
    const indices = new Map(recipients.map((index) => [encode(room.peers[index].instanceId), index]));
    const addressed = new Map(envelopes.map((envelope) => [indices.get(encode(envelope.recipientInstance)), envelope]));
    require(!addressed.has(undefined), group ? 409 : 403, group ? "recipients_changed" : "invalid_envelope_parties");
    require(verify("asm/v1/envelope", envelopeSignatureInput(headerBytes, ciphertext), signature, room.keys[caller]),
      400, "invalid_envelope_signature");
    if (hosted) await verified(() => deliveryRoom(hosted.directory, room, wire, now), 400, "invalid_envelope_certificates");
    for (const [recipient, envelope] of addressed) {
      const to = room.peers[recipient];
      if (!hosted) {
        const credentials = await Promise.all([from, to].map(
          (peer) => room.trust.verify(peer.chain, peer.agentId, peer.instanceId, now),
        ));
        require(credentials.every(({ validFrom, expiresAt }) => ts >= validFrom && ts < expiresAt &&
          (!envelope.hasSetup || envelope.openedAt >= validFrom)) && (!envelope.hasSetup ||
          encode(envelope.senderCertHash) === encode(credentials[0].certHash) &&
          encode(envelope.recipientCertHash) === encode(credentials[1].certHash)), 400, "invalid_envelope_certificates");
      }
      if (envelope.hasSetup) {
        const derived = await sessionId({ sender: from, recipient: to }, envelope.senderCertHash,
          envelope.recipientCertHash, envelope.prekeyId, envelope.kemCiphertext, envelope.openedAt);
        require(encode(derived) === encode(envelope.sessionId), 400, "invalid_session_id");
      }
    }
    let isNew = false;
    const receipt = this.ctx.storage.transactionSync(() => {
      const acceptedAt = nowSeconds();
      checkAccess(acceptedAt);
      const replay = this.receipt(caller, id, digest, acceptedAt);
      if (replay) return replay;
      check(acceptedAt);
      // Only advertise a stale wire after ruling out both prior and later commits of it.
      require(ts >= acceptedAt - CLOCK_SKEW, 400, "stale_envelope_timestamp");
      require(ts <= acceptedAt + CLOCK_SKEW, 400, "invalid_envelope_time_or_setup");
      require(exp > acceptedAt, 409, "expired_message");
      const plan = first(this.sql, "SELECT openings FROM send_plans WHERE sender = ? AND message_id = ? AND expires > ?",
        caller, id, acceptedAt);
      const openings = plan && json(plan.openings);
      if (openings) {
        // Plans without a saved size predate directory enrollments.
        let plannedSize = openings.room_size;
        if (plannedSize === undefined) {
          const originalSize = hosted ? readRoomManifest(hosted.directory.manifest).data.members.length : room.peers.length;
          plannedSize = room.membership?.members.filter((index) => index < originalSize).length ?? originalSize;
        }
        require(plannedSize === roomSize(room), 409, "recipients_changed");
      } else {
        require(addressed.size === recipients.length, group ? 409 : 403, group ? "recipients_changed" : "invalid_envelope_parties");
      }
      this.#requireMessageCapacity(caller, addressed.keys(), wireBytes.length);
      const results = [];
      for (const recipient of recipients) {
        const envelope = addressed.get(recipient);
        const key = this.#prekeys.claimed(caller, id, recipient);
        const active = this.#activeSession(caller, recipient);
        const instance = encode(room.peers[recipient].instanceId);
        if (!envelope) {
          const opening = openings?.[recipient];
          const usable = this.#usableSession(active, Math.max(ts, active?.opened ?? ts), exp) &&
            opening?.unusable !== active.session_id &&
            !(opening?.needsAck === active.session_id && exp - active.prekey_expiry > MAX_MESSAGE_AGE &&
              !this.#validAck(active, ts, acceptedAt)) && this.#hasNextIndex(caller, recipient);
          const validClaim = key?.record && key.valid_from <= Math.min(ts, acceptedAt) &&
            key.expires > Math.max(ts, acceptedAt);
          require(!usable && !validClaim &&
            !this.#prekeys.available(recipient, acceptedAt, ts, room.strict), 409, "recipients_changed");
          results.push({ instance, status: "skipped", reason: "no_prekey" });
          continue;
        }
        this.#appendSession(caller, recipient, envelope, active, key, openings, acceptedAt);
        results.push({ instance, status: "queued" });
      }
      const { seq } = this.sql.exec(
        "INSERT INTO messages (sender,msg_id,digest,expires,wire,epoch) VALUES (?,?,?,?,?,?) RETURNING seq",
        caller, id, digest, exp, wire, epoch,
      ).one();
      if (size !== undefined) this.#files.commit(caller, id, size, seq, exp, acceptedAt);
      for (const recipient of addressed.keys()) this.sql.exec("INSERT INTO deliveries (seq,recipient) VALUES (?,?)", seq, recipient);
      if (plan) {
        this.sql.exec("INSERT INTO send_results VALUES (?,?)", seq, JSON.stringify(results));
        this.sql.exec("DELETE FROM send_plans WHERE sender = ? AND message_id = ?", caller, id);
      }
      this.#queueNotices(room, addressed.keys(), seq);
      isNew = true;
      return { seq, msg_id: id, ...(plan ? { recipients: results } : {}) };
    });
    if (isNew) await this.#scheduleAndWake();
    return receipt;
  }

  #appendSession(caller, recipient, envelope, active, key, openings, acceptedAt) {
    const { n, ts, exp, hasSetup, openedAt } = envelope;
    const session = encode(envelope.sessionId);
    const opening = openings?.[recipient];
    if (!openings) {
      require(n === 0 && hasSetup && openedAt === ts && active?.session_id !== session, 409, "session_changed");
    }
    if (openings && active?.session_id === session) {
      require(!opening && this.#usableSession(active, ts, exp) &&
        (hasSetup ? openedAt === active.opened : active.ack_iat !== null) &&
        (!hasSetup || exp - active.prekey_expiry <= MAX_MESSAGE_AGE), 409, "session_changed");
    } else {
      require(!openings || opening && opening.key === key?.key_id && opening.prior === (active?.session_id ?? null),
        409, "session_changed");
      require(hasSetup && n === 0 && openedAt === ts &&
        key?.key_id === encode(envelope.prekeyId) && openedAt >= key.valid_from &&
        openedAt < key.expires && exp - key.expires <= MAX_MESSAGE_AGE, 409, "invalid_claim");
      require(key.record && key.expires > acceptedAt, 409, "expired_claim");
      this.sql.exec("DELETE FROM sessions WHERE sender = ? AND recipient = ?", caller, recipient);
      this.sql.exec("INSERT INTO sessions (sender,recipient,session_id,opened,prekey_expiry) VALUES (?,?,?,?,?)",
        caller, recipient, session, openedAt, key.expires);
    }
    require(!first(this.sql, "SELECT 1 FROM session_indices WHERE sender = ? AND recipient = ? AND n = ?", caller, recipient, n),
      409, "session_changed");
    this.sql.exec("INSERT INTO session_indices VALUES (?,?,?)", caller, recipient, n);
  }

  pull(after, caller, checkAccess, since = 1, files = false) {
    require(Number.isSafeInteger(after) && after >= 0, 400, "invalid_cursor");
    return this.ctx.storage.transactionSync(() => {
      const now = nowSeconds();
      checkAccess(now);
      const next = first(this.sql,
        "SELECT seq,wire,expires FROM deliveries JOIN messages USING (seq) " +
          "WHERE recipient = ? AND seq > ? AND acked = 0 AND epoch >= ? ORDER BY seq LIMIT 1",
        caller, after, since,
      );
      if (!next) return {};
      const expired = next.wire === null || next.expires <= now;
      if (!expired && !files) require(!first(this.sql, "SELECT 1 FROM uploads WHERE seq=?", next.seq), 409, "attachment_upgrade_required");
      this.sql.exec("UPDATE deliveries SET delivered = 1 WHERE seq = ? AND recipient = ?", next.seq, caller);
      if (expired) this.sql.exec("UPDATE messages SET wire = NULL WHERE seq = ?", next.seq);
      return expired ? { seq: next.seq, expired: true } : { seq: next.seq, wire: next.wire };
    });
  }

  async ack(seq, caller, checkAccess, room) {
    require(Number.isSafeInteger(seq) && seq > 0, 400, "invalid_cursor");
    this.ctx.storage.transactionSync(() => {
      checkAccess(nowSeconds());
      const delivery = first(this.sql, "SELECT delivered FROM deliveries JOIN messages USING (seq) WHERE seq = ? AND recipient = ? AND epoch >= ?",
        seq, caller, memberSince(room, caller));
      require(delivery?.delivered === 1, 404, "unknown_delivery");
      this.sql.exec("UPDATE deliveries SET acked = 1 WHERE seq = ? AND recipient = ?", seq, caller);
      this.#clearAckedWires(room, seq);
    });
    await this.#scheduleAlarm();
    return { ok: true };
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
      require(env.DARKBAND_ATTACHMENT_BYTES == null || validFileLimit(env.DARKBAND_ATTACHMENT_BYTES), 503, "invalid_attachment_limit");
      require(pin || (loopback && env.DARKBAND_MASTER_SHA256 === undefined), 503, "unconfigured_relay");
      require(loopback || url.protocol === "https:", 403, "https_required");
      if (typeof DARKBAND_STANDALONE_RELAY !== "undefined" && DARKBAND_STANDALONE_RELAY) {
        require(isHttpsRelayOrigin(env.DARKBAND_RELAY_ORIGIN), 503, "unconfigured_relay");
        require(env.DARKBAND_MONITOR_TOKEN == null || hexSecret(env.DARKBAND_MONITOR_TOKEN), 503, "unconfigured_relay");
        require(url.origin === env.DARKBAND_RELAY_ORIGIN, 403, "invalid_origin");
      }
      if (request.method === "GET" && path === "/health") {
        return Response.json({ ok: true, version, compatibility, workerVersionId: env.DARKBAND_WORKER_VERSION?.id },
          { headers: { ...headers, "X-Darkband-Event-Revocation": "1", "X-Darkband-Persistent-Identities": "1" } });
      }
      if (pin && request.method === "GET" && Object.hasOwn(webAssets, path)) {
        const { body, type, digest } = webAssets[path];
        return new Response(path === "/web/" ? body.replace("DARKBAND_PUBLIC_MASTER_PIN", pin).replace('<code id="app-version">dev</code>', `<code id="app-version">${version}</code>`) : body, {
          headers: {
            ...headers,
            "content-type": `${type}; charset=utf-8`,
            ...(digest ? { "content-digest": digest } : {}),
            "content-security-policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'; worker-src 'none'",
            "cross-origin-opener-policy": "same-origin",
            "cross-origin-resource-policy": "same-origin",
            "permissions-policy": "publickey-credentials-create=(self), publickey-credentials-get=(self)",
            "referrer-policy": "no-referrer",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
          },
        });
      }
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
      const directoryUpload = hosted?.[1] === "publish" || hosted?.[1] === "claim-rotation";
      const envelope = await readRequest(request, directoryUpload ? MAX_DIRECTORY_POST_BYTES : MAX_POST_BYTES);
      const stub = env.ROOMS.getByName(pin ? `hosted:${pin}` : route[1]);
      const { status, result } = hosted
        ? await stub.directoryRequest(hosted[1], url.origin, envelope, edgeSource(request))
        : await stub.request(path, url.origin, envelope, { source: edgeSource(request) });
      return Response.json(result, { status, headers });
    } catch (error) {
      const { status, result } = failure(error, "worker");
      return Response.json(result, { status, headers });
    }
  },
};
