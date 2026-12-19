import { certificateMetadata } from "../src/crypto/identity.ts";
import { decode, encode } from "../src/local.ts";
import { bearerToken, webhookURL } from "../src/webhook.ts";
import { HttpError, require } from "./http.mjs";
import { first } from "./sql.mjs";

const test = "webhook.test";
const update = "inbox.updated";
const maxAttempts = 6;
// A space cannot occur in a base64url signing key. Older Workers also
// reject this tagged value on rollback instead of signing with the token.
const bearerPrefix = "Bearer ";

export class Webhooks {
  #sql;

  constructor(sql) {
    this.#sql = sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS webhooks (
        recipient INTEGER PRIMARY KEY, url TEXT NOT NULL, secret TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 0, test TEXT NOT NULL DEFAULT 'none', delivery TEXT NOT NULL DEFAULT 'none'
      );
      CREATE TABLE IF NOT EXISTS webhook_tests (recipient INTEGER PRIMARY KEY, last INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS webhook_jobs (
        recipient INTEGER NOT NULL, event TEXT NOT NULL, id TEXT NOT NULL, due INTEGER NOT NULL,
        attempts INTEGER NOT NULL DEFAULT 0, again INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (recipient,event)
      );
    `);
  }

  remove(recipient) {
    this.#sql.exec("DELETE FROM webhook_jobs WHERE recipient = ?", recipient);
    this.#sql.exec("DELETE FROM webhook_tests WHERE recipient = ?", recipient);
    this.#sql.exec("DELETE FROM webhooks WHERE recipient = ?", recipient);
  }

  revoke(room) {
    const { deniedInstanceIds, revokedSerials } = room.trust.revocations;
    for (const { recipient } of this.#sql.exec("SELECT recipient FROM webhooks").toArray()) {
      const peer = room.peers[recipient];
      if (!peer || deniedInstanceIds.some(id => encode(id) === encode(peer.instanceId)) ||
        revokedSerials.some(item => encode(item.serial) === encode(certificateMetadata(peer.chain.instance).serial))) {
        this.remove(recipient);
      }
    }
  }

  manage(recipient, { action, url, secret }, relay) {
    const sql = this.#sql;
    const status = () => first(sql, `SELECT url,active,test,delivery,instr(secret,?) = 1 AS bearer
      FROM webhooks WHERE recipient = ?`, bearerPrefix, recipient);
    const saved = status();
    if (action === "add" || action === "add-bearer") {
      require(!saved, 409, "webhook_exists");
      let endpoint;
      try {
        endpoint = webhookURL(url, relay).href;
        if (action === "add-bearer") secret = bearerPrefix + bearerToken(secret);
        else decode(secret, 32);
      } catch { throw new HttpError(400, "invalid_webhook"); }
      sql.exec("INSERT INTO webhooks(recipient,url,secret) VALUES (?,?,?)", recipient, endpoint, secret);
    } else if (action === "remove") {
      this.remove(recipient);
    } else if (action === "test") {
      require(saved, 404, "missing_webhook");
      const last = first(sql, "SELECT last FROM webhook_tests WHERE recipient = ?", recipient);
      require(!last || Date.now() >= last.last + 30000, 429, "webhook_test_limited");
      sql.exec("INSERT OR REPLACE INTO webhook_tests VALUES (?,?)", recipient, Date.now());
      sql.exec("UPDATE webhooks SET test = 'queued' WHERE recipient = ?", recipient);
      sql.exec("INSERT OR REPLACE INTO webhook_jobs(recipient,event,id,due) VALUES (?,?,?,?)",
        recipient, test, crypto.randomUUID(), Date.now());
    } else require(action === "list", 400, "invalid_request");
    const row = action === "list" ? saved : status();
    return row ? { configured: true, origin: new URL(row.url).origin, active: Boolean(row.active),
      test: row.test, delivery: row.delivery, ...(row.bearer && { auth: "bearer" }) } : { configured: false };
  }

  queue(recipient) {
    const row = first(this.#sql, "UPDATE webhooks SET delivery = 'queued' WHERE recipient = ? AND active = 1 RETURNING recipient", recipient);
    if (!row) return;
    // One pending wake per instance. Arrivals during an attempt need another wake even if it succeeds.
    this.#sql.exec(`INSERT INTO webhook_jobs(recipient,event,id,due) VALUES (?,?,?,?)
      ON CONFLICT(recipient,event) DO UPDATE SET again = 1 WHERE attempts > 0`,
      recipient, update, crypto.randomUUID(), Date.now() + 1000);
  }

  nextDeadline() {
    return first(this.#sql, "SELECT MIN(due) AS due FROM webhook_jobs").due ?? Infinity;
  }

  async dispatch(room, current) {
    const jobs = this.#sql.exec(`SELECT recipient,event,id,attempts,url,secret FROM webhook_jobs JOIN webhooks USING(recipient)
      WHERE due <= ? ORDER BY due LIMIT 5`, Date.now()).toArray();
    await Promise.all(jobs.map(job => this.#deliver(job, room, current)));
  }

  async #deliver({ recipient, event, id, attempts: previous, url, secret }, room, current) {
    const sql = this.#sql;
    const isTest = event === test;
    const attempt = previous + 1;
    const peer = room?.peers[recipient];
    const timestamp = Math.floor(Date.now() / 1000);
    let success = false;
    try {
      if (!peer || timestamp >= room.cutoff) throw new Error();
      const member = await room.trust.verify(peer.chain, peer.agentId, peer.instanceId, timestamp);
      const body = JSON.stringify({ event, event_id: id, timestamp });
      const headers = { "Content-Type": "application/json" };
      const bearer = secret.startsWith(bearerPrefix);
      if (bearer) {
        headers.Authorization = secret;
      } else {
        const key = await crypto.subtle.importKey("raw", decode(secret, 32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
        const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
        headers["X-Darkband-Signature"] = "v1=" + encode(new Uint8Array(mac));
      }
      // Recheck after asynchronous verification and signing, immediately before starting the POST.
      if (!current()) return;
      if (Date.now() >= Math.min(room.cutoff, member.expiresAt) * 1000) throw new Error();
      if (!first(sql, "UPDATE webhook_jobs SET attempts = ? WHERE recipient = ? AND event = ? AND id = ? RETURNING id",
        attempt, recipient, event, id)) return;
      const response = await fetch(url, {
        method: "POST", redirect: "manual", signal: AbortSignal.timeout(5000),
        headers, body,
      });
      success = response.ok && (!isTest || bearer || response.headers.get("X-Darkband-Accept") === "v1");
      response.body?.cancel().catch(() => {});
    } catch {
      // Never log the endpoint, request or response. Inboxes recover independently.
    }
    const row = first(sql, "SELECT again FROM webhook_jobs WHERE recipient = ? AND event = ? AND id = ?", recipient, event, id);
    if (!row) return;
    if (!isTest && !success && attempt < maxAttempts) {
      sql.exec("UPDATE webhook_jobs SET attempts = ?, due = ? WHERE recipient = ? AND event = ?",
        attempt, Date.now() + 1000 * 2 ** previous, recipient, event);
      return;
    }
    sql.exec("DELETE FROM webhook_jobs WHERE recipient = ? AND event = ?", recipient, event);
    const status = success ? "delivered" : "failed";
    if (isTest) {
      sql.exec("UPDATE webhooks SET test = ?, active = MAX(active,?) WHERE recipient = ?", status, Number(success), recipient);
    } else if (row.again) this.queue(recipient);
    else sql.exec("UPDATE webhooks SET delivery = ? WHERE recipient = ?", status, recipient);
  }
}
