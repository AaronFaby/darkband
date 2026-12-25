import { CLOCK_SKEW } from "../src/crypto/identity.ts";
import { MAX_RECIPIENTS } from "../src/crypto/pairwise-wire.ts";
import { require } from "./http.mjs";
import { first } from "./sql.mjs";

export const MAX_PREKEYS = 100;
export const MAX_OUTSTANDING_CLAIMS = 10;
// Reserve one outstanding quota for every directed pair in the largest supported room.
export const MAX_ROOM_FALLBACK_CLAIMS = MAX_OUTSTANDING_CLAIMS * MAX_RECIPIENTS * (MAX_RECIPIENTS + 1);
const REFILL_PREKEYS = 20;
const prekeys = `CREATE TABLE IF NOT EXISTS prekeys (
  owner INTEGER NOT NULL, key_id TEXT NOT NULL, record TEXT NOT NULL,
  valid_from INTEGER NOT NULL, expires INTEGER NOT NULL, claimant INTEGER, message_id TEXT,
  fallback INTEGER NOT NULL DEFAULT 0, withdrawn INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (owner, key_id)
);`;

export class PrekeyPool {
  #sql;

  constructor(storage) {
    this.#sql = storage.sql;
    this.#sql.exec(`${prekeys}
      CREATE TABLE IF NOT EXISTS claim_rates (
        sender INTEGER NOT NULL, recipient INTEGER NOT NULL, window INTEGER NOT NULL, count INTEGER NOT NULL,
        PRIMARY KEY (sender, recipient)
      );
      CREATE TABLE IF NOT EXISTS fallback_claims (
        sender INTEGER NOT NULL, message_id TEXT NOT NULL, owner INTEGER NOT NULL,
        key_id TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (sender, message_id, owner),
        FOREIGN KEY (owner, key_id) REFERENCES prekeys(owner, key_id) ON DELETE CASCADE
      );
      CREATE TABLE IF NOT EXISTS prekey_refill_notices (owner INTEGER PRIMARY KEY);
      CREATE INDEX IF NOT EXISTS fallback_claim_key ON fallback_claims (owner,key_id);
      CREATE INDEX IF NOT EXISTS fallback_claim_sender_owner ON fallback_claims (sender,owner,expires);
      CREATE INDEX IF NOT EXISTS fallback_claim_expiry ON fallback_claims (expires);
      CREATE INDEX IF NOT EXISTS prekey_expiry ON prekeys (expires) WHERE record <> '';
      CREATE INDEX IF NOT EXISTS prekey_claim_expiry ON prekeys (expires) WHERE claimant IS NOT NULL;
      CREATE UNIQUE INDEX IF NOT EXISTS prekey_claim ON prekeys (claimant, message_id, owner) WHERE claimant IS NOT NULL;
    `);
    if (!this.#sql.exec("PRAGMA table_info(prekeys)").toArray().some(({ name }) => name === "fallback")) {
      storage.transactionSync(() => {
        this.#sql.exec("ALTER TABLE prekeys ADD COLUMN fallback INTEGER NOT NULL DEFAULT 0");
        this.#sql.exec("ALTER TABLE prekeys ADD COLUMN withdrawn INTEGER NOT NULL DEFAULT 0");
      });
    }
  }

  static migrateV1(sql) {
    sql.exec(`ALTER TABLE prekeys RENAME TO prekeys_v1;
      ${prekeys}
      INSERT INTO prekeys (owner,key_id,record,valid_from,expires,claimant,message_id)
        SELECT owner,key_id,record,valid_from,expires,claimant,message_id FROM prekeys_v1;
      DROP TABLE prekeys_v1;
    `);
  }

  publish(caller, batch, withdraw, fallbackDays, now, claimCutoff) {
    for (const id of withdraw) {
      const retired = first(this.#sql, "UPDATE prekeys SET withdrawn = 1 WHERE owner = ? AND key_id = ? " +
        "AND fallback = 1 RETURNING key_id", caller, id);
      require(retired, 409, "prekey_conflict");
    }
    for (const { record, id, validFrom, expires, fallback } of batch) {
      const existing = first(this.#sql, "SELECT record,valid_from,expires,fallback FROM prekeys WHERE owner = ? AND key_id = ?",
        caller, id);
      if (existing) {
        const same = existing.fallback === fallback && (existing.record === record ||
          (existing.record === "" && existing.valid_from === validFrom && existing.expires === expires));
        require(same, 409, "prekey_conflict");
        require(expires > claimCutoff, 400, "expired_prekey");
      } else {
        require(expires > now, 400, "expired_prekey");
        this.#sql.exec("INSERT INTO prekeys (owner,key_id,record,valid_from,expires,fallback) VALUES (?,?,?,?,?,?)",
          caller, id, record, validFrom, expires, fallback);
      }
    }
    const active = "FROM prekeys WHERE owner = ? AND claimant IS NULL AND withdrawn = 0 AND expires > ? AND record <> ''";
    const pool = first(this.#sql, `SELECT COUNT(CASE WHEN fallback = 0 THEN 1 END) AS total,
      COUNT(CASE WHEN fallback = 0 AND valid_from <= ? THEN 1 END) AS available,
      COUNT(CASE WHEN fallback = 1 THEN 1 END) AS fallbacks ${active}`, now, caller, now);
    require(pool.total <= MAX_PREKEYS, 409, "prekey_pool_full");
    if (pool.fallbacks > fallbackDays) {
      require(pool.fallbacks === fallbackDays + 1, 409, "fallback_pool_full");
      // A recipient's clock may reach rollover before the relay's clock.
      const [ending, ...later] = this.#sql.exec(`SELECT valid_from,expires ${active}
        AND fallback = 1 ORDER BY expires,key_id`, caller, now).toArray();
      require(ending.expires <= now + CLOCK_SKEW && later.every(({ valid_from }) => valid_from >= ending.expires),
        409, "fallback_pool_full");
    }
    if (pool.available >= REFILL_PREKEYS) {
      this.#sql.exec("DELETE FROM prekey_refill_notices WHERE owner = ?", caller);
    }
    return { ok: true, available: pool.available };
  }

  claimed(caller, id, recipient) {
    return first(this.#sql, "SELECT key_id,record,valid_from,expires FROM prekeys WHERE claimant = ? AND message_id = ? AND owner = ?",
      caller, id, recipient) ?? first(this.#sql, `SELECT prekeys.key_id,record,valid_from,prekeys.expires FROM fallback_claims
      JOIN prekeys USING (owner,key_id) WHERE sender = ? AND fallback_claims.message_id = ? AND owner = ?`,
      caller, id, recipient);
  }

  available(recipient, now, ts, strict) {
    return first(this.#sql,
      `SELECT key_id,record,expires,fallback FROM prekeys WHERE owner = ? AND claimant IS NULL
        AND valid_from <= ? AND expires > ? AND withdrawn = 0 AND record <> '' AND fallback <= ?
        ORDER BY fallback,expires,key_id LIMIT 1`,
      recipient, Math.min(now, ts), Math.max(now, ts), strict ? 0 : 1,
    );
  }

  recordClaim(caller, id, recipient, key, now) {
    require(!first(this.#sql, "SELECT 1 FROM messages WHERE sender = ? AND msg_id = ?", caller, id),
      409, "message_conflict");
    const window = Math.floor(now / 600);
    const { count } = this.#sql.exec(
      "INSERT INTO claim_rates VALUES (?,?,?,1) ON CONFLICT (sender,recipient) DO UPDATE SET " +
      "count = CASE WHEN window = excluded.window THEN count + 1 ELSE 1 END, window = excluded.window RETURNING count",
      caller, recipient, window,
    ).one();
    require(count <= 120, 429, "claim_rate_limited");
    if (key.fallback) {
      const { count: outstanding } = first(this.#sql, `SELECT COUNT(*) AS count FROM fallback_claims
        WHERE sender = ? AND owner = ? AND expires > ? AND NOT EXISTS (SELECT 1 FROM messages
          WHERE messages.sender = fallback_claims.sender AND messages.msg_id = fallback_claims.message_id)`,
      caller, recipient, now);
      require(outstanding < MAX_OUTSTANDING_CLAIMS, 429, "claim_rate_limited");
      const { count: total } = first(this.#sql, `SELECT COUNT(*) AS count FROM (
        SELECT 1 FROM fallback_claims WHERE NOT EXISTS (SELECT 1 FROM messages
          WHERE messages.sender = fallback_claims.sender AND messages.msg_id = fallback_claims.message_id)
        LIMIT ?)`, MAX_ROOM_FALLBACK_CLAIMS);
      require(total < MAX_ROOM_FALLBACK_CLAIMS, 429, "claim_rate_limited");
      this.#sql.exec("INSERT INTO fallback_claims VALUES (?,?,?,?,?)", caller, id, recipient, key.key_id, key.expires);
      return false;
    }
    const { count: outstanding } = first(this.#sql, `SELECT COUNT(*) AS count FROM prekeys
      WHERE claimant = ? AND owner = ? AND fallback = 0 AND record <> '' AND expires > ?
      AND NOT EXISTS (SELECT 1 FROM messages
        WHERE messages.sender = prekeys.claimant AND messages.msg_id = prekeys.message_id)`, caller, recipient, now);
    require(outstanding < MAX_OUTSTANDING_CLAIMS, 429, "claim_rate_limited");
    this.#sql.exec("UPDATE prekeys SET claimant = ?, message_id = ? WHERE owner = ? AND key_id = ?",
      caller, id, recipient, key.key_id);
    const { available } = first(this.#sql, `SELECT COUNT(*) AS available FROM prekeys WHERE owner = ?
      AND claimant IS NULL AND valid_from <= ? AND expires > ? AND withdrawn = 0 AND record <> '' AND fallback = 0`,
    recipient, now, now);
    if (available >= REFILL_PREKEYS) return false;
    return Boolean(first(this.#sql, `INSERT INTO prekey_refill_notices VALUES (?)
      ON CONFLICT (owner) DO NOTHING RETURNING owner`, recipient));
  }

  invalidateClaims(receipts) {
    this.#sql.exec("UPDATE prekeys SET record = '',withdrawn = 1 WHERE claimant IS NOT NULL AND (record <> '' OR withdrawn = 0)");
    // Offer a different key for an interrupted send while protecting receipts for accepted messages.
    this.#sql.exec(`UPDATE prekeys SET claimant = NULL, message_id = NULL WHERE claimant IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM (${receipts}) AS saved WHERE saved.sender = prekeys.claimant AND saved.msg_id = prekeys.message_id)`);
    this.#sql.exec(`DELETE FROM fallback_claims
      WHERE NOT EXISTS (SELECT 1 FROM (${receipts}) AS saved WHERE saved.sender = fallback_claims.sender AND saved.msg_id = fallback_claims.message_id)`);
    this.#sql.exec("DELETE FROM prekey_refill_notices");
  }

  static hasLiveClaim(sender, messageId) {
    return `(EXISTS (SELECT 1 FROM prekeys WHERE claimant = ${sender} AND message_id = ${messageId} AND expires > ?)
      OR EXISTS (SELECT 1 FROM fallback_claims WHERE sender = ${sender} AND message_id = ${messageId} AND expires > ?))`;
  }

  expire(now, claimCutoff) {
    // Keep the fingerprint after the longest message that could depend on this claim expires.
    this.#sql.exec("UPDATE prekeys SET record = '' WHERE expires <= ? AND record <> ''", now);
    this.#sql.exec("UPDATE prekeys SET claimant = NULL, message_id = NULL WHERE expires <= ? AND claimant IS NOT NULL",
      claimCutoff);
    this.#sql.exec("DELETE FROM fallback_claims WHERE expires <= ?", claimCutoff);
  }

  pruneDenied(index, now) {
    this.#sql.exec(`DELETE FROM fallback_claims WHERE sender = ?
      AND NOT EXISTS (SELECT 1 FROM messages
        WHERE messages.sender = fallback_claims.sender AND messages.msg_id = fallback_claims.message_id)`, index);
    this.#sql.exec(`DELETE FROM prekeys WHERE owner = ? AND (expires <= ? OR
      (claimant IS NULL AND NOT EXISTS (SELECT 1 FROM fallback_claims
        WHERE owner = prekeys.owner AND key_id = prekeys.key_id)))`, index, now);
    this.#sql.exec("DELETE FROM prekey_refill_notices WHERE owner = ?", index);
  }
}
