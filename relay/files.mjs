import { CHUNK_BYTES, CHUNK_OVERHEAD, FILE_BYTES } from "../src/attachment-limits.ts";
import { memberSince } from "../src/membership.ts";
import { require } from "./http.mjs";
import { first } from "./sql.mjs";

export class Files {
  constructor(sql, limit) {
    this.sql = sql;
    this.limit = limit == null ? FILE_BYTES : Number(limit);
    sql.exec(`CREATE TABLE IF NOT EXISTS uploads (
      sender INTEGER NOT NULL, id TEXT NOT NULL, size INTEGER NOT NULL, expires INTEGER NOT NULL,
      seq INTEGER UNIQUE REFERENCES messages(seq) ON DELETE CASCADE, PRIMARY KEY(sender,id)
    );
    CREATE INDEX IF NOT EXISTS upload_expiry ON uploads(expires);
    CREATE TABLE IF NOT EXISTS file_chunks (
      sender INTEGER NOT NULL, id TEXT NOT NULL, part INTEGER NOT NULL, data TEXT NOT NULL,
      PRIMARY KEY(sender,id,part), FOREIGN KEY(sender,id) REFERENCES uploads(sender,id) ON DELETE CASCADE
    );`);
  }

  deadline() {
    return (first(this.sql, "SELECT MIN(expires) AS deadline FROM uploads").deadline ?? Infinity) * 1000;
  }

  expire(now) {
    this.sql.exec("DELETE FROM uploads WHERE expires <= ?", now);
  }

  clear() {
    this.sql.exec("DELETE FROM uploads WHERE seq IS NOT NULL AND NOT EXISTS (SELECT 1 FROM messages WHERE messages.seq = uploads.seq AND wire IS NOT NULL)");
  }

  begin(sender, { id, size, expires }, now) {
    require(Number.isSafeInteger(size) && size > 0 && size <= FILE_BYTES && Number.isSafeInteger(this.limit) && size <= this.limit,
      413, "attachment_size_limit");
    require(Number.isSafeInteger(expires) && expires > now, 400, "expired_message");
    if (first(this.sql, "SELECT 1 FROM messages WHERE sender=? AND msg_id=?", sender, id)) return { accepted: true };
    const saved = first(this.sql, "SELECT size,expires FROM uploads WHERE sender=? AND id=?", sender, id);
    if (saved && saved.expires > now) {
      require(saved.size === size, 409, "attachment_conflict");
    } else {
      if (saved) this.expire(now);
      const usage = first(this.sql, `SELECT COALESCE(SUM(size),0) AS total, COUNT(*) AS n,
        COALESCE(SUM(size) FILTER (WHERE sender=?),0) AS own, COUNT(*) FILTER (WHERE sender=?) AS count FROM uploads`, sender, sender);
      require(usage.n < 1024 && usage.count < 128 && usage.total + size <= 10 * FILE_BYTES && usage.own + size <= 4 * FILE_BYTES,
        409, "attachment_quota");
      this.sql.exec("INSERT INTO uploads(sender,id,size,expires) VALUES(?,?,?,?)", sender, id, size, Math.min(expires, now + 3600));
    }
    return { present: this.sql.exec("SELECT part FROM file_chunks WHERE sender=? AND id=?", sender, id).toArray().map(row => row.part) };
  }

  put(sender, { id, index, data }, now) {
    const saved = first(this.sql, "SELECT size FROM uploads WHERE sender=? AND id=? AND seq IS NULL AND expires>?", sender, id, now);
    require(saved, 409, "upload_expired");
    require(Number.isSafeInteger(index) && index >= 0 && index < Math.ceil(saved.size / CHUNK_BYTES), 400, "invalid_chunk");
    const length = Math.min(CHUNK_BYTES, saved.size - index * CHUNK_BYTES) + CHUNK_OVERHEAD;
    require(typeof data === "string" && data.length === Math.ceil(length * 4 / 3) && !/[^A-Za-z0-9_-]/.test(data), 400, "invalid_chunk");
    // Immutable parts. A retry can encrypt the same input with a fresh nonce.
    this.sql.exec("INSERT OR IGNORE INTO file_chunks VALUES (?,?,?,?)", sender, id, index, data);
    return { ok: true };
  }

  commit(sender, id, size, seq, expires, now) {
    require(Number.isSafeInteger(size) && size > 0 && size <= FILE_BYTES, 400, "invalid_file_size");
    const updated = first(this.sql, `UPDATE uploads SET seq=?, expires=? WHERE sender=? AND id=? AND size=? AND seq IS NULL AND expires>?
      AND (SELECT COUNT(*) FROM file_chunks WHERE sender=? AND id=?)=? RETURNING seq`,
      seq, expires, sender, id, size, now, sender, id, Math.ceil(size / CHUNK_BYTES));
    require(updated, 409, "incomplete_upload");
  }

  get(room, caller, { seq, index }, now) {
    require(Number.isSafeInteger(seq) && seq > 0 && Number.isSafeInteger(index) && index >= 0, 400, "invalid_chunk");
    const row = first(this.sql, `SELECT c.data FROM uploads u JOIN file_chunks c USING(sender,id)
      JOIN messages m ON m.seq=u.seq JOIN deliveries d ON d.seq=u.seq
      WHERE u.seq=? AND c.part=? AND d.recipient=? AND d.delivered=1 AND d.acked=0 AND m.epoch>=?
      AND m.expires>? AND m.wire IS NOT NULL`, seq, index, caller, memberSince(room, caller), now);
    require(row, 404, "file_unavailable");
    return row;
  }
}
