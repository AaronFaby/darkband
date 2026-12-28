import { verifyDirectory } from "../src/directory.ts";
import { json, require, verified } from "./http.mjs";
import { first } from "./sql.mjs";

export class DirectoryStore {
  #sql;
  #pin;
  #verifiedRoom;

  constructor(sql, pin) {
    this.#sql = sql;
    this.#pin = pin;
    this.#sql.exec(`
      CREATE TABLE IF NOT EXISTS directory (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), version INTEGER NOT NULL,
        origin TEXT NOT NULL, snapshot TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS directory_parts (part INTEGER PRIMARY KEY, content TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS directory_rotation (
        singleton INTEGER PRIMARY KEY CHECK (singleton = 1), successor TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS enrollments (
        nonce TEXT PRIMARY KEY, instance TEXT NOT NULL UNIQUE, grant_json TEXT NOT NULL,
        proof TEXT, denied INTEGER NOT NULL DEFAULT 0, approved INTEGER NOT NULL DEFAULT 0,
        sibling INTEGER NOT NULL DEFAULT 0, admin_serial TEXT
      );
    `);
    const columns = this.#sql.exec("PRAGMA table_info(enrollments)").toArray().map(({ name }) => name);
    if (!columns.includes("sibling")) {
      this.#sql.exec("ALTER TABLE enrollments ADD COLUMN sibling INTEGER NOT NULL DEFAULT 0");
    }
    if (!columns.includes("admin_serial")) {
      this.#sql.exec("ALTER TABLE enrollments ADD COLUMN admin_serial TEXT");
    }
  }

  revision() {
    return first(this.#sql, "SELECT version,origin FROM directory WHERE singleton = 1");
  }

  current() {
    const row = first(this.#sql, "SELECT version,origin,snapshot FROM directory WHERE singleton = 1");
    if (row?.snapshot === "") {
      row.snapshot = this.#sql.exec("SELECT content FROM directory_parts ORDER BY part").toArray().map(r => r.content).join("");
    }
    return row;
  }

  rotationClaim() {
    return first(this.#sql, "SELECT successor FROM directory_rotation WHERE singleton = 1")?.successor;
  }

  claimRotation(successor) {
    this.#sql.exec("INSERT INTO directory_rotation VALUES (1,?) ON CONFLICT (singleton) DO NOTHING", successor);
  }

  checkRevision(version) {
    require(this.revision()?.version === version, 409, "directory_changed");
  }

  async verifiedRoom(version, now) {
    if (this.#verifiedRoom?.version === version) return this.#verifiedRoom;
    const directory = json(this.current().snapshot);
    const room = await verified(() => verifyDirectory(directory, this.#pin, now), 403, "stale_directory");
    this.checkRevision(version);
    this.#verifiedRoom = { version, directory, room };
    return this.#verifiedRoom;
  }

  publish(version, origin, snapshot) {
    // The signed snapshot is ASCII. Keep each SQLite row below the Durable Object row limit.
    const chunk = 1024 * 1024;
    this.#sql.exec("DELETE FROM directory_parts");
    // Preserve the old inline format where it fits, allowing space for row metadata.
    if (snapshot.length > 2 * chunk - 4096) {
      for (let offset = 0; offset < snapshot.length; offset += chunk) {
        this.#sql.exec("INSERT INTO directory_parts VALUES (?,?)", offset, snapshot.slice(offset, offset + chunk));
      }
      snapshot = "";
    }
    this.#sql.exec("INSERT INTO directory VALUES (1,?,?,?) ON CONFLICT (singleton) DO UPDATE SET " +
      "version = excluded.version,snapshot = excluded.snapshot", version, origin, snapshot);
    this.#sql.exec("DELETE FROM directory_rotation");
  }

  remember(version, directory, room) {
    this.#verifiedRoom = { version, directory, room };
  }

  enrollment(grant) {
    const row = first(this.#sql, "SELECT grant_json,proof,denied,approved,sibling,admin_serial FROM enrollments WHERE nonce = ? OR instance = ?",
      grant.nonce, grant.instanceId);
    require(!row || row.grant_json === JSON.stringify(grant), 409, "grant_conflict");
    return row;
  }

  recordEnrollment(grant, proof, adminSerial, row) {
    if (!row) {
      this.#sql.exec("INSERT INTO enrollments (nonce,instance,grant_json,proof,sibling,admin_serial) VALUES (?,?,?,?,?,?)",
        grant.nonce, grant.instanceId, JSON.stringify(grant), JSON.stringify(proof), Number(adminSerial !== null), adminSerial);
    } else {
      require(json(row.proof).publicKey === proof.publicKey, 409, "grant_claimed");
      if (adminSerial !== null && !row.sibling && !row.approved) {
        this.#sql.exec("UPDATE enrollments SET sibling = 1, admin_serial = ? WHERE nonce = ?", adminSerial, grant.nonce);
      }
    }
  }

  approve(nonce) {
    this.#sql.exec("UPDATE enrollments SET approved = 1 WHERE nonce = ?", nonce);
  }

  deny(grant) {
    this.#sql.exec("INSERT INTO enrollments (nonce,instance,grant_json,denied) VALUES (?,?,?,1) " +
      "ON CONFLICT(nonce) DO UPDATE SET denied = 1", grant.nonce, grant.instanceId, JSON.stringify(grant));
  }
}
