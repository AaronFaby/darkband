import { verifyDirectory } from "../src/directory.ts";
import { json, require, verified } from "./http.mjs";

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
      CREATE TABLE IF NOT EXISTS enrollments (
        nonce TEXT PRIMARY KEY, instance TEXT NOT NULL UNIQUE, grant_json TEXT NOT NULL,
        proof TEXT, denied INTEGER NOT NULL DEFAULT 0, approved INTEGER NOT NULL DEFAULT 0,
        sibling INTEGER NOT NULL DEFAULT 0
      );
    `);
    if (!this.#sql.exec("PRAGMA table_info(enrollments)").toArray().some(({ name }) => name === "sibling")) {
      this.#sql.exec("ALTER TABLE enrollments ADD COLUMN sibling INTEGER NOT NULL DEFAULT 0");
    }
  }

  #first(query, ...bindings) {
    return this.#sql.exec(query, ...bindings).toArray()[0];
  }

  revision() {
    return this.#first("SELECT version,origin FROM directory WHERE singleton = 1");
  }

  current() {
    return this.#first("SELECT version,origin,snapshot FROM directory WHERE singleton = 1");
  }

  checkRevision(version) {
    require(this.#first("SELECT version FROM directory WHERE singleton = 1")?.version === version, 409, "directory_changed");
  }

  async verifiedRoom(version, now) {
    if (this.#verifiedRoom?.version === version) return this.#verifiedRoom;
    const directory = json(this.#first("SELECT snapshot FROM directory WHERE singleton = 1").snapshot);
    const room = await verified(() => verifyDirectory(directory, this.#pin, now), 403, "stale_directory");
    this.checkRevision(version);
    this.#verifiedRoom = { version, directory, room };
    return this.#verifiedRoom;
  }

  publish(version, origin, snapshot, current) {
    if (current) {
      this.#sql.exec("UPDATE directory SET version = ?, snapshot = ? WHERE singleton = 1", version, snapshot);
    } else {
      this.#sql.exec("INSERT INTO directory VALUES (1, ?, ?, ?)", version, origin, snapshot);
    }
  }

  remember(version, directory, room) {
    this.#verifiedRoom = { version, directory, room };
  }

  enrollment(grant) {
    const row = this.#first("SELECT grant_json,proof,denied,approved,sibling FROM enrollments WHERE nonce = ? OR instance = ?",
      grant.nonce, grant.instanceId);
    require(!row || row.grant_json === JSON.stringify(grant), 409, "grant_conflict");
    return row;
  }

  recordEnrollment(grant, proof, sibling, row) {
    if (!row) {
      this.#sql.exec("INSERT INTO enrollments (nonce,instance,grant_json,proof,sibling) VALUES (?,?,?,?,?)",
        grant.nonce, grant.instanceId, JSON.stringify(grant), JSON.stringify(proof), Number(sibling));
    } else {
      require(json(row.proof).publicKey === proof.publicKey, 409, "grant_claimed");
      if (sibling && !row.sibling && !row.approved) {
        this.#sql.exec("UPDATE enrollments SET sibling = 1 WHERE nonce = ?", grant.nonce);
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
