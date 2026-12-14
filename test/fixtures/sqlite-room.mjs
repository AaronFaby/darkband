import assert from "node:assert/strict";

export function sqliteRoomContext(db, { sockets = [], beforeTransaction, beforeCommit, sync } = {}) {
  let scheduled = null;
  let startup = Promise.resolve();
  return {
    getWebSockets: () => sockets,
    blockConcurrencyWhile(callback) { startup = startup.then(callback); },
    ready: () => startup,
    async runAlarm(room) {
      await startup;
      assert.ok(scheduled !== null && scheduled <= Date.now(), "Expected an alarm due now");
      scheduled = null;
      await room.alarm();
    },
    storage: {
      getAlarm: () => scheduled,
      setAlarm(at) { scheduled = at; },
      deleteAlarm() { scheduled = null; },
      async sync() { await sync?.(); },
      sql: {
        exec(query, ...bindings) {
          if (query.includes("CREATE TABLE")) return db.exec(query);
          const rows = db.prepare(query).all(...bindings);
          return { toArray: () => rows, one() {
            assert.equal(rows.length, 1);
            return rows[0];
          } };
        },
      },
      transactionSync(callback) {
        beforeTransaction?.();
        const priorAlarm = scheduled;
        let result;
        db.exec("BEGIN");
        try {
          result = callback();
          beforeCommit?.();
          db.exec("COMMIT");
        } catch (error) {
          scheduled = priorAlarm;
          db.exec("ROLLBACK");
          throw error;
        }
        return result;
      },
    },
  };
}
