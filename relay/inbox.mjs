import { certificateMetadata, CLOCK_SKEW, NO_EXPIRY } from "../src/crypto/identity.ts";
import { encode } from "../src/local.ts";

const MAX_WAKE_ATTEMPTS = 6;
export const WAKE_RECOVERY_DELAY_MS = 1000;

export class Inbox {
  #ctx;
  #sql;

  constructor(ctx, hosted) {
    this.#ctx = ctx;
    this.#sql = ctx.storage.sql;
    if (hosted && ctx.setWebSocketAutoResponse) ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
    this.#sql.exec(`
      CREATE TABLE IF NOT EXISTS wake_intents (
        recipient INTEGER PRIMARY KEY, due INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
      );
    `);
  }

  #openSockets() {
    return this.#ctx.getWebSockets?.().filter((socket) => socket.readyState === WebSocket.OPEN) ?? [];
  }

  #clearWakeIfOffline(caller) {
    if (caller !== undefined && !this.#openSockets().some((socket) => socket.deserializeAttachment()?.caller === caller)) {
      this.#sql.exec("DELETE FROM wake_intents WHERE recipient = ?", caller);
    }
  }

  #socketDeadline() {
    let deadline = Infinity;
    for (const socket of this.#openSockets()) {
      const at = socket.deserializeAttachment()?.deadline;
      // Persistent sockets still check revocations on wake, but their year-9999 cutoff exceeds the Worker alarm range.
      if (at === NO_EXPIRY - CLOCK_SKEW) continue;
      deadline = Math.min(deadline, at ?? Math.floor(Date.now() / 1000));
    }
    return deadline;
  }

  hasListeners() {
    return this.#openSockets().length > 0;
  }

  nextDeadline() {
    const { due } = this.#sql.exec("SELECT MIN(due) AS due FROM wake_intents").one();
    return Math.min(due ?? Infinity, this.#socketDeadline() * 1000);
  }

  refresh(room, now) {
    const sockets = new Map();
    for (const socket of this.#openSockets()) {
      try {
        const { caller, serial, deadline: previous } = socket.deserializeAttachment() ?? {};
        const peer = room?.peers[caller];
        const cert = peer && certificateMetadata(peer.chain.instance);
        const revocations = room?.trust.revocations;
        const cutoff = cert && Math.min(room.cutoff, cert.expiresAt);
        if (!cert || now < cert.validFrom || now >= cutoff || serial !== encode(cert.serial) ||
          revocations.deniedInstanceIds.some((id) => encode(id) === encode(peer.instanceId)) ||
          revocations.revokedSerials.some((revoked) => encode(revoked.serial) === serial)) {
          socket.close(1008, "access changed");
        } else {
          if (previous !== cutoff) socket.serializeAttachment({ caller, serial, deadline: cutoff });
          if (!sockets.has(caller)) sockets.set(caller, []);
          sockets.get(caller).push({ socket, cutoff });
        }
      } catch {
        // A disconnected subscriber can recover through signed pull after reconnecting.
      }
    }
    return sockets;
  }

  subscribe(attachment) {
    // A reconnect starts with a pull. Preserve any wake another open listener still needs.
    this.#clearWakeIfOffline(attachment.caller);
    for (const socket of this.#openSockets()) {
      if (socket.deserializeAttachment()?.caller === attachment.caller) socket.close(1000, "replaced");
    }
    const { 0: client, 1: server } = new WebSocketPair();
    this.#ctx.acceptWebSocket(server);
    server.serializeAttachment(attachment);
    return client;
  }

  close(socket) {
    const caller = socket.deserializeAttachment()?.caller;
    if (socket.readyState !== WebSocket.CLOSED) socket.close();
    this.#clearWakeIfOffline(caller);
  }

  queue(recipients) {
    const connected = new Set(this.#openSockets().map((socket) => socket.deserializeAttachment()?.caller));
    const due = Date.now() + WAKE_RECOVERY_DELAY_MS;
    for (const recipient of recipients) {
      if (connected.has(recipient)) {
        this.#sql.exec("INSERT OR IGNORE INTO wake_intents (recipient,due) VALUES (?,?)", recipient, due);
      }
    }
  }

  dispatch(room, now, fast) {
    const sockets = this.refresh(room, now);
    // Re-read intents after authorization. Sending and updating these rows do not yield.
    for (const { recipient, due, attempts } of this.#sql.exec("SELECT recipient,due,attempts FROM wake_intents").toArray()) {
      const listeners = sockets.get(recipient);
      if (listeners && due > Date.now() && !(fast && attempts === 0)) continue;
      let retryAt;
      for (const { socket, cutoff } of listeners ?? []) {
        if (Date.now() >= cutoff * 1000) continue;
        try {
          socket.send("wake");
        } catch {
          if (attempts + 1 < MAX_WAKE_ATTEMPTS) {
            retryAt = Date.now() + 1000 * 2 ** attempts;
          } else {
            try { socket.close(1011, "wake delivery failed"); } catch {}
          }
        }
      }
      if (retryAt !== undefined) {
        this.#sql.exec("UPDATE wake_intents SET due = ?, attempts = attempts + 1 WHERE recipient = ?", retryAt, recipient);
      } else {
        this.#sql.exec("DELETE FROM wake_intents WHERE recipient = ?", recipient);
      }
    }
  }
}
