// Call from an existing HTTPS handler with the raw POST body and one private,
// persistent SQLite database per receiver. Return 2xx only after this succeeds.
import { createHmac, timingSafeEqual } from 'node:crypto';

export function acceptWebhook(db, secret, signature, body) {
  if (!Buffer.isBuffer(body) || body.length > 1024 || typeof signature !== 'string'
    || !/^v1=[A-Za-z0-9_-]{43}$/.test(signature)) throw new Error('Invalid webhook');
  const key = Buffer.from(secret, 'base64url');
  if (key.length !== 32 || key.toString('base64url') !== secret) throw new Error('Invalid webhook key');
  const expected = 'v1=' + createHmac('sha256', key).update(body).digest('base64url');
  if (!timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) throw new Error('Invalid signature');

  const { event, event_id: id, timestamp } = JSON.parse(body.toString('utf8'));
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(timestamp) || Math.abs(now - timestamp) > 300 ||
    typeof id !== 'string' || !/^[a-f0-9-]{36}$/.test(id) ||
    !['webhook.test', 'inbox.updated'].includes(event)) throw new Error('Invalid or stale event');
  if (event === 'webhook.test') return { 'X-Darkband-Accept': 'v1' };

  // The row is both the replay record and durable work. A single reader
  // drains the inbox, then marks only the IDs it started with as done.
  db.exec('CREATE TABLE IF NOT EXISTS webhook_wakes (id TEXT PRIMARY KEY, received INTEGER, done INTEGER DEFAULT 0)');
  db.prepare('DELETE FROM webhook_wakes WHERE done = 1 AND received < ?').run(now - 86400);
  db.prepare('INSERT OR IGNORE INTO webhook_wakes(id,received) VALUES (?,?)').run(id, now);
  return {};
}
