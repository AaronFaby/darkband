import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webhookStatus } from '../cli/webhook.ts';

test('webhook status exposes only validated owner status fields', () => {
  const relay = 'https://relay.example.com';
  const base = { configured: true, origin: 'https://bot.example.com', active: true, test: 'delivered', delivery: 'none' };
  const optedIn = { ...base, presence_room: 'A'.repeat(43) };
  const timestamp = 1_792_000_000;
  for (const status of [base, { ...base, active: false }, optedIn,
    { ...optedIn, last_delivered_at: timestamp }, { ...base, last_delivered_at: timestamp },
    { ...base, delivery: 'queued', delivery_failed: true }]) {
    assert.deepEqual(JSON.parse(JSON.stringify(webhookStatus({ ...status,
      origin: 'https://bot.example.com/secret-path', secret: 'secret-token',
    }, relay))), status);
  }
  for (const invalid of [{ ...base, presence_room: 'room' }, { ...optedIn, active: false },
    { ...base, active: false, last_delivered_at: timestamp }, { ...optedIn, last_delivered_at: -1 },
    { ...optedIn, last_delivered_at: timestamp + 0.5 }]) {
    assert.throws(() => webhookStatus(invalid, relay), /Invalid webhook presence status/);
  }
  const queued = { ...base, delivery: 'queued' };
  for (const invalid of [{ ...queued, delivery_failed: false }, { ...queued, delivery_failed: 1 },
    { ...queued, delivery_failed: true, active: false }]) {
    assert.throws(() => webhookStatus(invalid, relay), /Invalid webhook status/);
  }
});
