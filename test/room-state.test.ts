import assert from 'node:assert/strict';
import test from 'node:test';
import { refreshProfile } from '../web/native/messages.ts';
import type { ReceiveState } from '../src/crypto/pairwise.ts';
import { MAX_RECEIVE_BYTES, MAX_RECEIVE_BYTES_PER_SENDER, MAX_RECEIVE_RECORDS, MAX_RECEIVE_RECORDS_PER_SENDER,
  pruneReceiveState, receiveLimit, SESSION_AGE, type MessageState } from '../web/native/room-state.ts';

const senderA = 'AAAAAAAAAAAAAAAAAAAAAA';
const senderB = 'BBBBBBBBBBBBBBBBBBBBBB';
const senderC = 'CCCCCCCCCCCCCCCCCCCCCC';
const session = 'S'.repeat(43);
const snapshot = { openedAt: 100, received: [] } as unknown as ReceiveState;

function state(): MessageState {
  return {
    room: 'room', cursor: 0, prekeys: {}, sends: {}, outgoing: {}, incoming: {}, seen: {}, sessionAcks: {}, quarantined: {},
  };
}

function seen(state: MessageState, sender: string, count: number, expires = 1000) {
  for (let i = 0; i < count; i++) state.seen[sender + ':' + i] = expires;
}

test('browser receive quotas preserve bounded deliveries and reject sender or total record growth', () => {
  const bounded = state();
  seen(bounded, senderA, MAX_RECEIVE_RECORDS_PER_SENDER - 2);
  assert.equal(receiveLimit(bounded, senderA, 'next', session, snapshot, 1000), undefined);
  bounded.seen[senderA + ':extra'] = 1000;
  assert.equal(receiveLimit(bounded, senderA, 'next', session, snapshot, 1000), 'sender');

  const total = state();
  seen(total, senderA, MAX_RECEIVE_RECORDS_PER_SENDER);
  seen(total, senderB, MAX_RECEIVE_RECORDS - MAX_RECEIVE_RECORDS_PER_SENDER - 2);
  assert.equal(receiveLimit(total, senderB, 'next', session, snapshot, 1000), undefined);
  total.seen[senderC + ':extra'] = 1000;
  assert.equal(receiveLimit(total, senderB, 'next', session, snapshot, 1000), 'room');
});

test('browser receive quotas reject serialized session growth below the record limit', () => {
  const saved = state();
  const full = { openedAt: 100,
    received: Array.from({ length: 1000 }, (_, i) => String(i).padStart(22, 'M')) } as unknown as ReceiveState;
  const sessions = Math.ceil(MAX_RECEIVE_BYTES_PER_SENDER / JSON.stringify(full).length) + 1;
  saved.incoming[senderA] = Object.fromEntries(
    Array.from({ length: sessions }, (_, i) => [String(i).padStart(43, 'S'), full]),
  );

  assert.ok(sessions < MAX_RECEIVE_RECORDS_PER_SENDER);
  assert.equal(receiveLimit(saved, senderA, 'next', session, snapshot, 1000), 'sender');

  const total = state();
  const senders = [senderA, senderB, senderC];
  const capacity = Math.floor(MAX_RECEIVE_BYTES / JSON.stringify(full).length);
  for (let i = 0; i < capacity; i++) {
    (total.incoming[senders[i % senders.length]] ??= {})[String(i).padStart(43, 'S')] = full;
  }
  assert.equal(receiveLimit(total, senderC, 'next', session, snapshot, 1000), undefined);
  assert.equal(receiveLimit(total, senderC, 'next', session, full, 1000), 'room');
  assert.deepEqual(total.quarantined, {});
});

test('browser receive compaction quarantines an oversized sender without deleting bounded peers', () => {
  const saved = state();
  const now = 500;
  saved.incoming[senderA] = { [session]: snapshot };
  seen(saved, senderA, MAX_RECEIVE_RECORDS_PER_SENDER, now + 200);
  seen(saved, senderB, 1, now + 100);

  assert.equal(pruneReceiveState(saved, now), true);
  assert.equal(saved.incoming[senderA], undefined);
  assert.equal(Object.keys(saved.seen).some((key) => key.startsWith(senderA + ':')), false);
  assert.equal(saved.seen[senderB + ':0'], now + 100);
  assert.equal(saved.quarantined?.[senderA], snapshot.openedAt + 2 * SESSION_AGE);
});

test('browser receive compaction restores the total record budget across bounded senders', () => {
  const saved = state();
  const records = Math.floor(MAX_RECEIVE_RECORDS / 3) + 1;
  for (const sender of [senderA, senderB, senderC]) seen(saved, sender, records);

  assert.equal(pruneReceiveState(saved, 500), true);
  assert.equal(Object.keys(saved.quarantined ?? {}).length, 1);
  assert.equal(Object.keys(saved.seen).length, 2 * records);
});

test('unlock compacts all rooms before the first directory refresh can persist the profile', async () => {
  const main = state();
  const project = state();
  for (const room of [main, project]) {
    seen(room, senderA, MAX_RECEIVE_RECORDS_PER_SENDER + 1, Math.floor(Date.now() / 1000) + 600);
  }
  const steps: string[] = [];
  const access = {
    state: { messages: main, projects: { project: { messages: project } } },
    async save() {
      for (const room of [main, project]) {
        assert.deepEqual(room.seen, {});
        assert.ok(room.quarantined?.[senderA]);
      }
      steps.push('save');
    },
    async refresh() { steps.push('refresh'); return null; },
  };
  await refreshProfile(access);
  await refreshProfile(access);
  assert.deepEqual(steps, ['save', 'refresh', 'refresh']);
});
