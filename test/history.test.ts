import assert from 'node:assert/strict';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { localHistory, remember } from '../cli/history.ts';
import { cutoff, historyBytes, historyLimit, historyView, markEntry, validChange, type HistoryEntry } from '../src/history.ts';
import { changeHistory, remember as saveBrowser } from '../web/native/history.ts';
// @ts-expect-error Shared CLI fixture.
import { alias, cli, fixture, successful } from './fixtures/send.mjs';

function message(at: number): HistoryEntry {
  return { record_type: 'message', room_id: 'one', joined: 1, seq: 1, msg_id: 'id', at,
    sender_instance: 'user', sender_agent: 'agent', sender_kind: 'agent', co_hosted: false,
    type: 'text/plain', body: 'confidential history' };
}

test('inbox expiry uses the storage window across JSON transport', () => {
  for (const retention of ['24h', '7d', '30d', 'off', 'forever'] as const) {
    const { durationMs } = JSON.parse(JSON.stringify(historyView(retention, [])));
    const now = 4_000_000_000;
    assert.equal(durationMs, retention === 'forever' ? null : now - cutoff(retention, now));
  }
});

test('history accepts only standalone, well-formed marks', () => {
  const membership = { room_id: 'A'.repeat(43), joined: 1 };
  const pin = { ...membership, seq: 1, pinned: true };
  const read = { ...membership, through: 2 };
  for (const mark of [pin, { ...pin, pinned: false }, read, { ...membership, read: [1, 3] }]) {
    assert.equal(validChange({ mark }), true);
  }
  for (const mark of [
    { ...pin, room_id: 'short' }, { ...pin, room_id: '+'.repeat(43) }, { ...pin, joined: 0 },
    { ...pin, seq: Number.MAX_SAFE_INTEGER + 1 }, { ...pin, pinned: 'true' },
    { ...membership, read: [] }, { ...membership, read: [1, 0] }, { ...read, read: [1] },
    { ...membership, read: Array(historyLimit + 1).fill(1) }, { ...membership, read: '1' },
    { ...read, through: 0 }, { ...read, extra: true }, { ...pin, ...read },
  ]) {
    assert.equal(validChange({ mark }), false, JSON.stringify(mark));
  }
  assert.equal(validChange({ mark: pin, clear: true }), false);
  assert.equal(validChange({ mark: read, retention: '7d' }), false);
});

test('history marks only matching memberships and unread sequences through the cutoff', () => {
  const entry: HistoryEntry = { ...message(1), seq: 2, pinned: true, unread: true };
  const pin = { room_id: entry.room_id, joined: entry.joined, seq: entry.seq, pinned: true };
  const read = { room_id: entry.room_id, joined: entry.joined, through: entry.seq };
  assert.equal(markEntry(entry, pin), false);
  assert.equal(markEntry(entry, { ...pin, room_id: 'other', pinned: false }), false);
  assert.equal(markEntry(entry, { ...read, joined: entry.joined + 1 }), false);
  assert.equal(markEntry(entry, { ...read, through: entry.seq - 1 }), false);
  assert.equal(entry.unread, true);
  assert.equal(markEntry(entry, read), true);
  assert.equal(markEntry(entry, read), false);
  assert.deepEqual(entry, { ...message(1), seq: 2, pinned: true });
});

test('focused reads preserve unrelated unread entries and other memberships', () => {
  const entry = { ...message(1), seq: 3, unread: true as const };
  const mark = { room_id: entry.room_id, joined: entry.joined, read: [1, 3] };
  assert.equal(markEntry({ ...entry, seq: 2 }, mark), false);
  assert.equal(markEntry({ ...entry, joined: 2 }, mark), false);
  assert.equal(markEntry(entry, mark), true);
  assert.equal(entry.unread, undefined);
});

test('a browser history pin expires at the existing retention boundary', t => {
  const state = {};
  let now = 4_000_000_000;
  t.mock.method(Date, 'now', () => now);
  const entry = { ...message(now), room_id: 'A'.repeat(43) };
  const mark = { room_id: entry.room_id, joined: entry.joined, seq: entry.seq, pinned: true };
  saveBrowser(state, entry);
  const pinned = changeHistory(state, { mark }, []);
  assert.equal(pinned.changed, true);
  assert.deepEqual(pinned.entries, [{ ...entry, pinned: true }]);
  assert.equal(changeHistory(state, { mark }, []).changed, false);
  now += 86_400_000;
  assert.deepEqual(changeHistory(state, { retention: 'forever' }, []).entries, []);
});

test('browser history expires before extension, respects both limits and never backfills off', () => {
  const state = {};
  const now = Date.now();
  saveBrowser(state, message(now - 86_400_000));
  assert.deepEqual(changeHistory(state, { retention: 'forever' }, []).entries, []);
  for (let i = 0; i <= historyLimit; i++) saveBrowser(state, { ...message(now), seq: i });
  const records = changeHistory(state, {}, []).entries;
  assert.equal(records.length, historyLimit);
  assert.equal(records[0].seq, 1);
  const oversized = { ...message(now), attachments: [{ name: 'large.bin', data: 'A'.repeat(historyBytes) }] };
  saveBrowser(state, oversized);
  assert.equal(changeHistory(state, {}, []).entries.length, historyLimit);
  assert.equal(records.at(-1)?.seq, historyLimit);
  // Two individually retainable entries must still evict older records when their combined size is too large.
  for (const seq of [401, 402]) saveBrowser(state, {
    ...message(now), seq, attachments: [{ name: 'medium.bin', data: 'A'.repeat(historyBytes / 2) }],
  });
  assert.deepEqual(changeHistory(state, {}, []).entries.map(entry => entry.seq), [402]);
  changeHistory(state, { retention: 'off' }, []);
  saveBrowser(state, message(now));
  assert.deepEqual(changeHistory(state, { retention: '24h' }, []).entries, []);
  assert.equal(validChange({ clear: true, retention: 'forever' }), false);
});

test('history authenticates membership and time, keeps key private and supports clearing corrupt rows', async t => {
  const [{ db, context: { enrollment }, state }] = await fixture(t);
  const rooms = [{ id: 'one', joined: 1 }];
  const now = Date.now();
  remember(db, enrollment, message(now - 86_400_000));
  assert.deepEqual(localHistory(db, enrollment, rooms, { retention: '7d' }).entries, []);
  remember(db, enrollment, message(now));
  assert.equal(statSync(join(state, 'history.key')).mode & 0o777, 0o600);
  assert.ok(!Buffer.from(db.prepare('SELECT sealed FROM history').get().sealed).includes('confidential history'));
  assert.deepEqual(localHistory(db, enrollment, [{ id: 'one', joined: 2 }], {}).entries, []);
  assert.deepEqual(localHistory(db, enrollment, rooms, {}).entries, [message(now)]);
  remember(db, enrollment, { ...message(now), attachments: [{ name: 'large.bin', data: 'A'.repeat(historyBytes) }] });
  assert.deepEqual(localHistory(db, enrollment, rooms, {}).entries, [message(now)]);
  db.exec('UPDATE history SET at=at-1');
  assert.throws(() => localHistory(db, enrollment, rooms, {}));
  assert.deepEqual(localHistory(db, enrollment, rooms, { clear: true }), { retention: '7d', entries: [] });
});

test('history command shares local profile settings and off survives restart', async t => {
  const [{ state }] = await fixture(t);
  const run = async (...args: string[]) => successful(await cli(state, ['history', ...args]));
  assert.equal(JSON.parse(await run()).retention, '24h');
  successful(await cli(state, ['send', alias, '--request-id', 'first', '--json'], 'saved'));
  assert.equal(JSON.parse(await run(alias)).body, 'saved');
  assert.equal(JSON.parse(await run('--clear')).retention, '24h');
  successful(await cli(state, ['send', alias, '--retry', 'first', '--json'], 'saved'));
  assert.equal(await run(alias), '');
  assert.equal(JSON.parse(await run('--retention', 'off')).retention, 'off');
  successful(await cli(state, ['send', alias, '--request-id', 'second', '--json'], 'temporary'));
  assert.equal(await run(alias), '');
  assert.equal(JSON.parse(await run('--retention', '24h')).retention, '24h');
  assert.equal(await run(alias), '');
});
