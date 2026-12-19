import assert from 'node:assert/strict';
import { statSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { localHistory, remember } from '../cli/history.ts';
import { cutoff, historyBytes, historyLimit, historyView, validChange, type HistoryEntry } from '../src/history.ts';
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
