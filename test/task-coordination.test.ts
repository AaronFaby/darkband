import assert from 'node:assert/strict';
import { test } from 'node:test';
import { conversationFields } from '../cli/conversation.ts';
import { deadline, validTaskOptions } from '../web/task-format.js';

test('deadlines use inclusive UTC dates, including a leap day', () => {
  const due = '2028-02-29';
  assert.equal(deadline(due, Date.parse('2028-02-27T23:59:59Z')), undefined);
  assert.equal(deadline(due, Date.parse('2028-02-28T00:00:00Z')), 'due_soon');
  assert.equal(deadline(due, Date.parse('2028-02-29T23:59:59Z')), 'due_soon');
  assert.equal(deadline(due, Date.parse('2028-03-01T00:00:00Z')), 'overdue');
});

test('malformed task fields remain ordinary conversation, including in replies', () => {
  const target = 'A'.repeat(22) + ':' + 'A'.repeat(22) + ':1';
  for (const after of [target + 'x', target.slice(0, -1) + '0', target.replace('A:', 'B:'), 'demo-x:demo-1:0']) {
    assert.equal(validTaskOptions({ after }), false);
  }
  for (const header of ['assigned priority=asap', 'assigned due=2027-02-29', 'assigned priority=low priority=high',
    'assigned after=missing', 'assigned owner=author', 'reassigned']) {
    assert.deepEqual(conversationFields({ type: 'text/plain', body: '@owner [task:' + header + ']\nReview' }), {});
  }
  const body = '[reply:' + target + ']\n@new [task:reassigned priority=high]\nReview';
  assert.deepEqual(conversationFields({ type: 'text/plain', body }), { reply_to: target });
});
