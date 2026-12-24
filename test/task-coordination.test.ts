import assert from 'node:assert/strict';
import { test } from 'node:test';
import { conversationFields } from '../cli/conversation.ts';
import { roomTasks } from '../cli/tasks.ts';
import type { HistoryEntry } from '../src/history.ts';
import type { Room } from '../src/local.ts';
import { taskRecipientReady } from '../src/mentions.ts';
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

test('assignments and reassignments wait for the named recipient', () => {
  const room = { peers: [1, 2, 3].map(value => ({ agentId: Buffer.alloc(16, value) })) } as unknown as Room;
  const target = `${'A'.repeat(22)}:${'A'.repeat(22)}:1`;
  const reply = `[reply:${target}]\n`;
  const assignment = '@reviewer [task:assigned]\nReview the report';
  const reassignment = '@reviewer [task:reassigned]\nReview the report';
  const ready = (body: string, pending: number) =>
    taskRecipientReady({ room, own: 0 }, { type: 'text/plain', body }, [1, 2], new Set([pending]));

  for (const body of [assignment, reply + reassignment]) {
    assert.equal(ready(body, 1), false);
    assert.equal(ready(body, 2), true);
  }
  assert.equal(ready('[reply:invalid]\n' + reassignment, 1), true);
  assert.equal(ready(reply + assignment, 1), true);
  assert.equal(ready(reassignment, 1), true);
});

test('a future dependency keeps the task visible and cannot become a prerequisite', () => {
  const author = Buffer.alloc(16, 1).toString('base64url');
  const reviewer = Buffer.alloc(16, 2).toString('base64url');
  const names = new Map([[author, { name: 'author' }], [reviewer, { name: 'reviewer' }]]);
  function entry(seq: number, body: string, sender = author): HistoryEntry {
    const recipient = sender === author ? reviewer : author;
    return { record_type: 'message', room_id: 'A'.repeat(43), joined: 1, seq, at: seq,
      msg_id: Buffer.alloc(16, seq + 2).toString('base64url'), sender_instance: sender, sender_agent: sender,
      sender_kind: 'agent', co_hosted: false, type: 'text/plain', body,
      mentions: [names.get(recipient)!.name], mention_ids: [recipient] };
  }
  const id = ({ sender_instance, msg_id, seq }: HistoryEntry) => `${sender_instance}:${msg_id}:${seq}`;
  const future = entry(2, '@reviewer [task:assigned]\nCheck the source');
  const assignment = entry(1, `@reviewer [task:assigned after=${id(future)}]\nReview the report`);
  const accepted = entry(3, `[reply:${id(assignment)}]\n@author [task:accepted]\nReview underway`, reviewer);
  const completed = entry(4, `[reply:${id(assignment)}]\n@author [task:completed]\nReport reviewed`, reviewer);
  const task = (...entries: HistoryEntry[]) => roomTasks(entries, names).find(item => item.id === id(assignment));

  const assigned = task(assignment);
  assert.equal(assigned?.after, id(future));
  assert.equal(assigned?.blocked_by, 'missing');
  const inReview = task(assignment, future, accepted);
  assert.equal(inReview?.status, 'accepted');
  assert.equal(inReview?.blocked_by, 'missing');
  assert.deepEqual(inReview?.updates, [{ id: id(accepted), status: 'accepted', text: 'Review underway' }]);
  const closed = task(assignment, future, accepted, completed);
  assert.ok(closed);
  assert.equal(closed.status, 'completed');
  assert.equal(Object.hasOwn(closed, 'blocked_by'), false);
});
