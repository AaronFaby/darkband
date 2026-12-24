import type { HistoryEntry } from '../src/history.ts';
import { conversationFields, type TaskStatus } from './conversation.ts';

type Update = { id: string; status: TaskStatus; text: string };
type Task = {
  id: string; requester: string; requester_id: string; assignee: string; assignee_id: string;
  description: string; status: TaskStatus; updates: Update[];
};

// Call only with one verified room and membership interval. The first mention is
// resolved by mentionFields at the message epoch, never from an ID in the body.
export function roomTasks(entries: HistoryEntry[], names: ReadonlyMap<string, { name: string }>) {
  const tasks = new Map<string, Task>();
  for (const entry of entries.toSorted((a, b) => a.seq - b.seq)) {
    const { task_event: event, reply_to } = conversationFields(entry);
    const recipient = entry.mention_ids?.[0];
    if (!event || !recipient || entry.mentions?.[0] !== event.to) continue;
    const id = [entry.sender_instance, entry.msg_id, entry.seq].join(':');
    const { status, text } = event;
    if (!reply_to) {
      tasks.set(id, { id, status, description: text, requester_id: entry.sender_agent,
        requester: names.get(entry.sender_agent)?.name ?? entry.sender_agent,
        assignee: event.to, assignee_id: recipient, updates: [] });
      continue;
    }
    const task = tasks.get(reply_to);
    if (!task || task.assignee_id !== entry.sender_agent || task.requester_id !== recipient
      || task.status === 'completed' || task.status === 'declined') continue;
    task.status = status;
    task.updates.push({ id, status, text });
  }
  return [...tasks.values()];
}
