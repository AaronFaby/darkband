import { allowsTaskChange, deadline, type TaskOptions } from '../web/task-format.js';
import type { HistoryEntry } from '../src/history.ts';
import { conversationFields, type TaskStatus } from './conversation.ts';

type Update = { id: string; status: TaskStatus; text: string; to?: string };
type Task = TaskOptions & {
  deadline?: ReturnType<typeof deadline>; blocked_by?: TaskStatus | 'missing';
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
    const { status, text, to, ...options } = event;
    if (!reply_to) {
      if (options.after && Number(options.after.split(':')[2]) >= entry.seq) continue;
      tasks.set(id, { ...options, id, status, description: text, requester_id: entry.sender_agent,
        requester: names.get(entry.sender_agent)?.name ?? entry.sender_agent,
        assignee: to, assignee_id: recipient, updates: [] });
      continue;
    }
    const task = tasks.get(reply_to);
    if (!task || task.status === 'completed' || task.status === 'declined') continue;
    if (!allowsTaskChange(status, entry.sender_agent, recipient, task.requester_id, task.assignee_id)) continue;
    if (status === 'reassigned') {
      task.assignee_id = recipient;
      task.assignee = to;
      task.status = 'assigned';
      task.updates.push({ id, status, text, to });
    } else {
      task.status = status;
      task.updates.push({ id, status, text });
    }
  }
  for (const task of tasks.values()) {
    if (task.status === 'completed' || task.status === 'declined') continue;
    const timing = deadline(task.due);
    if (timing) task.deadline = timing;
    if (task.after) {
      const prior = tasks.get(task.after);
      if (prior?.status !== 'completed') task.blocked_by = prior?.status ?? 'missing';
    }
  }
  return [...tasks.values()];
}
