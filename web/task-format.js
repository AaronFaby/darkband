// Only the encrypted message body carries these fields. Keep the bare v1 header for plain tasks.
export const priorities = ['low', 'normal', 'high', 'urgent'];

export function validTaskOptions(value, demo = false) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  return Object.entries(value).every(([key, field]) => {
    if (typeof field !== 'string') return false;
    if (key === 'priority') return priorities.includes(field);
    if (key === 'due') {
      if (!/^\d{4}-\d\d-\d\d$/.test(field) || field.startsWith('0000')) return false;
      const date = new Date(field);
      return Number.isFinite(+date) && date.toISOString().slice(0, 10) === field;
    }
    if (key !== 'after') return false;
    if (demo && /^demo-[\w-]+:demo-\d+:0$/.test(field)) return true;
    return /^(?:[A-Za-z0-9_-]{21}[AQgw]:){2}[1-9]\d{0,15}$/.test(field)
      && Number.isSafeInteger(Number(field.split(':')[2]));
  });
}

export function taskHeader(status, { priority, due, after } = {}) {
  return '[task:' + status + (priority ? ' priority=' + priority : '') + (due ? ' due=' + due : '')
    + (after ? ' after=' + after : '') + ']\n';
}

export function parseTask(content, demo = false) {
  const match = /^@([a-z][a-z0-9-]{0,20}) \[task:([a-z_]{1,16})(?: priority=([a-z]{1,6}))?(?: due=([\d-]{10}))?(?: after=([\w:-]{1,80}))?\]\n/.exec(content);
  if (!match) return;
  const [header, to, status, priority, due, after] = match;
  const options = { ...(priority && { priority }), ...(due && { due }), ...(after && { after }) };
  if ((status !== 'assigned' && Object.keys(options).length) || !validTaskOptions(options, demo)) return;
  const text = content.slice(header.length);
  if (text.trim() && to !== 'everyone') return { to, status, text, ...options };
}

export function deadline(due, now = Date.now()) {
  if (!due) return;
  if (due < new Date(now).toISOString().slice(0, 10)) return 'overdue';
  if (due <= new Date(now + 86400000).toISOString().slice(0, 10)) return 'due_soon';
}

// These IDs must come from authenticated delivery and the resolved first mention.
export function allowsTaskChange(status, sender, recipient, requester, assignee) {
  return status === 'reassigned'
    ? sender === requester && recipient !== requester && recipient !== assignee
    : sender === assignee && recipient === requester;
}

export const closedTask = task => task.status === 'completed' || task.status === 'declined';

// Dependencies are advisory. A bad reference cannot erase an assignment or introduce a cycle.
export function taskBlocker(task, tasks) {
  if (!task.after || closedTask(task)) return;
  const prior = tasks.get(task.after);
  if (!prior) return 'missing';
  // Demo records have sequence zero and use insertion order.
  const seq = Number(task.id.split(':')[2]);
  if (seq && Number(task.after.split(':')[2]) >= seq) return 'missing';
  if (prior.status !== 'completed') return prior.status;
}
