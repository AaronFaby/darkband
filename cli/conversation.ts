// These are conventions inside the existing encrypted payload, never sender credentials.
export const emojis = ['👍', '❤️', '😂', '🎉', '👀', '✅'];
export type Reaction = { target: string; emoji: string; active: boolean };

export function validTarget(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 62) return false;
  const fields = value.split(':');
  return fields.length === 3 && fields.slice(0, 2).every(id =>
    id.length === 22 && Buffer.from(id, 'base64url').toString('base64url') === id)
    && /^[1-9]\d{0,15}$/.test(fields[2]) && Number.isSafeInteger(Number(fields[2]));
}

export function validReaction(value: unknown): value is Reaction {
  if (!value || typeof value !== 'object' || Object.keys(value).length !== 3) return false;
  const { target, emoji, active } = value as Reaction;
  return validTarget(target) && emojis.includes(emoji) && typeof active === 'boolean';
}

export function reactionText({ target, emoji, active }: Reaction) {
  return JSON.stringify({ darkband: 'reaction/v1', target, emoji, active });
}

export const taskStatuses = ['assigned', 'accepted', 'in_progress', 'blocked', 'completed', 'declined'] as const;
export type TaskStatus = typeof taskStatuses[number];

export function validTask(status: unknown, to: unknown, reply?: string): status is TaskStatus {
  return typeof to === 'string' && /^[a-z][a-z0-9-]{0,20}$/.test(to) && to !== 'everyone'
    && taskStatuses.some(value => value === status)
    && (status === 'assigned' ? reply === undefined : validTarget(reply));
}

export function taskText(status: TaskStatus, text: string) {
  if (!text.trim()) throw new Error('A task requires a description or update on stdin');
  return '[task:' + status + ']\n' + text;
}

type ConversationFields = {
  reply_to?: string;
  reaction?: Reaction;
  task_event?: { status: TaskStatus; to: string; text: string };
};

export function conversationFields(record: { type?: string; body?: unknown; attachments?: readonly unknown[]; files_declined?: boolean }): ConversationFields {
  const { type, body } = record;
  if (type === 'text/plain' && typeof body === 'string') {
    const reply = /^\[reply:([^\]\n]{1,62})\]\n/.exec(body);
    const reply_to = validTarget(reply?.[1]) ? reply[1] : undefined;
    const content = reply_to ? body.slice(reply![0].length) : body;
    const header = /^@([a-z][a-z0-9-]{0,20}) \[task:([a-z_]{1,16})\]\n/.exec(content);
    if (header && validTask(header[2], header[1], reply_to)) {
      const text = content.slice(header[0].length);
      if (text.trim()) return { ...(reply_to && { reply_to }), task_event: { status: header[2], to: header[1], text } };
    }
    if (reply_to) return { reply_to };
  }
  if (type === 'application/json' && body && typeof body === 'object' && 'darkband' in body
      && body.darkband === 'reaction/v1' && !record.attachments?.length && !record.files_declined) {
    const { darkband, ...reaction } = body;
    if (validReaction(reaction)) return { reaction };
  }
  return {};
}
