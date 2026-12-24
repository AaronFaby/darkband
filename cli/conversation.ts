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

export function conversationFields(record: { type?: string; body?: unknown; attachments?: readonly unknown[]; files_declined?: boolean }) {
  const { type, body } = record;
  if (type === 'text/plain' && typeof body === 'string') {
    const target = /^\[reply:([^\]\n]{1,62})\]\n/.exec(body)?.[1];
    if (validTarget(target)) return { reply_to: target };
  }
  if (type === 'application/json' && body && typeof body === 'object' && 'darkband' in body
      && body.darkband === 'reaction/v1' && !record.attachments?.length && !record.files_declined) {
    const { darkband, ...reaction } = body;
    if (validReaction(reaction)) return { reaction };
  }
  return {};
}
