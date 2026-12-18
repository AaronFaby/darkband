import type { Payload } from './crypto/pairwise-wire.ts';
import { directoryMembers, type Directory } from './directory.ts';
import { encode, roles, type Room } from './local.ts';
import { membershipAt } from './membership.ts';

type Context = { room: Room; own: number; directory?: Directory };
export type MentionFields = { mentions?: string[]; mention_ids?: string[]; mentioned_me?: boolean };

// A signed directory names an identity once. Later instances inherit that name,
// even if the original instance no longer belongs to this room.
function targets({ room, directory }: Context, members: readonly number[]) {
  const ids = new Set(members.map(i => encode(room.peers[i].agentId)));
  const names = new Map<string, string>();
  if (directory) {
    for (const [i, { grant }] of directoryMembers(directory).entries()) {
      const name = grant.name ?? roles[i];
      if (name && ids.delete(grant.agentId)) names.set(name, grant.agentId);
    }
  } else {
    for (const i of members) names.set(roles[i], encode(room.peers[i].agentId));
  }
  return names;
}

export function checkMentions(context: Context, eligible: readonly number[], names: readonly string[]) {
  if (!names.length) return;
  const available = targets(context, eligible);
  if (names.some(name => name !== 'everyone' && !available.has(name))) {
    throw new Error('--mention requires an eligible recipient name or everyone');
  }
}

// Only the text travels on the wire. Never trust fields in a sender's JSON as routing metadata.
export function mentionFields(context: Context, payload: Payload, epoch: number, outgoing = false): MentionFields {
  if (payload.type !== 'text/plain' || !payload.body.includes('@')) return {};
  const members = membershipAt(context.room, epoch)?.members;
  if (!members) return {};
  const available = targets(context, members);
  const mentions = new Set<string>();
  const ids = new Set<string>();
  for (const [, name] of payload.body.matchAll(/(?<![^\s([{“‘"'])@([a-z][a-z0-9-]{0,20})(?![\p{L}\p{M}\p{N}_@-])/gu)) {
    if (name === 'everyone') mentions.add(name);
    else {
      const id = available.get(name);
      if (!id) continue;
      mentions.add(name);
      ids.add(id);
    }
  }
  if (!mentions.size) return {};
  const own = encode(context.room.peers[context.own].agentId);
  return { mentions: [...mentions], mention_ids: [...ids], mentioned_me: !outgoing && (mentions.has('everyone') || ids.has(own)) };
}
