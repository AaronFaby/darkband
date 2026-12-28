import { equalBytes } from '@noble/post-quantum/utils.js';
import { requireBytes } from './crypto/bytes.ts';
import { CertificateValidityError, CLOCK_SKEW, readInstanceCoHosted, readInstanceKind, RevokedCertificateError } from './crypto/identity.ts';
import { ML_DSA_SEED_BYTES, ML_DSA_SIGNATURE_BYTES, sign, verify } from './crypto/mldsa.ts';
import { decodeField, requireInteger, utf8 } from './crypto/pairwise-wire.ts';
import { encode, fields, type Room, type RoomMembership } from './local.ts';

type SignedMembership = { body: string; signature: string };
export type RoomLog = SignedMembership[];
export type RoomInvite = { body: string; signature: string };
export type MembershipAction = 'add' | 'remove' | 'promote' | 'demote';

export const MAX_MEMBERSHIP_ENTRIES = 64;
const CONTEXT = 'asm/v1/membership';
const INVITE_CONTEXT = 'asm/v1/room-invite';
const INVITE_LIFETIME = 86400;
// Genesis may name 64 identities with three-digit historical indexes.
const MAX_BODY_CHARS = 768;
const SIGNATURE_CHARS = Math.ceil(ML_DSA_SIGNATURE_BYTES * 4 / 3);
export const PROJECT_LIST_BYTES = 4 * 1024 * 1024;
export const MAX_PROJECTS = Math.floor((PROJECT_LIST_BYTES - 12) /
  (MAX_MEMBERSHIP_ENTRIES * (MAX_BODY_CHARS + SIGNATURE_CHARS + 32) + 64));
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const histories = new WeakMap<RoomMembership, readonly RoomMembership[]>();
const projects = new WeakMap<Room, { root: Room; creator: number }>();

function signedFields(value: unknown): SignedMembership {
  const { body, signature } = fields(value, 'body', 'signature');
  if (typeof body !== 'string' || body.length > MAX_BODY_CHARS
    || typeof signature !== 'string' || signature.length !== SIGNATURE_CHARS) {
    throw new TypeError('Invalid signed room record size');
  }
  return { body, signature };
}

function entries(log: readonly SignedMembership[]): RoomLog {
  if (!Array.isArray(log) || log.length < 1 || log.length > MAX_MEMBERSHIP_ENTRIES) {
    throw new TypeError('Invalid room membership log length');
  }
  return Array.from(log, signedFields);
}

async function digest(body: Uint8Array<ArrayBuffer>): Promise<string> {
  return encode(new Uint8Array(await crypto.subtle.digest('SHA-256', body)));
}

function member(index: unknown, root: Room): asserts index is number {
  requireInteger(index);
  if (index >= root.peers.length) throw new TypeError('Invalid room member index');
}

export function membershipAgent(root: Room, index: number): number {
  member(index, root);
  return root.peers.findIndex(({ agentId }) => equalBytes(agentId, root.peers[index].agentId));
}

function requireAction(action: unknown): asserts action is MembershipAction {
  if (action !== 'add' && action !== 'remove' && action !== 'promote' && action !== 'demote') {
    throw new TypeError('Invalid room membership action');
  }
}

function roster(root: Room, values: unknown) {
  if (!Array.isArray(values) || values.length < 2 || values.length > root.peers.length) {
    throw new TypeError('A project room requires at least two enrolled members');
  }
  const sorted = Array.from(values, (index: number) => membershipAgent(root, index)).sort((a, b) => a - b);
  if (new Set(sorted).size !== sorted.length) throw new TypeError('Duplicate room member');
  return sorted;
}

function change(prior: Pick<RoomMembership, 'members' | 'admins'>, signer: number, action: MembershipAction, target: number) {
  if (!prior.admins.includes(signer)) throw new Error('Room membership changes require a current room admin');
  const members = new Set(prior.members);
  const admins = new Set(prior.admins);
  if (action === 'add') {
    if (members.has(target)) throw new Error('Agent already belongs to this room');
    members.add(target);
  } else {
    if (!members.has(target)) throw new Error('Agent does not belong to this room');
    if (action === 'remove') {
      members.delete(target);
      admins.delete(target);
    } else if (action === 'promote') {
      if (admins.has(target)) throw new Error('Agent is already a room admin');
      admins.add(target);
    } else if (!admins.delete(target)) {
      throw new Error('Agent is not a room admin');
    }
  }
  if (members.size < 2 || !admins.size) throw new Error('A project room requires at least two members and one admin');
  return { members: [...members].sort((a, b) => a - b), admins: [...admins].sort((a, b) => a - b) };
}

export function membershipAt(room: Room, epoch: number): RoomMembership | undefined {
  if (room.membership) return histories.get(room.membership)?.[epoch - 1];
  if (epoch === 1) return { root: room.id, head: room.id, epoch, members: room.peers.map((_, i) => i), admins: [] };
}

export function memberSince(room: Room, index: number): number | undefined {
  if (!room.membership) return Number.isInteger(index) && room.peers[index] ? 1 : undefined;
  if (!room.membership.members.includes(index)) return;
  const history = histories.get(room.membership);
  if (history) return history.findLastIndex(({ members }) => !members.includes(index)) + 2;
}

export function membershipRoot(room: Room): Room | undefined {
  return projects.get(room)?.root;
}

export async function membershipId(log: readonly SignedMembership[]): Promise<string> {
  const body = log?.[0]?.body;
  if (typeof body !== 'string' || body.length > MAX_BODY_CHARS) throw new TypeError('Invalid room membership genesis');
  return digest(decodeField(body));
}

function recordSigner(body: unknown): number {
  if (typeof body !== 'string' || body.length > MAX_BODY_CHARS) throw new TypeError('Invalid room membership record size');
  const signer: unknown = JSON.parse(decoder.decode(decodeField(body)))?.signer;
  requireInteger(signer);
  return signer;
}

// Use only with a verified log. This returns the actor bound to its last operation.
export function membershipSigner(log: readonly SignedMembership[]): number {
  return recordSigner(log?.at(-1)?.body);
}

async function liveMember(room: Room, index: number, now: number, allowCoHosted = room.allowCoHosted === true,
  allowHumans = room.allowHumans === true) {
  member(index, room);
  const { chain, agentId, instanceId } = room.peers[index];
  const current = await room.trust.verify(chain, agentId, instanceId, now);
  if (current.kind === 'human' && !allowHumans) throw new Error('Room does not permit human participants');
  if ((current.coHosted && !allowCoHosted) || !equalBytes(current.publicKey, room.keys[index])) {
    throw new Error('Current credential does not match the enrolled room member');
  }
  return current;
}

export async function verifyLiveMembers(room: Room, indexes: readonly number[], now: number): Promise<void> {
  requireInteger(now);
  const sequence = room.trust.sequence;
  await Promise.all([...new Set(indexes)].map((index) => liveMember(room, index, now)));
  if (room.trust.sequence !== sequence) throw new Error('Trust changed during room credential verification');
}

export async function verifyLiveAgents(room: Room, indexes: readonly number[], now: number, allowCoHosted = room.allowCoHosted === true,
  allowHumans = room.allowHumans === true) {
  requireInteger(now);
  const sequence = room.trust.sequence;
  const permitsHumans = allowHumans && room.allowHumans === true;
  const agents = new Set(indexes.map((index) => membershipAgent(room, index)));
  const certificates = await Promise.all([...agents].map(async (agent) => {
    if (!permitsHumans && readInstanceKind(room.peers[agent].chain.instance) === 'human') {
      throw new Error('Room does not permit human participants');
    }
    let failure: unknown = new Error('Room requires an independently hosted instance for each member');
    for (let index = agent; index < room.peers.length; index++) {
      if (membershipAgent(room, index) !== agent) continue;
      if (!allowCoHosted && readInstanceCoHosted(room.peers[index].chain.instance)) continue;
      try {
        return await liveMember(room, index, now, allowCoHosted, permitsHumans);
      } catch (error) {
        if (!(error instanceof CertificateValidityError || error instanceof RevokedCertificateError)) throw error;
        failure = error;
      }
    }
    throw failure;
  }));
  if (room.trust.sequence !== sequence) throw new Error('Trust changed during room credential verification');
  return certificates;
}

// Call verifyMembership with the exact pinned prefix before checking current credentials of the new signers.
export async function verifyNewSigners(root: Room, log: readonly SignedMembership[], pinnedLength: number, now: number): Promise<void> {
  requireInteger(pinnedLength);
  const records = entries(log);
  if (root.membership || root.trust.sequence === undefined) throw new Error('Expected the verified root room');
  if (pinnedLength > records.length) throw new RangeError('Pinned room membership exceeds the current log');
  await verifyLiveMembers(root, records.slice(pinnedLength).map(({ body }) => recordSigner(body)), now);
}

export async function verifyMembership(root: Room, log: readonly SignedMembership[], previous?: readonly SignedMembership[]): Promise<Room> {
  const sequence = root.trust.sequence;
  if (root.membership || sequence === undefined) throw new Error('Expected the verified root room');
  const records = entries(log);
  if (previous !== undefined) {
    const pinned = entries(previous);
    if (pinned.length > records.length) throw new Error('Room membership rollback');
    if (pinned.some(({ body, signature }, index) => body !== records[index].body || signature !== records[index].signature)) {
      throw new Error('Conflicting room membership history');
    }
  }
  const history: RoomMembership[] = [];
  const agents = root.peers.map((_, index) => membershipAgent(root, index));
  const coHosted = root.peers.map(({ chain }) => readInstanceCoHosted(chain.instance));
  const humans = root.peers.map(({ chain }) => readInstanceKind(chain.instance) === 'human');
  let allowCoHosted = false;
  let allowHumans = false;
  const expand = (members: readonly number[]) => Object.freeze(agents.flatMap((agent, index) =>
    members.includes(agent) && (allowCoHosted || !coHosted[index]) && (allowHumans || !humans[index]) ? [index] : []));
  const requireEligible = (members: readonly number[]) => {
    if (!allowHumans && members.some((index) => humans[index])) throw new Error('Room does not permit human participants');
    if (!allowCoHosted && new Set(expand(members).map((index) => agents[index])).size !== members.length) {
      throw new Error('Room requires an independently hosted instance for each member');
    }
  };
  let state: Pick<RoomMembership, 'members' | 'admins'>;
  let creator: number;
  let id: string | undefined;
  for (const [index, { body, signature }] of records.entries()) {
    const bytes = decodeField(body);
    const data = JSON.parse(decoder.decode(bytes));
    const epoch = index + 1;
    let canonical;
    if (index === 0) {
      const hasHosting = Object.hasOwn(data ?? {}, 'allowCoHosted');
      const hasHumans = Object.hasOwn(data ?? {}, 'allowHumans');
      const { root: organization, nonce, epoch: statedEpoch, signer, members, allowCoHosted: hosting, allowHumans: participation } =
        fields(data, 'root', 'nonce', 'epoch', 'signer', 'members', ...(hasHosting ? ['allowCoHosted'] : []),
          ...(hasHumans ? ['allowHumans'] : []));
      if (hasHosting && (hosting !== true || root.allowCoHosted !== true)) throw new Error('Invalid project room co-hosting policy');
      if (hasHumans && (participation !== true || root.allowHumans !== true)) throw new Error('Invalid project room human participation policy');
      allowCoHosted = hasHosting;
      allowHumans = hasHumans;
      if (organization !== root.id || statedEpoch !== epoch) throw new Error('Invalid room membership genesis');
      decodeField(nonce, 16);
      member(signer, root);
      const sorted = roster(root, members);
      if (!sorted.includes(agents[signer])) throw new Error('Room creator must be an initial member');
      requireEligible(sorted);
      canonical = { root: organization, nonce, epoch, signer, members: sorted,
        ...(allowCoHosted ? { allowCoHosted: true } : {}), ...(allowHumans ? { allowHumans: true } : {}) };
      creator = signer;
      state = { members: sorted, admins: [agents[signer]] };
    } else {
      const prior = history[index - 1];
      const { root: organization, room, epoch: statedEpoch, previous, signer, action, target } = fields(data,
        'root', 'room', 'epoch', 'previous', 'signer', 'action', 'target');
      if (organization !== root.id || room !== id || statedEpoch !== epoch || previous !== prior.head) {
        throw new Error('Room membership does not extend its signed predecessor');
      }
      member(signer, root);
      member(target, root);
      requireAction(action);
      if (agents[target] !== target) throw new Error('Room membership target must be the original agent index');
      if (action === 'add') requireEligible([target]);
      canonical = { root: organization, room, epoch, previous, signer, action, target };
      state = change(state!, agents[signer], action, target);
    }
    if (!allowCoHosted && coHosted[canonical.signer]) throw new Error('Room membership signer must be independently hosted');
    if (!allowHumans && humans[canonical.signer]) throw new Error('Room does not permit human membership signers');
    if (!equalBytes(bytes, utf8.encode(JSON.stringify(canonical)))) throw new Error('Noncanonical room membership record');
    // Directory keys remain bound to the same identities across renewals. The relay checks live credentials at commit.
    if (!verify(CONTEXT, bytes, decodeField(signature, ML_DSA_SIGNATURE_BYTES), root.keys[canonical.signer])) {
      throw new Error('Invalid room membership signature');
    }
    const head = await digest(bytes);
    id ??= head;
    history.push(Object.freeze({
      root: root.id, epoch, head, members: expand(state.members), admins: expand(state.admins),
    }));
  }
  if (root.trust.sequence !== sequence) throw new Error('Trust changed during room membership verification');
  const membership = history.at(-1)!;
  const room = { ...root, id: id!, membership, allowCoHosted, allowHumans };
  projects.set(room, { root, creator: creator! });
  histories.set(membership, history);
  return room;
}

function signedRecord(root: Room, signer: number, body: object, seed: Uint8Array, context = CONTEXT): SignedMembership {
  const bytes = utf8.encode(JSON.stringify(body));
  const signature = sign(context, bytes, seed);
  if (!verify(context, bytes, signature, root.keys[signer])) throw new Error('Signing seed does not match the room member');
  return { body: encode(bytes), signature: encode(signature) };
}

function invitationBody(room: Room, inviter: number, recipient: number, iat: number) {
  const membership = room.membership;
  const project = projects.get(room);
  if (!project || !membership) throw new Error('Expected a verified project room');
  member(inviter, room);
  member(recipient, room);
  if (!membership.members.includes(inviter) || !membership.admins.includes(inviter)
    && (inviter === recipient || !equalBytes(room.peers[inviter].agentId, room.peers[recipient].agentId))) {
    throw new Error('Room invitation requires a current room admin or member of the same agent');
  }
  if (!membership.members.includes(recipient)) throw new Error('Room invitation requires a current room member');
  requireInteger(iat);
  const exp = iat + INVITE_LIFETIME;
  requireInteger(exp);
  return { root: membership.root, creator: project.creator, room: room.id, head: membership.head, epoch: membership.epoch, inviter, recipient, iat, exp };
}

export async function createRoomInvite(room: Room, inviter: number, recipient: number, now: number, seed: Uint8Array): Promise<RoomInvite> {
  const body = invitationBody(room, inviter, recipient, now);
  requireBytes(seed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const signingSeed = new Uint8Array(seed);
  try {
    await verifyLiveMembers(room, [inviter, recipient], now);
    return signedRecord(room, inviter, body, signingSeed, INVITE_CONTEXT);
  } finally {
    signingSeed.fill(0);
  }
}

export async function verifyRoomInvite(room: Room, invite: unknown, recipient: number, now: number): Promise<void> {
  requireInteger(now);
  const { body, signature } = signedFields(invite);
  const bytes = decodeField(body);
  const input = fields(JSON.parse(decoder.decode(bytes)), 'root', 'creator', 'room', 'head', 'epoch', 'inviter', 'recipient', 'iat', 'exp');
  const { inviter, iat } = input;
  member(inviter, room);
  requireInteger(iat);
  if (input.recipient !== recipient) throw new Error('Room invitation is for a different member');
  const expected = invitationBody(room, inviter, recipient, iat);
  if (input.head !== expected.head || input.epoch !== expected.epoch) throw new Error('Room invitation does not match the current membership head');
  if (!equalBytes(bytes, utf8.encode(JSON.stringify(expected)))) throw new Error('Invalid canonical room invitation');
  if (iat - now > CLOCK_SKEW || now >= expected.exp) throw new Error('Room invitation is outside its validity interval');
  if (!verify(INVITE_CONTEXT, bytes, decodeField(signature, ML_DSA_SIGNATURE_BYTES), room.keys[inviter])) {
    throw new Error('Invalid room invitation signature');
  }
  await verifyLiveMembers(room, [inviter, recipient], now);
}

export async function createRoom(root: Room, caller: number, members: readonly number[], seed: Uint8Array,
  allowCoHosted = false, allowHumans = false): Promise<RoomLog> {
  if (typeof allowCoHosted !== 'boolean') throw new TypeError('Invalid project room co-hosting policy');
  if (typeof allowHumans !== 'boolean') throw new TypeError('Invalid project room human participation policy');
  const agent = membershipAgent(root, caller);
  const sorted = roster(root, members);
  if (!sorted.includes(agent)) throw new Error('Room creator must be an initial member');
  const nonce = encode(crypto.getRandomValues(new Uint8Array(16)));
  const log = [signedRecord(root, caller, {
    root: root.id, nonce, epoch: 1, signer: caller, members: sorted,
    ...(allowCoHosted ? { allowCoHosted: true } : {}), ...(allowHumans ? { allowHumans: true } : {}),
  }, seed)];
  await verifyMembership(root, log);
  return log;
}

export async function changeRoom(root: Room, log: readonly SignedMembership[], caller: number, action: MembershipAction,
  target: number, seed: Uint8Array): Promise<RoomLog> {
  const records = entries(log);
  if (records.length === MAX_MEMBERSHIP_ENTRIES) throw new Error('Room membership log is full');
  const agent = membershipAgent(root, caller);
  target = membershipAgent(root, target);
  requireAction(action);
  requireBytes(seed, ML_DSA_SEED_BYTES, 'ML-DSA private seed');
  const signingSeed = new Uint8Array(seed);
  try {
    const current = await verifyMembership(root, records);
    const prior = current.membership!;
    if (!prior.admins.includes(caller)) throw new Error('Room membership changes require a current room admin');
    if (action === 'add' && !current.allowHumans && readInstanceKind(root.peers[target].chain.instance) === 'human') {
      throw new Error('Room does not permit human participants');
    }
    if (action === 'add' && !current.allowCoHosted && root.peers.every(({ chain }, index) =>
      membershipAgent(root, index) !== target || readInstanceCoHosted(chain.instance))) {
      throw new Error('Room requires an independently hosted instance for each member');
    }
    const anchors = (members: readonly number[]) => [...new Set(members.map((index) => membershipAgent(root, index)))];
    change({ members: anchors(prior.members), admins: anchors(prior.admins) }, agent, action, target);
    const body = { root: root.id, room: current.id, epoch: prior.epoch + 1, previous: prior.head, signer: caller, action, target };
    return [...records, signedRecord(root, caller, body, signingSeed)];
  } finally {
    signingSeed.fill(0);
  }
}
