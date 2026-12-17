import { decode, encode, fields, type Room } from '../../src/local.ts';
import { membershipId, verifyMembership, verifyNewSigners, verifyRoomInvite, type RoomLog } from '../../src/membership.ts';
import { AccessDenied } from './access.ts';
import { type Context, MessageError, type MessageState, nowSeconds, positiveSequence, post, requireCurrent } from './room-state.ts';

export type ProjectPin = { alias: string; log: RoomLog; messages: MessageState };
type Listing = Map<string, RoomLog | undefined>;

export class ProjectUnavailable extends MessageError {
  constructor(message = 'This project room is unavailable. Ask a room administrator for a current invitation.') {
    super(message, 503);
  }
}

export function projectIdentifier(value: unknown, length: number) {
  try {
    if (typeof value !== 'string') throw new TypeError();
    decode(value, length);
    return value;
  } catch {
    throw new MessageError('Invalid request');
  }
}

export function projectAgent(room: Room, value: unknown) {
  const agent = projectIdentifier(value, 16);
  const index = room.peers.findIndex(({ agentId }) => encode(agentId) === agent);
  if (index < 0) throw new MessageError('Choose an enrolled organization identity.');
  return index;
}

export async function publishMembership(root: Context, room: Room, log: RoomLog) {
  const { ok, id, epoch } = fields(await post(root, 'membership', { log }), 'ok', 'id', 'epoch');
  if (ok !== true || id !== room.id || epoch !== room.membership!.epoch) throw new Error('Invalid room publication response');
}

export async function projectListing(root: Context): Promise<Listing> {
  try {
    const { rooms } = fields(await post(root, 'rooms', {}), 'rooms');
    if (!Array.isArray(rooms)) throw new Error('Invalid relay room listing');
    const projects: Listing = new Map();
    for (const entry of rooms) {
      let id: string;
      try {
        if (!Array.isArray(entry?.log)) continue;
        id = await membershipId(entry.log);
      } catch {
        continue;
      }
      projects.set(id, !projects.has(id) && Object.keys(entry).length === 2 && (entry.seq === 0 || positiveSequence(entry.seq))
        ? entry.log as RoomLog : undefined);
    }
    requireCurrent(root);
    return projects;
  } catch (error) {
    root.access.signal.throwIfAborted();
    if (error instanceof AccessDenied) throw error;
    throw new ProjectUnavailable('Unable to verify the project room list. Try again shortly.');
  }
}

export async function verifiedProject(root: Context, listing: Listing, id: string, pin?: Pick<ProjectPin, 'log'>, invited = false) {
  const log = listing.get(id);
  if (!log) throw new ProjectUnavailable();
  try {
    const room = await verifyMembership(root.room, log, pin?.log);
    if (room.id !== id || room.allowHumans !== true || !room.membership?.members.includes(root.own)) throw new ProjectUnavailable();
    if (!invited) await verifyNewSigners(root.room, log, pin?.log.length ?? 0, nowSeconds());
    requireCurrent(root);
    return { room, log };
  } catch (error) {
    root.access.signal.throwIfAborted();
    if (error instanceof AccessDenied) throw error;
    throw new ProjectUnavailable('Unable to verify current project membership. Ask a room administrator for a current invitation.');
  }
}

export function readProjectInvite(value: unknown) {
  try {
    const { id, invite } = fields(value, 'id', 'invite');
    if (typeof id !== 'string') throw new TypeError();
    decode(id, 32);
    return { id, invite };
  } catch {
    throw new MessageError('Choose a valid Darkband project invitation.');
  }
}

export async function verifyProjectInvite(root: Context, project: Awaited<ReturnType<typeof verifiedProject>>, invite: unknown) {
  try {
    await verifyRoomInvite(project.room, invite, root.own, nowSeconds());
  } catch {
    throw new MessageError('Use a current project invitation issued for this browser profile.');
  }
  requireCurrent(root);
}
