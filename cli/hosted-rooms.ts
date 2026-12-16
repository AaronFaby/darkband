import type { DatabaseSync } from 'node:sqlite';
import { CertificateValidityError, RevokedCertificateError } from '../src/crypto/identity.ts';
import { ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { directoryMembers } from '../src/directory.ts';
import { decode, encode, fields, type Room } from '../src/local.ts';
import { changeRoom, createRoom, createRoomInvite, membershipAgent, verifyLiveAgents, verifyMembership, verifyNewSigners, verifyRoomInvite,
  type RoomLog } from '../src/membership.ts';
import { directoryAgents } from './hosted-admin.ts';
import type { HostedEnrollment } from './hosted-agent.ts';
import { nowSeconds, requireAlias, type PinnedRoom } from './provision.ts';
import { discoverHostedRooms, listedProject, pinHostedProject, post, prepareProject, refill, RelayResponseError, rememberProject,
  requireOperational, resolveHostedRoot, type HostedRoot, type ProjectRoom } from './relay.ts';
import { metadata, readDocument, setMetadata, transaction, writeDocument } from './state.ts';

type RoomChange = 'add' | 'remove' | 'promote' | 'demote';

function agentIndexes(root: HostedRoot): Map<string, number> {
  const agents = directoryAgents(directoryMembers(root.directory));
  return new Map([...agents.values()].map(({ name, index }) => [name, index]));
}

function requireRoomAgent(agents: ReadonlyMap<string, number>, name: string): number {
  const index = agents.get(name);
  if (index === undefined) throw new Error('Choose a configured organization role or named agent');
  return index;
}

async function publishMembership(root: HostedRoot, room: Room, log: RoomLog): Promise<void> {
  const { ok, id, epoch } = fields(await post(root, 'membership', { log }), 'ok', 'id', 'epoch');
  if (ok !== true || id !== room.id || epoch !== room.membership?.epoch) throw new Error('Invalid room publication response');
}

async function pinProject(db: DatabaseSync, root: HostedRoot, project: ProjectRoom, alias: string): Promise<void> {
  await refill(db, pinHostedProject(db, root, project, alias));
}

export async function listHostedRooms(db: DatabaseSync, enrollment: HostedEnrollment, json: boolean): Promise<void> {
  const root = await resolveHostedRoot(db, enrollment);
  const projects = await discoverHostedRooms(root);
  const pinned = new Map((db.prepare('SELECT id, alias, cursor FROM rooms').all() as unknown as PinnedRoom[])
    .map((row) => [row.id, row]));
  const view = [{ room: root.room, seq: null as number | null }];
  for (const [id, project] of projects) {
    try {
      if (project instanceof Error) throw project;
      const pin = pinned.get(id);
      if (pin) {
        await rememberProject(db, root, project);
        pin.cursor = Number(db.prepare('SELECT cursor FROM rooms WHERE id = ?').get(id)?.cursor ?? 0);
      }
      view.push(project);
    } catch {
      console.error(`Unable to verify listed project room${id ? ` ${id}` : ''}. Ask a room administrator for a current invitation`);
    }
  }
  const agents = directoryAgents(directoryMembers(root.directory));
  const roleNames = (indices: readonly number[]) => [...new Set(indices.map((index) =>
    agents.get(encode(root.room.peers[index].agentId))!.name))];
  const records = view.map(({ room, seq }) => ({
    id: room.id, alias: pinned.get(room.id)?.alias ?? null,
    roles: roleNames(room.membership?.members ?? room.peers.map((_, index) => index)),
    admins: roleNames(room.membership?.admins ?? []), epoch: room.membership?.epoch ?? 1,
    allow_co_hosted: room.allowCoHosted === true,
    ...(room.allowHumans ? { allow_humans: true } : {}),
    head: room.membership?.head ?? null, seq, cursor: pinned.get(room.id)?.cursor ?? null,
  }));
  if (json) console.log(JSON.stringify(records));
  else for (const record of records) {
    console.log(`${record.alias ?? '(unpinned)'} ${record.id} epoch=${record.epoch} seq=${record.seq ?? '-'} ${record.roles.join(',')} ${record.allow_co_hosted ? 'co-hosted allowed' : 'independent only'}${record.allow_humans ? ', humans allowed' : ''}`);
  }
}

export async function createHostedRoom(db: DatabaseSync, enrollment: HostedEnrollment, alias: string, names: string,
  allowCoHosted = false, allowHumans = false): Promise<void> {
  requireAlias(alias);
  const root = await resolveHostedRoot(db, enrollment);
  if (allowCoHosted && !root.room.allowCoHosted) throw new Error('This organization does not allow co-hosted instances');
  if (allowHumans && !root.room.allowHumans) throw new Error('This organization does not allow human identities');
  const agents = agentIndexes(root);
  const members = names.split(',').map((name) => requireRoomAgent(agents, name)).sort((a, b) => a - b);
  if (!members.includes(membershipAgent(root.room, root.own))) throw new Error('The room members must include the creator');
  const key = `hosted:room-create:${alias}`;
  let log = metadata<RoomLog>(db, key);
  const retry = log !== undefined;
  if (!log) {
    await verifyLiveAgents(root.room, members, nowSeconds(), allowCoHosted, allowHumans);
    const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
    try {
      const created = await createRoom(root.room, root.own, members, seed, allowCoHosted, allowHumans);
      log = transaction(db, () => {
        requireOperational(root);
        const saved = metadata<RoomLog>(db, key);
        if (saved) return saved;
        if (db.prepare('SELECT 1 FROM rooms WHERE alias = ?').get(alias)) throw new Error('Room alias is already pinned');
        setMetadata(db, key, created);
        return created;
      });
    } finally {
      seed.fill(0);
    }
  }
  const room = await verifyMembership(root.room, log);
  if ((room.allowCoHosted === true) !== allowCoHosted) throw new Error('Room alias already has a creation request with a different hosting policy');
  if ((room.allowHumans === true) !== allowHumans) throw new Error('Room alias already has a creation request with a different human membership policy');
  const createdRoles = [...new Set(room.membership!.members.map((index) => membershipAgent(root.room, index)))].sort((a, b) => a - b);
  if (JSON.stringify(createdRoles) !== JSON.stringify(members)) {
    throw new Error('Room alias already has a creation request with different members');
  }
  let project = retry ? (await discoverHostedRooms(root)).get(room.id) : undefined;
  if (project instanceof Error) throw project;
  const pinned = db.prepare('SELECT id FROM rooms WHERE alias = ?').get(alias);
  if (pinned && pinned.id !== room.id) throw new Error('Room alias is already pinned');
  if (!project) {
    try {
      await publishMembership(root, room, log);
    } catch (error) {
      if (error instanceof RelayResponseError && ((error.status === 403 && error.code === 'invalid_member')
        || (error.status === 409 && error.code === 'project_directory_full'))) {
        transaction(db, () => {
          if (JSON.stringify(metadata<RoomLog>(db, key)) !== JSON.stringify(log)
            || db.prepare('SELECT 1 FROM rooms WHERE id = ? OR alias = ?').get(room.id, alias)) return;
          db.prepare('DELETE FROM metadata WHERE name = ?').run(key);
        });
      }
      throw error;
    }
    project = { room, log, seq: 0 };
  } else {
    await verifyMembership(root.room, project.log, log);
    await verifyNewSigners(root.room, project.log, log.length, nowSeconds());
  }
  await pinProject(db, root, project, alias);
  console.log(project.room.id);
}

export async function acceptHostedRoom(db: DatabaseSync, enrollment: HostedEnrollment, source: string, alias: string) {
  requireAlias(alias);
  const { id, invite } = fields(readDocument(source), 'id', 'invite');
  if (typeof id !== 'string') throw new Error('Invalid project room ID');
  decode(id, 32);
  const root = await resolveHostedRoot(db, enrollment);
  const project = listedProject(await discoverHostedRooms(root), id);
  await verifyRoomInvite(project.room, invite, root.own, nowSeconds());
  await pinProject(db, root, project, alias);
}

export async function inviteHostedRoom(db: DatabaseSync, enrollment: HostedEnrollment, alias: string, instance: string, out: string) {
  const row = db.prepare('SELECT id FROM rooms WHERE alias = ?').get(alias);
  if (!row) throw new Error('No room is pinned under that alias');
  const root = await resolveHostedRoot(db, enrollment);
  if (row.id === root.room.id) throw new Error('Room invitations require a project room');
  const project = listedProject(await discoverHostedRooms(root), String(row.id));
  const anchor = agentIndexes(root).get(instance);
  const { members, admins } = project.room.membership!;
  const candidates = anchor === undefined ? [root.room.peers.findIndex(({ instanceId }) => encode(instanceId) === instance)]
    : members.filter((index) => membershipAgent(root.room, index) === anchor);
  if (candidates[0] === -1) throw new Error('Choose a configured organization role, named agent or instance ID');
  if (candidates.length === 0) throw new Error('Room invitation requires a current room member');
  const targets = anchor === undefined || admins.includes(root.own) ? candidates : candidates.filter((index) => index !== root.own);
  await rememberProject(db, root, project);
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  try {
    let invite;
    let failure;
    for (const target of targets.length ? targets : candidates) {
      try {
        invite = await createRoomInvite(project.room, root.own, target, nowSeconds(), seed);
        break;
      } catch (error) {
        if (!(error instanceof CertificateValidityError || error instanceof RevokedCertificateError)) throw error;
        failure = error;
      }
    }
    if (!invite) throw failure;
    transaction(db, () => {
      requireOperational(prepareProject(db, root, project));
      writeDocument(out, { id: project.room.id, invite });
    });
  } finally {
    seed.fill(0);
  }
}

export async function changeHostedRoom(db: DatabaseSync, enrollment: HostedEnrollment, alias: string, name: string, action: RoomChange) {
  const row = db.prepare('SELECT id FROM rooms WHERE alias = ?').get(alias);
  if (!row) throw new Error('No room is pinned under that alias');
  const root = await resolveHostedRoot(db, enrollment);
  const target = requireRoomAgent(agentIndexes(root), name);
  if (row.id === root.room.id) throw new Error('Membership changes require a project room');
  const project = listedProject(await discoverHostedRooms(root), String(row.id));
  await rememberProject(db, root, project);
  const { members, admins } = project.room.membership!;
  if (!admins.includes(root.own)) throw new Error('Only a room administrator can change membership');
  const hasMember = members.some((index) => membershipAgent(root.room, index) === target);
  const hasAdmin = admins.some((index) => membershipAgent(root.room, index) === target);
  if ((action === 'add' && hasMember) || (action === 'remove' && !hasMember) || (action === 'promote' && hasAdmin)
    || (action === 'demote' && hasMember && !hasAdmin)) return;
  if (action === 'add' || action === 'promote') await verifyLiveAgents(project.room, [target], nowSeconds());
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  try {
    const log = await changeRoom(root.room, project.log, root.own, action, target, seed);
    const room = await verifyMembership(root.room, log, project.log);
    await publishMembership(root, room, log);
    await rememberProject(db, root, { room, log, seq: project.seq });
  } finally {
    seed.fill(0);
  }
}
