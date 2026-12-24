import type { DatabaseSync } from 'node:sqlite';
import { directoryMembers } from '../src/directory.ts';
import { encode, readRoomManifest } from '../src/local.ts';
import { presenceSnapshot } from '../src/presence.ts';
import { directoryAgents } from './hosted-admin.ts';
import { nowSeconds, requireAlias, type Enrollment } from './provision.ts';
import { post, requireOperational, resolveRoom } from './relay.ts';
import { pinnedRoom } from './send.ts';

export async function readPresence(db: DatabaseSync, enrollment: Enrollment, alias: string) {
  requireAlias(alias);
  const context = await resolveRoom(db, pinnedRoom(db, alias), enrollment);
  const { room, own, directory, manifest } = context;
  const snapshot = await presenceSnapshot(room, own, await post(context, 'presence', {}), nowSeconds());
  requireOperational(context);
  const names = directoryAgents(directory ? directoryMembers(directory) : readRoomManifest(manifest).data.members);
  const byInstance = new Map(room.peers.map(peer => {
    const agent = encode(peer.agentId);
    return [encode(peer.instanceId), names.get(agent)?.name ?? agent];
  }));
  return { ...snapshot, reports: snapshot.reports.map(report => ({ ...report, name: byInstance.get(report.instance_id)! })) };
}
