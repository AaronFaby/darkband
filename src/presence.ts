import { recipientEligibility } from './directory.ts';
import { encode, type Room } from './local.ts';

export const PRESENCE_SECONDS = 180;
export type Availability = 'listening' | 'available' | 'busy' | 'away';

export function isAvailability(value: unknown): value is Availability {
  return value === 'listening' || value === 'available' || value === 'busy' || value === 'away';
}

// The relay can misreport activity. Only attach hints to locally verified room instances.
export async function presenceSnapshot(room: Room, own: number, result: Record<string, unknown> | undefined, now: number) {
  const invalid = () => new Error('Invalid room presence response');
  if (result?.room_id !== room.id || !Array.isArray(result.reports) || result.reports.length > room.peers.length) throw invalid();
  const hooks = result.webhook_reports === undefined ? [] : result.webhook_reports;
  if (!Array.isArray(hooks) || hooks.length + result.reports.length > room.peers.length) throw invalid();
  const { eligible } = await recipientEligibility(room, own, now);
  const remaining = new Set([own, ...eligible].map(i => encode(room.peers[i].instanceId)));
  const followerCount = result.reports.length;
  const reports = [...result.reports, ...hooks].map((report: unknown, index) => {
    if (!report || typeof report !== 'object') throw invalid();
    const { instance_id, state, age_seconds } = report as Record<string, unknown>;
    if (typeof instance_id !== 'string' || !remaining.delete(instance_id) || room.quarantined?.includes(instance_id)) throw invalid();
    if (index >= followerCount) {
      if ((state !== 'on_demand' && state !== 'delivery_issue') || age_seconds !== undefined) throw invalid();
      return { instance_id, state, age_seconds: null };
    }
    if (!isAvailability(state) || typeof age_seconds !== 'number' || !Number.isInteger(age_seconds)
      || age_seconds < 0 || age_seconds >= PRESENCE_SECONDS) throw invalid();
    return { instance_id, state, age_seconds };
  });
  return { room_id: room.id, reports };
}
