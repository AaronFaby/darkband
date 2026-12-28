import type { DatabaseSync } from 'node:sqlite';
import { requireAgentName } from '../src/local.ts';
import { downloadBackup } from './backup.ts';
import { approveEnrollment, changeDashboardAccess, createInvitation, currentDashboard, dashboardInvite,
  dashboardRoster, denyEnrollment, saveDeviceName } from './hosted-admin.ts';
import { responseJSON } from './http.ts';
import { compatibility, isReleaseVersion, version } from './version.ts';
import { WebClientError } from './web-client.ts';

export async function relayHealth(relay: string) {
  try {
    const response = await fetch(relay + '/health', { redirect: 'error', signal: AbortSignal.timeout(5000) });
    const { ok, version, compatibility } = await responseJSON(response, 4096);
    if (response.ok && ok === true && typeof version === 'string' && (version === 'dev' || isReleaseVersion(version))
      && typeof compatibility === 'number' && Number.isSafeInteger(compatibility) && compatibility > 0) {
      return { version, compatibility };
    }
  } catch { /* Relay availability does not determine local directory validity. */ }
  return null;
}

export function dashboardClient(db: DatabaseSync, organization: { relay: string; masterHash: string }, active: () => boolean) {
  let reviewed: Awaited<ReturnType<typeof dashboardRoster>> | undefined;
  return async (action: string, input: unknown) => {
    const invalid = new WebClientError('Invalid administration request.');
    const stale = new WebClientError('Refresh and review the current directory and invitation status before continuing.', 409);
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw invalid;
    const fields = input as Record<string, unknown>;
    const count = Object.keys(fields).length;
    if (action === 'snapshot') {
      if (count) throw invalid;
      reviewed = undefined;
      const [snapshot, health] = await Promise.all([dashboardRoster(db, active), relayHealth(organization.relay)]);
      const { view } = snapshot;
      if (view.masterHash !== organization.masterHash || view.relay !== organization.relay) throw stale;
      if (!view.blocked && currentDashboard(db, snapshot.directory)) reviewed = snapshot;
      else if (!view.blocked) throw stale;
      return { ...view, version, compatibility, health };
    }

    const { revision, kind, name, coHosted, instance, agent, fingerprint } = fields;
    const snapshot = reviewed;
    if (!snapshot || revision !== snapshot.view.revision) throw stale;
    const { view, directory, fingerprints } = snapshot;
    function guard() {
      if (!active() || !currentDashboard(db, directory)) throw stale;
      return true;
    }
    guard();
    if (action === 'device-name') {
      if (count !== 3 || typeof instance !== 'string' || typeof name !== 'string') throw invalid;
      const entry = view.instances.find(item => item.instance_id === instance);
      if (!entry) throw stale;
      const label = name.trim().normalize('NFC');
      if (label.length > 48 || !name.isWellFormed() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(name)) {
        throw new WebClientError('Use up to 48 characters without control characters or line breaks.');
      }
      reviewed = undefined;
      if (!saveDeviceName(db, instance, label, entry.deviceName, guard)) throw stale;
      return { ok: true };
    }
    if (action === 'backup') {
      if (count !== 1) throw invalid;
      return downloadBackup(db, directory, guard);
    }
    if (action === 'invite') {
      if (count !== 4 || typeof name !== 'string' || typeof coHosted !== 'boolean'
        || (kind !== 'human' && kind !== 'agent' && kind !== 'instance')) throw invalid;
      if ((coHosted && !view.allowCoHosted) || (kind === 'human' && !view.allowHumans)) throw invalid;
      if (view.instances.length + view.invitations.length >= view.maxInstances) {
        throw new WebClientError('All instance slots are assigned or reserved by invitations.', 409);
      }
      if (kind === 'instance') {
        if (!view.instances.some(entry => entry.role === name && !entry.identityRevoked)) throw stale;
      } else {
        const assigned = new Set(view.instances.map(entry => entry.agent_id)).size;
        if (assigned + view.invitations.filter(entry => !entry.additional).length >= view.maxIdentities) {
          throw new WebClientError('All identity slots are assigned or reserved by invitations.', 409);
        }
        try { requireAgentName(name); } catch { throw new WebClientError('Choose a valid, nonreserved identity name.'); }
        if (view.instances.some(entry => entry.role === name) || view.invitations.some(entry => entry.name === name)) {
          throw new WebClientError('That name is already in use. Choose another name or invite an additional instance.', 409);
        }
      }
      reviewed = undefined;
      const invite = createInvitation(db, name, kind !== 'instance', coHosted, kind === 'human', undefined, guard);
      return { instance: invite.grant.instanceId };
    }

    if (action === 'approve' || action === 'deny' || action === 'download') {
      if (typeof instance !== 'string' || count !== (action === 'approve' ? 3 : 2)) throw invalid;
      const entry = view.invitations.find(entry => entry.instance === instance);
      const invite = dashboardInvite(db, directory, instance);
      if (!entry || !invite) throw stale;
      if (action === 'download') return { invite };
      if (action === 'approve') {
        if (typeof fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(fingerprint)) throw invalid;
        if (fingerprints.get(instance) !== fingerprint) {
          throw new WebClientError('Fingerprint mismatch. Verify the instance ID and fingerprint with the recipient.', 409);
        }
        reviewed = undefined;
        await approveEnrollment(db, instance, fingerprint, !entry.additional, guard, 'dashboard');
      } else {
        reviewed = undefined;
        await denyEnrollment(db, instance, !entry.additional);
      }
    } else {
      if (count !== 2 || (action !== 'revoke' && action !== 'revoke-agent' && action !== 'quarantine' && action !== 'release')
        || typeof (action === 'revoke-agent' ? agent : instance) !== 'string') throw invalid;
      const index = view.instances.findIndex(entry => action === 'revoke-agent' ? entry.agent_id === agent : entry.instance_id === instance);
      const entry = view.instances[index];
      if (!entry || entry.identityRevoked || (action !== 'revoke-agent' && entry.status === 'revoked')
        || (action === 'quarantine' && entry.quarantined) || (action === 'release' && !entry.quarantined)) throw stale;
      reviewed = undefined;
      await changeDashboardAccess(db, action, index, guard);
    }
    return { ok: true };
  };
}
