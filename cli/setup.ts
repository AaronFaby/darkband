import { existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { directoryVersion } from '../src/directory.ts';
import { recoveryDirectory, reviewBackup } from './backup.ts';
import { isHttpsRelayOrigin, requireAgentName } from '../src/local.ts';
import { dashboardClient, relayHealth } from './admin-dashboard.ts';
import { deployOrganization, deploymentTarget, webHasPin } from './deploy.ts';
import { approveHosted, initializeHosted, ownerSetup, publishHosted, replaceExpiredOwner } from './hosted-admin.ts';
import { nowSeconds, randomId } from './provision.ts';
import { directoryKey, publicationKey } from './signer.ts';
import { metadata, openExistingState, openState, setMetadata, storeMetadata, transaction } from './state.ts';
import { compatibility, version } from './version.ts';
import { WebClientError } from './web-client.ts';

type Setup = { label: string; provider: 'cloudflare' | 'standalone'; backedUp?: boolean; verified?: boolean };

// Bind the one-time link to its original workspace, including before the first key exists.
export function setupIdentity(workspace: string) {
  if (!readdirSync(workspace).length) {
    const db = openState(workspace);
    try {
      transaction(db, () => {
        if (!metadata(db, 'setup:id') && !db.prepare("SELECT 1 FROM metadata WHERE name != 'state:role'").get()) {
          storeMetadata(db, 'setup:id', randomId());
        }
      });
    } finally { db.close(); }
  }
  const db = openExistingState(workspace, 'Choose an empty private directory or resume the original setup directory.');
  try {
    const id = metadata<string>(db, 'setup:id');
    if (!id) throw new Error('Choose an empty private setup directory. For an existing organization use darkband admin.');
    return id;
  } finally { db.close(); }
}

function progress(db: DatabaseSync, workspace: string) {
  const setup = metadata<Setup>(db, 'setup:organization');
  const base = { workspace, version };
  if (metadata(db, 'setup:restored')) {
    const { masterHash, relay } = metadata<{ masterHash: string; relay: string }>(db, 'hosted:admin')!;
    return { ...base, stage: 'restored' as const, masterHash, relay, instance: undefined, revision: metadata<number>(db, publicationKey) };
  }
  if (!setup) {
    if (metadata(db, 'hosted:admin')) throw new WebClientError('This directory already has administrator state. Use darkband admin or choose an empty setup directory.', 409);
    return { ...base, stage: 'new' as const, instance: undefined };
  }
  const { relay, masterHash, invitation: { grant }, policy, allowCoHosted } = ownerSetup(db);
  const stage = metadata(db, publicationKey) ? 'ready' : metadata(db, directoryKey) ? 'publish'
    : !setup.backedUp ? 'backup' : !setup.verified ? 'deploy' : 'enroll';
  const account = process.env.CLOUDFLARE_ACCOUNT_ID;
  return {
    ...base, stage, label: setup.label, provider: setup.provider, relay, masterHash, owner: grant.name,
    policy, allowCoHosted, coHosted: !!grant.coHosted, instance: grant.instanceId, expiresAt: grant.expiresAt,
    ...(setup.provider === 'cloudflare' && {
      worker: deploymentTarget(relay).name,
      credentials: !!(account && /^[a-f0-9]{32}$/.test(account) && process.env.CLOUDFLARE_API_TOKEN?.trim()),
      accountSuffix: account?.slice(-6),
    }),
  } as const;
}

async function verifyTarget(relay: string, masterHash: string) {
  const health = await relayHealth(relay);
  if (!health || health.compatibility !== compatibility || health.version !== version) {
    throw new WebClientError('Check HTTPS and /health. Use the same Darkband build for the relay and setup.', 409);
  }
  const pinned = await webHasPin(relay, masterHash);
  if (pinned === undefined) {
    throw new WebClientError('The web inbox at /web/ is unavailable. Retry verification.', 503);
  }
  if (pinned === false) {
    throw new WebClientError('The organization fingerprint at /web/ does not match. Check the relay configuration.', 409);
  }
}

function requireEmptySetup(db: DatabaseSync, workspace: string, id: unknown) {
  if (!id || metadata(db, 'setup:id') !== id || db.prepare("SELECT 1 FROM metadata WHERE name NOT IN ('state:role','setup:id')").get()
    || readdirSync(workspace).some(name => !/^(state|setup)\.sqlite(-wal|-shm|-journal)?$/.test(name))) {
    throw new WebClientError('Recovery requires a new, empty private setup directory.', 409);
  }
}

export function setupClient(db: DatabaseSync, workspace: string, active: () => boolean, signal = new AbortController().signal) {
  const setupId = metadata(db, 'setup:id');
  let backup: Awaited<ReturnType<typeof reviewBackup>> | undefined;
  function review() {
    const { id, relay, masterHash, revision, createdAt } = backup!;
    return { stage: 'restore', workspace, version, id, relay, masterHash, revision, createdAt };
  }
  let dashboard: ReturnType<typeof dashboardClient> | undefined;
  let reviewed: ReturnType<typeof progress> | undefined;
  return async (action: string, input: unknown) => {
    const invalid = new WebClientError('Invalid setup request.');
    const stale = new WebClientError('Setup changed. Resume setup from the terminal before continuing.', 409);
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw invalid;
    const fields = input as Record<string, unknown>;
    const count = Object.keys(fields).length;
    const state = progress(db, workspace);
    if (action === 'setup' && !count) {
      if (backup && state.stage === 'new') return review();
      return reviewed = state;
    }
    if (!reviewed || reviewed.stage !== state.stage || reviewed.instance !== state.instance || !active()) throw stale;

    if (state.stage === 'new') {
      if (backup) {
        if (action === 'restore-cancel' && !count) {
          backup = undefined;
          return state;
        }
        const { id, fingerprint, retired, minimum } = fields;
        if (action !== 'restore' || count !== 4 || id !== backup.id || retired !== true || typeof minimum !== 'number'
          || !Number.isSafeInteger(minimum) || minimum < backup.revision) throw invalid;
        if (fingerprint !== backup.masterHash) throw new WebClientError('Organization fingerprint mismatch. Check your independent record.', 409);
        requireEmptySetup(db, workspace, setupId);
        const current = await recoveryDirectory(backup, minimum);
        const { records } = backup;
        transaction(db, () => {
          if (!active()) throw stale;
          requireEmptySetup(db, workspace, setupId);
          storeMetadata(db, 'hosted:admin', records['hosted:admin']);
          storeMetadata(db, directoryKey, current);
          storeMetadata(db, publicationKey, directoryVersion(current));
          storeMetadata(db, 'hosted:sibling-invites', records['hosted:sibling-invites']);
          if (records['setup:organization']) storeMetadata(db, 'setup:organization', records['setup:organization']);
          storeMetadata(db, 'setup:restored', true);
        });
        backup = undefined;
        return reviewed = progress(db, workspace);
      }
      if (action === 'restore-review' && count === 1 && typeof fields.file === 'string') {
        requireEmptySetup(db, workspace, setupId);
        const candidate = await reviewBackup(fields.file, signal);
        if (!active()) throw stale;
        backup = candidate;
        return review();
      }
      const { label, owner, relay, provider, policy, allowCoHosted, coHosted } = fields;
      if (action !== 'initialize' || count !== 7 || typeof label !== 'string' || !label.trim() || label.length > 60
        || /[\p{Cc}\p{Cf}]/u.test(label) || typeof relay !== 'string' || !isHttpsRelayOrigin(relay)
        || (provider !== 'cloudflare' && provider !== 'standalone') || (policy !== 'strict' && policy !== 'persistent')
        || typeof owner !== 'string' || typeof allowCoHosted !== 'boolean' || typeof coHosted !== 'boolean'
        || (coHosted && !allowCoHosted)) throw invalid;
      try { requireAgentName(owner); } catch { throw new WebClientError('Choose a valid, nonreserved owner name.'); }
      if (provider === 'cloudflare') {
        try { deploymentTarget(relay); } catch { throw new WebClientError('Use a custom domain or WORKER.SUBDOMAIN.workers.dev without a port.'); }
      }
      await initializeHosted(db, workspace, relay, { label: label.trim(), provider }, undefined, undefined, undefined,
        allowCoHosted, true, false, policy, owner, coHosted);
    } else if (state.stage === 'ready' || state.stage === 'restored') {
      dashboard ??= dashboardClient(db, state, active);
      return dashboard(action, input);
    } else {
      const { relay, masterHash, instance } = state;
      const setup = metadata<Setup>(db, 'setup:organization')!;
      if (state.stage === 'backup' && action === 'backup' && count === 1 && fields.confirmed === true) {
        if (existsSync(join(workspace, 'master.json'))) {
          throw new WebClientError('Move master.json to encrypted offline storage before confirming the backup.', 409);
        }
        setMetadata(db, 'setup:organization', { ...setup, backedUp: true });
      } else if (state.stage === 'deploy' && (action === 'verify' || action === 'deploy')) {
        if (action === 'deploy') {
          if (count !== 2 || fields.confirmed !== true || fields.relay !== relay || setup.provider !== 'cloudflare') throw invalid;
          if (!state.credentials) throw new WebClientError('Set the Cloudflare credentials in the terminal and restart setup.');
          try {
            await deployOrganization({ relay, masterHash }, true, false, false, active);
          } catch (error) {
            console.error(error instanceof Error ? error.message : 'Deployment failed');
            throw new WebClientError('Check the terminal and Cloudflare before retrying. Verify the relay if deployment completed.', 503);
          }
        } else if (count) throw invalid;
        await verifyTarget(relay, masterHash);
        if (!active()) throw stale;
        setMetadata(db, 'setup:organization', { ...setup, verified: true });
      } else if (state.stage === 'enroll') {
        if (action === 'replace' && count === 1 && fields.instance === instance) {
          if (!replaceExpiredOwner(db, instance)) throw stale;
        } else if (state.expiresAt <= nowSeconds()) {
          throw new WebClientError('The owner invitation expired. Replace it before continuing.', 409);
        } else if (action === 'owner-invite' && !count) {
          await verifyTarget(relay, masterHash);
          const { invitation } = ownerSetup(db);
          if (!active() || invitation.grant.instanceId !== instance || invitation.grant.expiresAt <= nowSeconds()) throw stale;
          return { invite: invitation };
        } else if (action === 'approve-owner' && count === 2 && fields.instance === instance
          && typeof fields.fingerprint === 'string' && /^[a-f0-9]{64}$/.test(fields.fingerprint)) {
          try {
            await approveHosted(db, [], fields.fingerprint, active);
          } catch (error) {
            if (!metadata(db, directoryKey)) {
              if (error instanceof Error && error.message === 'Confirmed owner fingerprint does not match') {
                throw new WebClientError('Fingerprint mismatch. Verify the enrollment key and instance ID in the inbox.', 409);
              }
              throw new WebClientError('Could not approve. Check the relay and complete passkey enrollment before retrying.', 409);
            }
          }
        } else throw invalid;
      } else if (state.stage === 'publish' && action === 'publish' && !count) {
        await publishHosted(db);
      } else throw invalid;
    }
    return reviewed = progress(db, workspace);
  };
}
