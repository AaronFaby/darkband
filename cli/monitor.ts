import type { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { CLOCK_SKEW } from '../src/crypto/identity.ts';
import { directoryDeadlines, verifyDirectory, type Directory } from '../src/directory.ts';
import { fields, relayOrigin } from '../src/local.ts';
import { RelayResponseError, RelayUnavailableError, request } from './http.ts';
import { nowSeconds } from './provision.ts';
import { metadata, setMetadata, transaction } from './state.ts';

const identityKey = 'monitor:identity';
const snapshotKey = 'monitor:directory';
const hour = 3600;
const day = 24 * hour;
const listWarning = 6 * hour;
const chainWarning = 30 * day;
const chainCritical = 7 * day;

type Identity = { origin: string; masterHash: string };
type Snapshot = { directory: Directory; earlierChain?: Directory };
type Deadlines = ReturnType<typeof directoryDeadlines>;
type Signal = { record_type: string; status: string; [field: string]: string | number };

function chainDeadline(deadlines: Deadlines) {
  return deadlines.admin <= deadlines.signer
    ? { certificate: 'admin', expires_at: deadlines.admin }
    : { certificate: 'signer', expires_at: deadlines.signer };
}

async function verifyPublication(identity: Identity, directory: Directory, previous?: Directory): Promise<Deadlines> {
  const deadlines = directoryDeadlines(directory);
  const room = await verifyDirectory(directory, identity.masterHash, deadlines.issuedAt, previous);
  if (room.relay !== identity.origin) throw new Error('Monitor directory belongs to a different relay');
  return deadlines;
}

function bindMonitor(db: DatabaseSync, identity: Identity) {
  transaction(db, () => {
    if (metadata<string>(db, 'state:role') !== 'monitor') {
      throw new Error('Monitor requires a dedicated state directory');
    }
    const current = metadata<Identity>(db, identityKey);
    if (current && (current.origin !== identity.origin || current.masterHash !== identity.masterHash)) {
      throw new Error('Monitor state is pinned to a different master or relay');
    }
    if (!current) setMetadata(db, identityKey, identity);
  });
}

async function recordPublication(db: DatabaseSync, identity: Identity, directory: Directory) {
  for (;;) {
    const previous = metadata<Snapshot>(db, snapshotKey);
    const deadlines = await verifyPublication(identity, directory, previous?.directory);
    const now = nowSeconds();
    if (deadlines.issuedAt > now + CLOCK_SKEW || deadlines.signerValidFrom > now) {
      throw new Error('Monitor directory or signer is ahead of the local clock');
    }
    const previousChain = previous?.earlierChain ?? previous?.directory;
    // A stale publication cannot clear an alert on the earlier chain.
    const earlierChain = previousChain && now >= deadlines.list - CLOCK_SKEW
      && chainDeadline(directoryDeadlines(previousChain)).expires_at < chainDeadline(deadlines).expires_at
      ? previousChain : undefined;
    if (transaction(db, () => {
      const current = metadata<Snapshot>(db, snapshotKey);
      if (current?.directory.body !== previous?.directory.body || current?.earlierChain?.body !== previous?.earlierChain?.body) {
        return false;
      }
      if (directory.body !== previous?.directory.body || earlierChain?.body !== previous?.earlierChain?.body) {
        setMetadata(db, snapshotKey, { directory, earlierChain });
      }
      return true;
    })) return;
  }
}

function expirySignals(snapshot: Snapshot | undefined, now: number): { list: Signal; chain: Signal; boundaries: number[] } {
  if (!snapshot) {
    return {
      list: { record_type: 'revocation_list', status: 'unknown' },
      chain: { record_type: 'signer_chain', status: 'unknown' },
      boundaries: [],
    };
  }
  const deadlines = directoryDeadlines(snapshot.directory);
  if (deadlines.persistent) {
    return {
      list: { record_type: 'revocation_list', status: 'ok', identity_policy: 'persistent', issued_at: deadlines.issuedAt },
      chain: { record_type: 'signer_chain', status: 'ok', identity_policy: 'persistent' },
      boundaries: [],
    };
  }
  const chain = chainDeadline(snapshot.earlierChain ? directoryDeadlines(snapshot.earlierChain) : deadlines);
  const cutoff = deadlines.list - CLOCK_SKEW;
  const listWarnAt = deadlines.list - listWarning;
  const chainWarnAt = chain.expires_at - chainWarning;
  const chainCritAt = chain.expires_at - chainCritical;
  return {
    list: {
      record_type: 'revocation_list', status: now >= cutoff ? 'critical' : now >= listWarnAt ? 'warning' : 'ok',
      issued_at: deadlines.issuedAt, next_update: deadlines.list, cutoff_at: cutoff,
    },
    chain: {
      record_type: 'signer_chain', status: now >= chainCritAt ? 'critical' : now >= chainWarnAt ? 'warning' : 'ok',
      ...chain,
    },
    boundaries: [listWarnAt, cutoff, chainWarnAt, chainCritAt],
  };
}

export async function monitor(db: DatabaseSync, relay: string, masterHash: string, follow: boolean, json: boolean): Promise<boolean> {
  const identity = { origin: relayOrigin(relay), masterHash };
  if (masterHash.length !== 64 || !/^[0-9a-f]+$/.test(masterHash)) throw new Error('Expected a lowercase master SHA-256 hex pin');
  const token = process.env.DARKBAND_MONITOR_TOKEN;
  if (!token || token.length !== 64 || !/^[0-9a-f]+$/.test(token)) {
    throw new Error('Set DARKBAND_MONITOR_TOKEN to the relay monitor token');
  }
  bindMonitor(db, identity);
  const cached = metadata<Snapshot>(db, snapshotKey);
  if (cached) {
    try {
      if (cached.earlierChain) await verifyPublication(identity, cached.earlierChain);
      await verifyPublication(identity, cached.directory, cached.earlierChain);
    } catch {
      throw new Error('Saved monitor directory could not be verified');
    }
  }
  const reported = new Map<string, string>();
  const emit = ({ record_type, status, ...details }: Signal) => {
    const line = JSON.stringify({ record_type, status, ...details });
    if (reported.get(record_type) === line) return;
    reported.set(record_type, line);
    console.log(json ? line : [
      `${record_type} ${status}`, ...Object.entries(details).map(([key, value]) => `${key}=${value}`),
    ].join(' '));
  };

  for (;;) {
    let transport = 'ok';
    try {
      const response = await request(identity.origin, '/v1/hosted/monitor', {}, `Bearer ${token}`);
      const directory = fields(response, 'directory').directory as Directory;
      await recordPublication(db, identity, directory);
    } catch (error) {
      transport = error instanceof RelayResponseError || error instanceof RelayUnavailableError ? 'unavailable' : 'invalid';
    }
    const now = nowSeconds();
    const { list, chain, boundaries } = expirySignals(metadata<Snapshot>(db, snapshotKey), now);
    emit({ record_type: 'monitor_transport', status: transport });
    emit(list);
    emit(chain);
    const healthy = transport === 'ok' && list.status === 'ok' && chain.status === 'ok';
    if (!follow) return healthy;
    await sleep(1000 * Math.min(transport === 'ok' ? hour : 60, ...boundaries.filter((time) => time > now).map((time) => time - now)));
  }
}
