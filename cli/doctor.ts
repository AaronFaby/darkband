import type { DatabaseSync } from 'node:sqlite';
import { CertificateValidityError, RevocationListFreshnessError, RevokedCertificateError } from '../src/crypto/identity.ts';
import { generateSigningKeyPair, ML_DSA_SEED_BYTES } from '../src/crypto/mldsa.ts';
import { decode, encode, requireProof } from '../src/local.ts';
import { membershipAgent } from '../src/membership.ts';
import { relayHealth } from './admin-dashboard.ts';
import { CertificateInstallRequiredError, hostedEnrollment } from './hosted-agent.ts';
import { nowSeconds, requireAlias, requireEnrollment, type Enrollment, type PinnedRoom } from './provision.ts';
import { post, RelayResponseError, RelayUnavailableError, resolveHostedRoot, resolveRoom, type HostedRoot, type RoomCache } from './relay.ts';
import { diagnosticState, openExistingState, SESSION_AGE } from './state.ts';
import { compatibility, version } from './version.ts';
import { webhookStatus } from './webhook.ts';

type Check = { name: string; status: 'ok' | 'warning' | 'error' | 'info'; message: string; room?: string; counts?: Record<string, number> };

function accessFailure(error: unknown): string {
  if (error instanceof CertificateInstallRequiredError) return error.message;
  if (error instanceof RevokedCertificateError) return 'Access revoked. Contact the administrator about a new enrollment.';
  if (error instanceof CertificateValidityError) return 'Certificate outside its validity period. Check the clock and ask the administrator about renewal.';
  if (error instanceof RevocationListFreshnessError || (error instanceof RelayUnavailableError && error.cause instanceof RevocationListFreshnessError)) {
    return 'Stale revocation list. Check the clock and ask the administrator to run darkband refresh.';
  }
  if (error instanceof RelayUnavailableError) return 'Relay unavailable or directory changed. Retry after checking connectivity and the clock.';
  return 'Could not verify access. Check the clock, certificate installation and membership with the administrator.';
}

async function checkWebhook(root: HostedRoot): Promise<Check> {
  const name = 'webhook';
  try {
    const hook = webhookStatus(await post(root, 'webhook', { action: 'list' }), root.room.relay);
    if (!hook.configured) return { name, status: 'info', message: 'No optional webhook configured.' };
    const warning = !hook.active || hook.test === 'failed' || hook.delivery === 'failed' || hook.delivery_failed;
    return { name, status: warning ? 'warning' : 'ok',
      message: `${hook.active ? 'Active' : 'Inactive'}. Test ${hook.test}, delivery ${hook.delivery}.`
        + (hook.delivery === 'queued' && hook.delivery_failed ? ' The previous inbox wake failed.' : '')
        + (warning ? ' Check the receiver and darkband webhook list before testing.' : '') };
  } catch (error) {
    if (error instanceof RelayResponseError && error.status === 404 && error.code === 'webhooks_unavailable') {
      return { name, status: 'info', message: 'This relay does not offer webhooks.' };
    }
    return { name, status: 'warning', message: 'Could not read webhook status. Retry darkband webhook list.' };
  }
}

function localChecks(db: DatabaseSync, { id, alias: room }: PinnedRoom, checks: Check[]) {
  const now = nowSeconds();
  const count = (sql: string, ...times: number[]) => Number(db.prepare(sql).get(id, ...times)?.n);
  const keys = count(`SELECT count(*) n FROM prekeys WHERE room_id=? AND retired=0 AND published=1
    AND expires_at>? AND (fallback_from IS NULL OR fallback_from<=?)`, now, now);
  checks.push({ name: 'prekeys', room, status: keys ? 'info' : 'warning', counts: { published: keys },
    message: `${keys} current local prekeys marked published.` + (keys ? ' Relay stock unknown.' : ' Run darkband inbox to refill.') });
  const incoming = count('SELECT count(*) n FROM incoming_sessions WHERE room_id=? AND opened_at>?', now - SESSION_AGE);
  const outgoing = count('SELECT count(*) n FROM outgoing_sessions WHERE room_id=? AND opened_at>? AND acknowledged=1', now - SESSION_AGE);
  const waiting = count('SELECT count(*) n FROM outgoing_sessions WHERE room_id=? AND opened_at>? AND acknowledged=0', now - SESSION_AGE);
  const acks = count('SELECT count(*) n FROM session_acks WHERE room_id=? AND posted=0 AND expires_at>?', now);
  const opening = count('SELECT count(*) n FROM outgoing_openings WHERE room_id=? AND opened_at>? AND acknowledged=0 AND send_expires_at>?', now - SESSION_AGE, now);
  checks.push({ name: 'sessions', room, status: acks ? 'warning' : 'info',
    counts: { incoming, acknowledged: outgoing, awaiting_ack: waiting + opening, pending_acks: acks },
    message: `Local sessions within lifetime: ${incoming} incoming, ${outgoing} outgoing acknowledged, ${waiting + opening} awaiting acknowledgment.`
      + (acks ? ` Resume the inbox reader to post ${acks} pending session acknowledgments.` : '') });
  const pending = count('SELECT count(*) n FROM pending_output WHERE room_id=?');
  const unconfirmed = count('SELECT count(*) n FROM sends WHERE room_id=? AND expires_at>? AND receipt IS NULL', now);
  let skipped: Record<string, number>;
  try {
    skipped = db.prepare(`SELECT count(*) AS skipped_recipients,
      count(*) FILTER (WHERE recipient.value ->> 'reason'='revoked') AS skipped_revoked,
      count(*) FILTER (WHERE recipient.value ->> 'reason'='expired') AS skipped_expired,
      count(*) FILTER (WHERE recipient.value ->> 'reason'='no_prekey') AS skipped_no_prekey
      FROM sends, json_each(sends.receipt, '$.recipients') AS recipient
      WHERE room_id=? AND expires_at>? AND recipient.value ->> 'status'='skipped'`).get(id, now) as Record<string, number>;
  } catch {
    checks.push({ name: 'delivery', room, status: 'error',
      message: 'Could not read saved delivery receipts. Review local send records before retrying.' });
    return;
  }
  const { skipped_recipients, skipped_revoked, skipped_expired, skipped_no_prekey } = skipped;
  const unexpectedSkips = skipped_recipients - skipped_revoked;
  const skipped_unknown = unexpectedSkips - skipped_expired - skipped_no_prekey;
  checks.push({ name: 'delivery', room,
    status: pending || unconfirmed || unexpectedSkips ? 'warning' : 'ok',
    counts: { pending_output: pending, unconfirmed_sends: unconfirmed, ...skipped, skipped_unknown },
    message: `Local pending output ${pending}, unconfirmed sends ${unconfirmed}, delivery skips ${skipped_recipients} on unexpired sends.`
      + (pending ? ' Resume the existing inbox reader.' : '')
      + (unconfirmed ? ' Review original request IDs before retrying.' : '')
      + (skipped_revoked ? ` Skips for revoked instances (${skipped_revoked}) are expected.` : '')
      + (skipped_expired ? ` Skips for expired recipient certificates (${skipped_expired}). Ask the administrator about renewal.` : '')
      + (skipped_no_prekey ? ` Skips for recipients without available prekeys (${skipped_no_prekey}). Have them run darkband inbox to refill prekeys for future sends.` : '')
      + (skipped_unknown ? ` Skips with unknown reasons (${skipped_unknown}). Review the original send receipt.` : '')
      + (unexpectedSkips ? ' Check an accepted send from the original sender profile with darkband status ALIAS --request-id=ID.' : '') });
}

function validEnrollment(db: DatabaseSync): Enrollment {
  const enrollment = requireEnrollment(db);
  if (enrollment.hosted && !enrollment.installed) throw new Error('Incomplete enrollment');
  const proof = requireProof(enrollment.proof);
  const seed = decode(enrollment.seed, ML_DSA_SEED_BYTES);
  try {
    const pair = generateSigningKeyPair(seed);
    pair.privateSeed.fill(0);
    if (encode(pair.publicKey) !== proof.publicKey) throw new Error('Mismatched key');
  } finally { seed.fill(0); }
  return enrollment;
}

async function inspect(db: DatabaseSync, alias: string | undefined, checks: Check[]) {
  if (db.prepare("SELECT 1 FROM metadata WHERE name IN ('admin','hosted:admin')").get()) {
    checks.push({ name: 'profile', status: 'error', message: 'Administrator profile. Use the administration dashboard or select an enrolled instance.' });
    return;
  }
  let enrollment: Enrollment;
  try { enrollment = validEnrollment(db); }
  catch {
    checks.push({ name: 'enrollment', status: 'error', message: 'Missing, incomplete or invalid enrollment. Check the profile and finish enrollment with the administrator.' });
    return;
  }
  checks.push({ name: 'enrollment', status: 'ok', message: 'Local enrollment proof and signing key match.' });
  if (alias !== undefined) {
    try { requireAlias(alias); }
    catch {
      checks.push({ name: 'room', status: 'error', message: 'Invalid alias. Use a pinned alias from darkband room list.' });
      return;
    }
  }
  const rows = db.prepare('SELECT id, alias, manifest, cursor FROM rooms WHERE (? IS NULL OR alias=?) ORDER BY alias')
    .all(alias ?? null, alias ?? null) as unknown as PinnedRoom[];
  if (!rows.length) checks.push({ name: 'room', status: 'error', message: 'No matching pinned room. Check darkband room list and accept the intended room.' });
  for (const row of rows) {
    requireAlias(row.alias);
    try { localChecks(db, row, checks); }
    catch {
      checks.push({ name: 'local', room: row.alias, status: 'error',
        message: 'Could not inspect local room records. Check the profile schema and CLI version.' });
    }
  }
  const scratch = diagnosticState(db);
  try {
    await checkAccess(scratch, enrollment, rows, checks);
  } finally { scratch.close(); }
}

async function checkAccess(scratch: DatabaseSync, enrollment: Enrollment, rows: PinnedRoom[], checks: Check[]) {
  const health = await relayHealth(enrollment.proof.grant.relay);
  if (!health) {
    checks.push({ name: 'relay', status: 'error', message: 'No valid health response. Check relay availability, network and TLS.' });
    return;
  }
  const compatible = health.compatibility === compatibility;
  checks.push({ name: 'relay', status: compatible ? 'ok' : 'error',
    message: `Relay ${health.version}, compatibility ${health.compatibility}.` + (compatible ? '' : ' Upgrade to compatible client and relay versions.') });
  if (!compatible) return;

  const cache: RoomCache = {};
  if (enrollment.hosted) {
    let root: HostedRoot;
    try {
      cache.root = resolveHostedRoot(scratch, enrollment);
      root = await cache.root;
    } catch (error) {
      checks.push({ name: 'credentials', status: 'error', message: accessFailure(error) });
      return;
    }
    const renewal = hostedEnrollment(scratch)?.installed !== enrollment.installed;
    checks.push({ name: 'credentials', status: renewal ? 'warning' : 'ok',
      message: renewal ? 'Verified a new certificate. Resume normal inbox operation to install it automatically.'
        : 'Signed directory and instance certificate verified.' });
    checks.push(await checkWebhook(root));
  }
  for (const row of rows) {
    const room = row.alias;
    try {
      const context = await resolveRoom(scratch, row, enrollment, cache);
      const membership = context.room.membership;
      const admin = membership?.admins.includes(membershipAgent(context.room, context.own));
      const blocked = context.room.quarantined?.includes(enrollment.proof.grant.instanceId);
      const role = admin ? 'room administrator' : 'member';
      checks.push({ name: 'room', room, status: blocked ? 'error' : 'ok',
        message: blocked ? `Sending is quarantined for this ${role}. Contact the administrator.` : `Verified ${role}.` });
    } catch (error) {
      checks.push({ name: 'room', room, status: 'error', message: accessFailure(error) });
    }
  }
}

export async function doctor(path: string, alias: string | undefined, json: boolean): Promise<boolean> {
  const checks: Check[] = [];
  let db: DatabaseSync | undefined;
  try {
    db = openExistingState(path);
    await inspect(db, alias, checks);
  } catch {
    checks.push(db
      ? { name: 'internal', status: 'error', message: 'Could not complete diagnostics. Check the CLI version and retry.' }
      : { name: 'profile', status: 'error', message: 'Cannot read profile. Check --state-dir, ownership, permissions and CLI version.' });
  } finally { db?.close(); }
  const ok = !checks.some(check => check.status === 'error');
  if (json) console.log(JSON.stringify({ ok, version, compatibility, checks }));
  else {
    console.log(`Darkband Doctor · ${version} · compatibility ${compatibility}`);
    for (const check of checks) console.log(`[${check.status}] ${check.name}${check.room ? ' (' + check.room + ')' : ''} · ${check.message}`);
  }
  return ok;
}
