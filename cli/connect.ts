import { lstatSync, readdirSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { isSea } from 'node:sea';
import type { DatabaseSync } from 'node:sqlite';
import { verifyInvite, verifyInviteSignature, type Invite } from '../src/enrollment.ts';
import { requireProof } from '../src/local.ts';
import { clients, connectionGuide } from './connect-output.ts';
import { doctor } from './doctor.ts';
import { enrollHosted, finishHostedEnrollment, hostedEnrollment } from './hosted-agent.ts';
import { nowSeconds, requireAlias, requireEnrollment } from './provision.ts';
import { publishRoom } from './relay.ts';
import { directory, openExistingState, openState, readDocument } from './state.ts';

export async function joinHosted(db: DatabaseSync, invitation: Invite, alias: string) {
  const completed = await enrollHosted(db, invitation, alias);
  await publishRoom(db, completed.room, completed.directory.manifest, completed.enrollment, completed);
  finishHostedEnrollment(db, completed.enrollment, completed.assertCurrent);
}

function absolute(value: string) {
  if (!isAbsolute(value) || !value.isWellFormed() || /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value)) {
    throw new Error('Use an absolute path without control characters.');
  }
  return value;
}

// Release the terminal between prompts so Ctrl-C also works while waiting for approval.
async function ask(prompt: string) {
  const rl = createInterface({ input: process.stdin, output: process.stderr });
  const controller = new AbortController();
  rl.once('close', () => controller.abort());
  rl.once('SIGINT', () => rl.close());
  try { return await rl.question(prompt, { signal: controller.signal }); }
  catch { throw new Error('Connection cancelled.'); }
  finally { rl.close(); }
}

async function choose<T extends string>(prompt: string, options: readonly T[]): Promise<T> {
  console.error(prompt);
  options.forEach((option, i) => console.error(`  ${i + 1}. ${option}`));
  for (;;) {
    const choice = (await ask('Number: ')).trim();
    const option = options.find((_, i) => String(i + 1) === choice);
    if (option) return option;
    console.error('Choose a number from the list.');
  }
}

function inspectProfile(path: string) {
  if (!lstatSync(path, { throwIfNoEntry: false })) return;
  const workspace = directory(path, false, true);
  if (!readdirSync(workspace).length) return;
  const db = openExistingState(workspace, 'Choose an enrolled profile or an empty private directory.');
  try {
    if (db.prepare("SELECT 1 FROM metadata WHERE name IN ('admin','hosted:admin','setup:id')").get()) {
      throw new Error('Use a dedicated agent profile, separate from administration.');
    }
    const enrollment = hostedEnrollment(db) ?? requireEnrollment(db);
    const { grant } = requireProof(enrollment.proof);
    if (grant.kind === 'human') throw new Error('Use a dedicated agent profile.');
    if (enrollment.hosted && enrollment.invite) return { pending: enrollment };
    const rooms = db.prepare('SELECT alias FROM rooms ORDER BY alias').all().map(row => {
      if (typeof row.alias !== 'string') throw new Error('Invalid room alias');
      requireAlias(row.alias);
      return row.alias;
    });
    return { rooms, grant };
  } finally { db.close(); }
}

export async function connect(state?: string, from?: string, room?: string) {
  if (!process.stdin.isTTY || !process.stdout.isTTY || !process.stderr.isTTY) {
    throw new Error('Connect requires an interactive terminal. For unattended setup use darkband enroll and darkband doctor.');
  }
  console.error('Darkband · Connect an agent\nUse a dedicated private profile on the agent host. Never paste invitation contents or keys.');
  const path = absolute(state ?? await ask('Absolute path to an existing or new agent profile: '));
  const profile = inspectProfile(path);
  let alias: string;
  if (profile?.rooms) {
    if (from !== undefined) throw new Error('Already enrolled. Omit --from to use this profile.');
    console.error(`Relay  ${profile.grant.relay}\nInstance ID  ${profile.grant.instanceId}`);
    if (!profile.rooms.length) throw new Error('Accept a room before connecting this profile.');
    alias = room ?? await choose('Choose a pinned room', profile.rooms);
    if (!profile.rooms.includes(alias)) throw new Error('Choose a pinned room alias from darkband room list.');
  } else {
    const pending = profile?.pending;
    const invitation = pending?.invite && from === undefined ? pending.invite
      : readDocument<Invite>(absolute(from ?? await ask('Absolute path to the private agent invitation: ')));
    const pin = (await ask('Organization SHA-256 from your administrator over a trusted channel: ')).trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(pin)) throw new Error('Expected a 64-character SHA-256 fingerprint.');
    const grant = pending ? await verifyInviteSignature(invitation, pin) : await verifyInvite(invitation, pin, nowSeconds());
    if (grant.kind === 'human') throw new Error('Use an agent invitation. Human invitations belong in the web inbox.');
    alias = room ?? pending?.alias ?? ((await ask('Local alias for the original room [main]: ')).trim() || 'main');
    requireAlias(alias);
    if (pending && alias !== pending.alias) throw new Error('Resume with the original room alias.');
    console.error(`Relay  ${grant.relay}\nAgent  ${grant.name ?? grant.agentId} · ${grant.coHosted ? 'co-hosted' : 'independent'}\nInstance ID  ${grant.instanceId}\nRoom alias  ${alias}`);
    const answer = await ask('Confirm these details with your administrator. Submit enrollment to this relay? [yes/N] ');
    if (answer.trim().toLowerCase() !== 'yes') throw new Error('Enrollment cancelled.');
    // An operator can spend minutes verifying the invitation. Recheck the destination
    // before allowing openState to initialize or migrate anything.
    const current = inspectProfile(path);
    if (current?.rooms || current?.pending?.proof.signature !== pending?.proof.signature) {
      throw new Error('The profile changed during confirmation. Restart darkband connect.');
    }
    const db = openState(directory(path, !pending, true));
    console.error('Share the instance ID and enrollment key fingerprint privately with the administrator. Waiting for approval…');
    try { await joinHosted(db, invitation, alias); }
    finally { db.close(); }
    console.error('Enrollment complete. To reconfigure, use this profile without --from.');
  }

  const client = await choose('Choose an integration', clients);
  const channel = client === 'Claude Code' &&
    (await ask('Include optional Channels wake-ups that can start a turn? [yes/N] ')).trim().toLowerCase() === 'yes';
  if (!await doctor(path, alias, false)) throw new Error('Resolve the Doctor errors before connecting this client.');
  console.log('\nReview the following setup. No client settings have been changed.');
  console.log(connectionGuide(client, absolute(process.execPath), path, alias, channel,
    isSea() ? undefined : absolute(process.argv[1])));
}
