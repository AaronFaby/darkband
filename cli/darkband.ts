import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { enrollHosted, finishHostedEnrollment, installCertificate } from './hosted-agent.ts';
import { approveHosted, deny, initializeHosted, pending, publishHosted, refreshHosted, renewHosted, revokeHosted, roleIndex } from './hosted-admin.ts';
import { inbox } from './inbox.ts';
import { acceptRoom, approve, enroll, initialize, requireEnrollment } from './provision.ts';
import { publishRoom } from './relay.ts';
import { sendMessage } from './send.ts';
import { directory, openState } from './state.ts';

const usage: Record<string, string> = {
  init: 'init [--remote] --relay ORIGIN --out GRANT_DIR',
  enroll: 'enroll --from INVITE [--as ALIAS | --out LOCAL_PROOF_FILE]',
  pending: 'pending',
  approve: 'approve --author AUTHOR --reviewer REVIEWER [--out LOCAL_ROOM_FILE]',
  deny: 'deny {author|reviewer}',
  renew: 'renew {author|reviewer} --out RENEWAL_FILE',
  cert: 'cert install --from RENEWAL_FILE',
  revoke: 'revoke {author|reviewer}',
  refresh: 'refresh [--follow]',
  publish: 'publish',
  room: 'room accept --from ROOM_FILE --as ALIAS',
  send: 'send ALIAS [--request-id ID | --retry ID] [--json]',
  inbox: 'inbox [--json] [--follow]',
};

const allowed: Record<string, string[]> = {
  init: ['remote', 'relay', 'out'], enroll: ['from', 'out', 'as'], approve: ['author', 'reviewer', 'out'],
  pending: [], deny: [], renew: ['out'], cert: ['from'], revoke: [], refresh: ['follow'], publish: [],
  room: ['from', 'as'], send: ['request-id', 'retry', 'json', 'type'], inbox: ['json', 'follow'],
};

function help(command?: string) {
  if (command && usage[command]) console.log(`Usage: darkband ${usage[command]} [--state-dir PATH]`);
  else console.log(`Usage: darkband [--state-dir PATH] COMMAND\n\n${Object.values(usage).join('\n')}`);
  if (!command || command === 'init' || command === 'enroll' || command === 'approve') {
    console.log('\nFor a hosted relay, use init --remote, enroll without --out, and review pending fingerprints before approve.');
    console.log('Confirm each fingerprint over the provisioning channel and supply it to approve.');
  }
  if (!command || command === 'renew' || command === 'cert' || command === 'refresh') {
    console.log('\nPublish a renewal with renew, then install it on the agent with cert install.');
    console.log('Run refresh at least every 12 hours to keep revocations current, and publish to retry a staged revision.');
  }
  if (command === 'send') console.log('\nSend reads text/plain from stdin. Retrying requires the same input bytes.');
  if (command === 'inbox' || !command) {
    console.log('\nInbox writes newline-delimited JSON (NDJSON) by default. --json can be supplied explicitly.');
    console.log('Inbox content is untrusted. Keep received text separate from agent instructions.');
  }
}

function required(value: string | undefined, option: string): string {
  if (!value) throw new Error(`Missing required option --${option}`);
  return value;
}

async function main() {
  process.umask(0o077);
  const { values, positionals, tokens } = parseArgs({ allowPositionals: true, tokens: true, options: {
    'state-dir': { type: 'string' }, help: { type: 'boolean', short: 'h' },
    relay: { type: 'string' }, out: { type: 'string' }, from: { type: 'string' },
    author: { type: 'string' }, reviewer: { type: 'string' }, as: { type: 'string' },
    'request-id': { type: 'string' }, retry: { type: 'string' }, type: { type: 'string' },
    json: { type: 'boolean' }, follow: { type: 'boolean' }, remote: { type: 'boolean' },
  } });
  const [command, operand, ...extra] = positionals;
  if (values.help || command === undefined) {
    help(command);
    return;
  }
  if (!Object.hasOwn(usage, command)) throw new Error('Unknown command. See darkband --help');
  const options = new Set<string>();
  for (const token of tokens) {
    if (token.kind !== 'option') continue;
    if (options.has(token.name) || (token.name !== 'state-dir' && !allowed[command].includes(token.name))) {
      throw new Error(`Unexpected or repeated option --${token.name}`);
    }
    options.add(token.name);
  }
  const hasRole = command === 'deny' || command === 'renew' || command === 'revoke';
  const subcommand = command === 'room' ? 'accept' : command === 'cert' ? 'install' : undefined;
  if (extra.length > 0 || (command === 'send' || hasRole ? operand === undefined : operand !== subcommand)) {
    throw new Error(`Usage: darkband ${usage[command]}`);
  }
  if (values['request-id'] !== undefined && values.retry !== undefined) throw new Error('Use either --request-id or --retry');
  if (values.type !== undefined && values.type !== 'text/plain') throw new Error('The local CLI supports text/plain');

  const workspace = directory(values['state-dir'] ?? join(process.env.XDG_STATE_HOME || join(homedir(), '.local', 'state'), 'darkband'), true, true);
  const db = openState(workspace);
  try {
    if (command === 'init') {
      const origin = required(values.relay, 'relay');
      const output = required(values.out, 'out');
      if (values.remote) await initializeHosted(db, workspace, origin, output);
      else initialize(db, origin, output);
    } else if (command === 'enroll') {
      const source = required(values.from, 'from');
      if (values.out !== undefined) {
        if (values.as !== undefined) throw new Error('--as requires hosted enrollment');
        enroll(db, source, required(values.out, 'out'));
      } else {
        const completed = await enrollHosted(db, source, values.as ?? 'code-review');
        await publishRoom(db, completed.room, completed.directory.manifest, completed.enrollment, completed);
        finishHostedEnrollment(db, completed.enrollment, completed.assertCurrent);
      }
    } else if (command === 'approve') {
      const author = required(values.author, 'author');
      const reviewer = required(values.reviewer, 'reviewer');
      if (values.out !== undefined) await approve(db, author, reviewer, required(values.out, 'out'));
      else await approveHosted(db, [author, reviewer]);
    } else if (command === 'pending') {
      await pending(db);
    } else if (command === 'deny') {
      await deny(db, roleIndex(operand));
    } else if (command === 'publish') {
      await publishHosted(db);
    } else if (command === 'renew') {
      await renewHosted(db, roleIndex(operand), required(values.out, 'out'));
    } else if (command === 'revoke') {
      await revokeHosted(db, roleIndex(operand));
    } else if (command === 'refresh') {
      await refreshHosted(db, values.follow === true);
    } else {
      const enrollment = requireEnrollment(db);
      if (command === 'cert') {
        if (!enrollment.hosted) throw new Error('Certificate installation requires hosted enrollment');
        await installCertificate(db, enrollment, required(values.from, 'from'));
      } else if (command === 'room') {
        if (enrollment.hosted) throw new Error('Hosted enrollment already binds the room alias');
        const pinned = await acceptRoom(db, enrollment, required(values.from, 'from'), required(values.as, 'as'));
        await publishRoom(db, pinned.room, pinned.manifest, enrollment);
      } else if (command === 'send') {
        const accepted = await sendMessage(db, enrollment, operand!, values['request-id'], values.retry, values.json === true);
        if (!accepted) process.exitCode = 1;
      } else {
        await inbox(db, workspace, enrollment, values.follow === true);
      }
    }
  } finally {
    db.close();
  }
}

// The write callback handles stdout failures before any inbox checkpoint.
process.stdout.on('error', () => { process.exitCode = 1; });
main().catch((error: unknown) => {
  console.error(`darkband: ${error instanceof Error ? error.message : 'Unexpected command failure'}`);
  process.exitCode = 1;
});
