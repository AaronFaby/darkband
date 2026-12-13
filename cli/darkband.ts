import { homedir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { inbox } from './inbox.ts';
import { acceptRoom, approve, enroll, initialize, requireEnrollment } from './provision.ts';
import { publishRoom } from './relay.ts';
import { sendMessage } from './send.ts';
import { directory, openState } from './state.ts';

const usage: Record<string, string> = {
  init: 'init --relay http://127.0.0.1:8787 --out DIR',
  enroll: 'enroll --from GRANT_FILE --out PROOF_FILE',
  approve: 'approve --author AUTHOR_PROOF --reviewer REVIEWER_PROOF --out ROOM_FILE',
  room: 'room accept --from ROOM_FILE --as ALIAS',
  send: 'send ALIAS [--request-id ID | --retry ID] [--json]',
  inbox: 'inbox [--json] [--follow]',
};

const allowed: Record<string, string[]> = {
  init: ['relay', 'out'], enroll: ['from', 'out'], approve: ['author', 'reviewer', 'out'],
  room: ['from', 'as'], send: ['request-id', 'retry', 'json', 'type'], inbox: ['json', 'follow'],
};

function help(command?: string) {
  if (command && usage[command]) console.log(`Usage: darkband ${usage[command]} [--state-dir PATH]`);
  else console.log(`Usage: darkband [--state-dir PATH] COMMAND\n\n${Object.values(usage).join('\n')}`);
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
    json: { type: 'boolean' }, follow: { type: 'boolean' },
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
  if (extra.length > 0 || (command === 'send' ? !operand : command === 'room' ? operand !== 'accept' : operand !== undefined)) {
    throw new Error(`Usage: darkband ${usage[command]}`);
  }
  if (values['request-id'] !== undefined && values.retry !== undefined) throw new Error('Use either --request-id or --retry');
  if (values.type !== undefined && values.type !== 'text/plain') throw new Error('The local CLI supports text/plain');

  const workspace = directory(values['state-dir'] ?? join(process.env.XDG_STATE_HOME || join(homedir(), '.local', 'state'), 'darkband'), true, true);
  const db = openState(workspace);
  try {
    if (command === 'init') {
      initialize(db, required(values.relay, 'relay'), required(values.out, 'out'));
    } else if (command === 'enroll') {
      enroll(db, required(values.from, 'from'), required(values.out, 'out'));
    } else if (command === 'approve') {
      await approve(db, required(values.author, 'author'), required(values.reviewer, 'reviewer'), required(values.out, 'out'));
    } else {
      const enrollment = requireEnrollment(db);
      if (command === 'room') {
        const pinned = await acceptRoom(db, enrollment, required(values.from, 'from'), required(values.as, 'as'));
        await publishRoom(db, pinned.room, pinned.manifest, enrollment);
      } else if (command === 'send') {
        const accepted = await sendMessage(db, enrollment, operand, values['request-id'], values.retry, values.json === true);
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
