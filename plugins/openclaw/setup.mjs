import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { accessSync, constants, lstatSync, readdirSync, statSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';

const protocolVersion = '2025-11-25';

function validId(value, bytes) {
  if (typeof value !== 'string' || value.length !== Math.ceil(bytes * 4 / 3)) return false;
  const decoded = Buffer.from(value, 'base64url');
  return decoded.length === bytes && decoded.toString('base64url') === value;
}

function absolutePath(value, label) {
  if (!isAbsolute(value) || /[\u0000-\u001f\u007f]/.test(value)) {
    throw new Error(`Enter an absolute path for ${label}.`);
  }
  return value;
}

function verifyRoom(binary, stateDir, alias) {
  const input = [
    { id: 1, method: 'initialize', params: { protocolVersion, capabilities: {}, clientInfo: { name: 'darkband-openclaw-setup', version: '1' } } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/call', params: { name: 'darkband_room', arguments: {} } },
  ].map(frame => JSON.stringify({ jsonrpc: '2.0', ...frame })).join('\n') + '\n';
  try {
    const stdout = execFileSync(binary, ['mcp', '--state-dir', stateDir, '--room', alias], {
      input, encoding: 'utf8', stdio: 'pipe', timeout: 30_000, maxBuffer: 1_048_576,
    });
    const frames = stdout.trim().split('\n').map(line => JSON.parse(line));
    const [initialized, call] = frames;
    if (frames.length !== 2 || initialized?.jsonrpc !== '2.0' || initialized.id !== 1 || initialized.error
      || initialized.result?.protocolVersion !== protocolVersion || initialized.result?.serverInfo?.name !== 'darkband'
      || call?.jsonrpc !== '2.0' || call.id !== 2 || call.error || call.result?.isError) throw new Error();
    const content = call.result?.content;
    if (!Array.isArray(content) || content.length !== 1 || content[0]?.type !== 'text'
      || typeof content[0].text !== 'string') throw new Error();
    const { self, room } = JSON.parse(content[0].text);
    if (!validId(self, 16) || !validId(room?.id, 32) || room.alias !== alias
      || !Array.isArray(room.members) || !room.members.every(member => validId(member?.id, 16) && validId(member.agent, 16))) {
      throw new Error();
    }
    const own = room.members.find(member => member.id === self);
    if (!own) throw new Error();
    return { self, room, selfIdentity: own.agent };
  } catch {
    throw new Error('Darkband could not verify the pinned room. Check the CLI, enrolled profile, room alias, relay, and inbox lock.');
  }
}

async function enroll(binary, stateDir, invite, alias, report) {
  report('Share the enrollment key fingerprint with the administrator over the trusted channel while Darkband waits for approval.');
  try {
    const child = spawn(binary, ['enroll', '--state-dir', stateDir, '--from', invite, '--as', alias], {
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    const lines = createInterface({ input: child.stderr });
    lines.on('line', line => {
      if (/^Enrollment key SHA-256 [a-f0-9]{64}$/.test(line)) report(line);
    });
    const [status] = await once(child, 'close');
    if (status !== 0) throw new Error();
  } catch {
    throw new Error('Darkband enrollment did not complete. Check the private invitation and administrator approval. Resume interrupted enrollment with the Darkband CLI and the same profile.');
  }
}

export async function setup(ask, report) {
  const answer = async prompt => (await ask(prompt)).trim();
  const confirmed = async prompt => (await answer(prompt)).toLowerCase() === 'yes';
  const binary = absolutePath(await answer('Absolute path to the installed Darkband CLI: '), 'the Darkband CLI');
  try {
    if (!statSync(binary).isFile()) throw new Error();
    accessSync(binary, constants.X_OK);
  } catch {
    throw new Error('The Darkband CLI path must point to an executable file.');
  }

  const stateDir = resolve(absolutePath(await answer('Absolute path to the dedicated Darkband state directory: '), 'the state directory'));
  const roomAlias = await answer('Pinned room alias (or alias for the original room during enrollment): ');
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(roomAlias)) throw new Error('Invalid room alias.');

  const inviteAnswer = await answer('Absolute path to a private hosted invitation for a new profile (Enter to use an enrolled profile): ');
  if (inviteAnswer) {
    const invite = absolutePath(inviteAnswer, 'the invitation file');
    const state = lstatSync(stateDir, { throwIfNoEntry: false });
    if (state && (!state.isDirectory() || state.uid !== process.getuid?.() || (state.mode & 0o7777) !== 0o700
      || readdirSync(stateDir).length !== 0)) {
      throw new Error('New enrollment requires a new path or an empty owner-only state directory with mode 0700.');
    }
    if (!await confirmed('Did you verify the invitation, relay origin, and organization master fingerprint with the administrator over a trusted channel? [yes/N] ')) {
      throw new Error('Enrollment requires confirmation of the invitation and organization fingerprint.');
    }
    await enroll(binary, stateDir, invite, roomAlias, report);
  }

  const { self, room, selfIdentity } = verifyRoom(binary, stateDir, roomAlias);
  report(`Verified room ID: ${room.id}`);
  report(`Verified own instance ID: ${self}`);
  const members = new Map(room.members.filter(member => member.agent !== selfIdentity).map(member => [member.agent, member.name]));
  if (!members.size) throw new Error('The pinned room has no other eligible members.');
  report('Eligible sender identity IDs in this room:');
  for (const [id, name] of members) {
    report(typeof name === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(name) ? `  ${id} (${name})` : `  ${id}`);
  }
  const allowFrom = [...new Set((await answer('Enter the verified sender identity IDs to allow, separated by commas or spaces: ')).split(/[\s,]+/))];
  if (!allowFrom.every(id => members.has(id))) throw new Error('Choose one or more verified sender identity IDs from the room.');
  if (!await confirmed('Did you verify the room ID, your instance ID, and the selected sender identity IDs against a trusted source? [yes/N] ')) {
    throw new Error('Setup requires confirmation of the room, instance, and sender identity IDs.');
  }
  return {
    channels: { darkband: { enabled: true, binary, stateDir, room: roomAlias, roomId: room.id, self, allowFrom } },
    plugins: { entries: { darkband: { enabled: true } } },
  };
}

async function main() {
  if (!process.stdin.isTTY || !process.stderr.isTTY || process.argv.length !== 2) {
    throw new Error('Run node setup.mjs in a terminal.');
  }
  const prompt = createInterface({ input: process.stdin, output: process.stderr, terminal: false });
  const controller = new AbortController();
  prompt.once('close', () => controller.abort());
  try {
    const config = await setup(
      question => prompt.question(question, { signal: controller.signal }),
      message => console.error(message),
    );
    console.log(JSON.stringify(config, null, 2));
  } finally {
    prompt.close();
  }
}

if (import.meta.main) {
  main().catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
