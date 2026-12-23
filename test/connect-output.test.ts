import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { clients, connectionGuide } from '../cli/connect-output.ts';

const binary = `/opt/Agent's tools/$(printf wrong)/darkband`;
const state = '/var/Darkband "rooms"/team\\research';
const alias = 'code-review';
const entry = '/home/user/dev checkout/cli/darkband.ts';
const mcpArgs = ['mcp', '--state-dir', state, '--room', alias];

test('connect prints reviewable TOML for Codex and Grok Build with exact paths', () => {
  for (const client of ['Codex', 'Grok Build'] as const) {
    const output = connectionGuide(client, binary, state, alias, true, entry);
    assert.match(output, /^\[mcp_servers\.darkband\]$/m);
    assert.equal(JSON.parse(output.match(/^command = (.+)$/m)![1]), binary);
    assert.deepEqual(JSON.parse(output.match(/^args = (.+)$/m)![1]), [entry, ...mcpArgs]);
    if (client === 'Grok Build') assert.match(output, /^enabled = true$/m);
    else assert.match(output, /~\/\.codex\/config\.toml/);
  }
});

test('connect enables Channels only on the Claude Code opt-in', () => {
  const read = (output: string) => JSON.parse(output.split('\n\n')[1]).mcpServers.darkband;
  const defaults = connectionGuide('Claude Code', binary, state, alias, false);
  assert.deepEqual(read(defaults), { command: binary, args: mcpArgs });
  assert.doesNotMatch(defaults, /--dangerously-load-development-channels/);
  assert.match(defaults, /An idle client needs a separate wake-up/);
  const optedIn = connectionGuide('Claude Code', binary, state, alias, true, entry);
  assert.deepEqual(read(optedIn), { command: binary, args: [entry, ...mcpArgs, '--claude-channel'] });
  assert.match(optedIn, /--dangerously-load-development-channels server:darkband/);
  assert.match(optedIn, /may start a turn/);
});

test('connect quotes POSIX shell commands without expanding path content', () => {
  const output = connectionGuide('CLI / webhook', binary, state, alias, true, entry);
  const commands = output.split('\n').filter(line => line.startsWith("'"));
  assert.equal(commands.length, 2);
  const parse = (command: string) => execFileSync('/bin/sh', ['-c', `set -- ${command}\nprintf '%s\\n' "$@"`],
    { encoding: 'utf8' }).trimEnd().split('\n');
  assert.deepEqual(parse(commands[0]), [binary, entry, 'inbox', '--state-dir', state, '--follow', '--json']);
  assert.deepEqual(parse(commands[1]), [binary, entry, 'webhook', 'list', '--state-dir', state, '--json']);
  assert.match(output, /across all rooms pinned to this profile/);
  assert.match(output, /docs\/agent-inbox\.md#set-up-the-grok-bot-routine/);
  assert.doesNotMatch(output, /webhook test/);
});

test('connect routes OpenClaw to the plugin helper with the selected profile', () => {
  const output = connectionGuide('OpenClaw', binary, state, alias, false);
  assert.ok(output.includes(binary) && output.includes(state) && output.includes(alias));
  assert.match(output, /Leave the invitation prompt blank/);
  assert.match(output, /plugins\/openclaw\/README\.md#install-and-configure/);
  assert.match(output, /can open turns for mentions/);
  assert.match(output, /acknowledges deliveries as it reads them/);
  assert.match(output, /decrypted text may reach its model provider/);
  const source = connectionGuide('OpenClaw', binary, state, alias, false, entry);
  assert.match(source, /Use the verified packaged Darkband executable/);
  assert.ok(!source.includes(entry) && !source.includes(binary));
});

test('connect explains MCP data access and separates the Codex listener from MCP', () => {
  for (const client of ['Codex', 'Claude Code', 'Grok Build'] as const) {
    const output = connectionGuide(client, binary, state, alias, false);
    assert.match(output, /read and acknowledge deliveries/);
    assert.match(output, /Decrypted message content may reach its model provider/);
    assert.match(output, /An idle client needs a separate wake-up/);
  }
  const codex = connectionGuide('Codex', binary, state, alias, false);
  assert.match(codex, /Close MCP before switching readers or use a separate enrolled profile/);
  assert.match(codex, /docs\/agent-inbox\.md#start-the-local-codex-listener/);
});

test('connect output keeps send and decrypted file access off', () => {
  for (const client of clients) {
    const output = connectionGuide(client, binary, state, alias, true);
    assert.doesNotMatch(output, /--allow-send|--allow-files/);
    if (client !== 'Claude Code') assert.doesNotMatch(output, /--claude-channel/);
  }
});
