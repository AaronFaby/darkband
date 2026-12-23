import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { childProcess, eventually, initializedMasterPin, workspace } from './fixtures/hosted-cli.mjs';
import { start } from './fixtures/hosted-relay.mjs';

const terminal = fileURLToPath(new URL('./fixtures/connect-terminal.py', import.meta.url));
const source = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));

test('connect verifies an invitation, resumes approval and checks an existing room before showing setup', { timeout: 90000 }, async t => {
  const { cwd, port, origin, track, cli, launch, meta } = await workspace(t);
  const wizard = (args, steps = []) => track(childProcess(process.env.PYTHON || 'python3',
    [terminal, ...(process.env.DARKBAND_BIN ? [process.env.DARKBAND_BIN] : [process.execPath, source]), 'connect', ...args],
    { cwd }, JSON.stringify(steps)));
  async function transcript(command, expected) {
    const { status, stdout, stderr } = await command.done;
    assert.equal(status, expected, stdout + stderr);
    return stdout;
  }
  const admin = ['--state-dir', 'admin'];
  const pin = await initializedMasterPin(launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants']));
  const state = join(cwd, 'my profile');
  const profile = ['--state-dir', state];
  const invitation = join(cwd, 'grants/author.json');
  const args = [...profile, '--from', invitation, '--room', 'code-review'];
  const verify = ['Organization SHA-256', pin];
  const approve = ['Submit enrollment', 'yes'];
  assert.match(await cli(['connect', '--help']), /default: code-review/);
  await cli(['connect', ...args], { failure: /interactive terminal/ });
  assert.match(await transcript(wizard(['--state-dir', cwd + '/admin']), 1), /dedicated agent profile/);
  assert.match(await transcript(wizard(args, [['Organization SHA-256', '0'.repeat(64)]]), 1), /master fingerprint/);
  assert.match(await transcript(wizard(args, [verify, ['Submit enrollment', '']]), 1), /cancelled/);
  assert.equal(existsSync(state), false);

  const relay = await start(cwd, pin, port);
  t.after(relay.stop);
  const interrupted = await transcript(wizard([], [
    ['Absolute path to an existing', state], ['Absolute path to the private', invitation],
    verify, ['Local alias for the original room [code-review]', ''], approve, ['Enrollment key SHA-256', null],
  ]), 130);
  const key = /Enrollment key SHA-256 ([a-f0-9]{64})/;
  const authorKey = interrupted.match(key)[1];
  const enrolled = wizard(args, [verify, approve, ['Number:', '1']]);
  const reviewer = launch(['enroll', '--state-dir', 'reviewer', '--from', 'grants/reviewer.json']);
  const [, reviewerKey] = await reviewer.match('stderr', key);
  const [, resumedKey] = await enrolled.match('stdout', key);
  assert.equal(authorKey, resumedKey);
  await eventually(async () => JSON.parse(await cli([...admin, 'pending'])).every(p => p.fingerprint), 'Missing proof');
  await cli([...admin, 'approve', '--author', authorKey, '--reviewer', reviewerKey]);
  await transcript(reviewer, 0);
  assert.equal(meta('reviewer', 'hosted:enrollment').alias, 'code-review');
  const output = await transcript(enrolled, 0);
  const saved = meta('my profile', 'hosted:enrollment');
  assert.ok(output.includes(saved.proof.grant.instanceId));
  assert.match(output, /Darkband Doctor[\s\S]+Verified member[\s\S]+\[mcp_servers.darkband\]/);
  assert.ok(!output.includes(saved.seed) && !output.includes(saved.proof.signature));

  // Launch exactly the local transport described by the generated Codex snippet.
  const command = JSON.parse(output.match(/^command = (.+)$/m)[1]);
  const argv = JSON.parse(output.match(/^args = (.+)$/m)[1]);
  assert.equal(command, process.env.DARKBAND_BIN || process.execPath);
  assert.deepEqual(argv, [...(process.env.DARKBAND_BIN ? [] : [source]), 'mcp', '--state-dir', state, '--room', 'code-review']);
  const input = [
    { id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'connect-test', version: '1' } } },
    { method: 'notifications/initialized' },
    { id: 2, method: 'tools/call', params: { name: 'darkband_room', arguments: {} } },
  ].map(frame => JSON.stringify({ jsonrpc: '2.0', ...frame })).join('\n') + '\n';
  const frames = execFileSync(command, argv, { cwd, input, encoding: 'utf8', timeout: 15000 }).trim().split('\n');
  const details = JSON.parse(JSON.parse(frames[1]).result.content[0].text);
  assert.equal(details.self, saved.proof.grant.instanceId);
  assert.equal(details.room.alias, 'code-review');

  const db = join(state, 'state.sqlite');
  const before = readFileSync(db);
  assert.match(await transcript(wizard(args), 1), /Already enrolled/);
  assert.match(await transcript(wizard([...profile, '--room', 'missing']), 1), /pinned room/);
  const claude = await transcript(wizard(profile, [['Number:', '1'], ['Number:', '2'], ['Channels wake-ups', '']]), 0);
  assert.match(claude, /"mcpServers"/);
  assert.doesNotMatch(claude, /--claude-channel|--allow-send|--allow-files/);
  await relay.stop();
  const offline = await transcript(wizard([...profile, '--room', 'code-review'], [['Number:', '1']]), 1);
  assert.match(offline, /Resolve the Doctor errors/);
  assert.doesNotMatch(offline, /mcp_servers/);
  assert.deepEqual(readFileSync(db), before);
});
