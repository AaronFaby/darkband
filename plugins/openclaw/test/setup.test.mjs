import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { setup } from '../setup.mjs';

const fixture = {
  self: Buffer.alloc(16, 1).toString('base64url'),
  peer: Buffer.alloc(16, 2).toString('base64url'),
  peerInstance: Buffer.alloc(16, 3).toString('base64url'),
  roomId: Buffer.alloc(32, 4).toString('base64url'),
  selfIdentity: Buffer.alloc(16, 5).toString('base64url'),
  sibling: Buffer.alloc(16, 6).toString('base64url'),
};

function scenario(t) {
  const root = mkdtempSync(join(tmpdir(), 'darkband-openclaw-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const binary = join(root, 'darkband binary');
  const stateDir = join(root, 'profile');
  const invite = join(root, 'secret invitation');
  const expectedLog = join(root, 'commands');
  const room = 'project-room';
  const { self, peer, peerInstance, roomId } = fixture;
  const reported = [];
  writeFileSync(binary, `#!/usr/bin/env node
const assert = require('node:assert/strict');
const { appendFileSync, readFileSync } = require('node:fs');
const args = process.argv.slice(2);
const { stateDir, invite, expectedLog, room, self, selfIdentity, sibling, peer, peerInstance, roomId } = ${JSON.stringify({
    stateDir, invite, expectedLog, room, ...fixture,
  })};
appendFileSync(expectedLog, args[0] + '\\n');
if (args[0] === 'enroll') {
  assert.deepEqual(args, ['enroll', '--state-dir', stateDir, '--from', invite, '--as', room]);
  console.error('Sensitive child stderr');
  console.log('Sensitive child stdout');
  console.error('Enrollment key SHA-256 ' + 'a'.repeat(64));
} else {
  assert.deepEqual(args, ['mcp', '--state-dir', stateDir, '--room', room]);
  const frames = readFileSync(0, 'utf8').trim().split('\\n').map(line => JSON.parse(line));
  assert.deepEqual(frames.map(frame => frame.method), ['initialize', 'notifications/initialized', 'tools/call']);
  assert.deepEqual(frames[2].params, { name: 'darkband_room', arguments: {} });
  const { protocolVersion } = frames[0].params;
  console.log(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion, serverInfo: { name: 'darkband' } } }));
  const text = JSON.stringify({ self, room: { id: roomId, alias: room, members: [
    { id: self, agent: selfIdentity, name: 'self' },
    { id: sibling, agent: selfIdentity, name: 'self' },
    { id: peerInstance, agent: peer, name: 'peer' },
  ] } });
  console.log(JSON.stringify({ jsonrpc: '2.0', id: 2, result: { content: [{ type: 'text', text }] } }));
}
`, { mode: 0o700 });

  const run = (...answers) => {
    const remaining = [binary, stateDir, room, ...answers];
    return setup(async () => {
      assert.ok(remaining.length, 'Unexpected prompt');
      return remaining.shift();
    }, message => reported.push(message));
  };
  return { binary, stateDir, invite, expectedLog, room, reported, run };
}

test('setup emits configuration using the verified room, instance, and selected identity', async t => {
  const { binary, stateDir, room, expectedLog, reported, run } = scenario(t);
  const { self, peer, roomId } = fixture;
  const config = await run('', peer, 'yes');
  assert.deepEqual(config, {
    channels: { darkband: { enabled: true, binary, stateDir, room, roomId, self, allowFrom: [peer] } },
    plugins: { entries: { darkband: { enabled: true } } },
  });
  assert.equal(readFileSync(expectedLog, 'utf8'), 'mcp\n');
  assert.ok(reported.some(message => message.includes(roomId)));
  assert.ok(reported.some(message => message.includes(self)));
});

test('setup requires another sender identity ID and confirmation of the pinned values', async t => {
  const { reported, run } = scenario(t);
  await assert.rejects(run('', fixture.peerInstance), /Choose one or more verified sender identity IDs/);
  await assert.rejects(run('', fixture.selfIdentity), /Choose one or more verified sender identity IDs/);
  assert.ok(reported.every(line => !line.includes(fixture.selfIdentity)));
  await assert.rejects(run('', fixture.peer, ''), /Setup requires confirmation/);
});

test('enrollment requires trusted confirmation and only displays the public fingerprint', async t => {
  const { invite, expectedLog, reported, run } = scenario(t);
  await assert.rejects(run(invite, 'no'), /Enrollment requires confirmation/);
  assert.equal(existsSync(expectedLog), false);
  const config = await run(invite, 'yes', fixture.peer, 'yes');
  assert.equal(readFileSync(expectedLog, 'utf8'), 'enroll\nmcp\n');
  assert.ok(reported.includes('Enrollment key SHA-256 ' + 'a'.repeat(64)));
  assert.doesNotMatch(reported.join('\n'), /Sensitive child|secret invitation/);
  assert.doesNotMatch(JSON.stringify(config), /secret invitation/);
});

test('setup refuses to run unattended', () => {
  const script = fileURLToPath(new URL('../setup.mjs', import.meta.url));
  const result = spawnSync(process.execPath, [script], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, '');
  assert.match(result.stderr, /Run node setup.mjs in a terminal/);
});
