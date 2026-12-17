import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdirSync, readFileSync } from 'node:fs';
import { request } from 'node:http';
import { createServer, get } from 'node:https';
import { join } from 'node:path';
import { test } from 'node:test';
import { compatibility } from '../cli/version.ts';
import { buildRelay } from '../scripts/build-relay.mjs';
import { childProcess, eventually, initializedMasterPin, workspace } from './fixtures/hosted-cli.mjs';

test('standalone service locks its state and trusts proxy headers only on loopback', () => {
  const unit = readFileSync(new URL('../relay/darkband-relay.service', import.meta.url), 'utf8');
  const config = readFileSync(new URL('../relay/standalone.capnp', import.meta.url), 'utf8');
  assert.match(unit, /^StateDirectory=darkband-relay$/m);
  assert.match(unit, /^ExecStart=\/usr\/bin\/flock --nonblock --no-fork (\/var\/lib\/darkband-relay) \S+ --directory-path state=\1$/m);
  assert.match(unit, /^IPAddressDeny=any$/m);
  assert.deepEqual(unit.split('\n').map(line => line.trim()).filter(line => /^IPAddressAllow\s*=/.test(line)),
    ['IPAddressAllow=localhost']);
  assert.match(config, /^ *sockets = \[\(name = "http", address = "127\.0\.0\.1:8787",/m);
  assert.match(config, /^ *http = \(forwardedProtoHeader = "X-Forwarded-Proto"\),/m);
});

test('standalone relay pins the HTTPS origin and delivers queued messages after restart', { timeout: 120000 }, async (t) => {
  const release = process.env.DARKBAND_RELAY_RELEASE;
  const version = release ? process.env.GITHUB_REF_NAME : 'v0.1.0-test';
  const { cwd, origin, port, tlsOptions, track, launch, cli } = await workspace(t, { tls: true, binary: process.env.DARKBAND_BIN });
  if (!release) await buildRelay(cwd, version);
  const executable = release ? join(release, 'dist/darkband-relay') : join(cwd, 'darkband-relay');
  const admin = ['--state-dir', 'admin'];
  const pin = await initializedMasterPin(launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'invites']));
  const token = 'ab'.repeat(32);
  mkdirSync(join(cwd, 'state'), { mode: 0o700 });
  let backend;
  async function start(overrides = {}) {
    const env = { DARKBAND_RELAY_ORIGIN: origin, DARKBAND_MASTER_SHA256: pin, ...overrides };
    const relay = track(childProcess(executable, [
      '--directory-path', 'state=state', '--socket-addr', 'http=127.0.0.1:0', '--control-fd', '1',
    ], { cwd, env }));
    const [, localPort] = await relay.match('stdout', /"port":\s*(\d+)/);
    backend = `http://127.0.0.1:${localPort}`;
    return relay;
  }
  const proxy = createServer(tlsOptions, (req, res) => {
    const upstream = request(backend + req.url, {
      method: req.method, headers: { ...req.headers, 'x-forwarded-proto': 'https' },
    }, (reply) => {
      res.writeHead(reply.statusCode, reply.headers);
      reply.pipe(res);
    });
    upstream.on('error', () => res.destroy());
    req.pipe(upstream);
  });
  proxy.listen(Number(port), '127.0.0.1');
  await once(proxy, 'listening');
  t.after(() => proxy.close());
  async function read(path, headers = {}) {
    const [reply] = await once(get(origin + path, { ca: tlsOptions.cert, headers }), 'response');
    let body = '';
    reply.setEncoding('utf8');
    for await (const chunk of reply) body += chunk;
    return { status: reply.statusCode, body };
  }

  async function expectError(path, headers, status, error) {
    const reply = await read(path, headers);
    assert.equal(reply.status, status, reply.body);
    assert.equal(JSON.parse(reply.body).error, error);
  }

  for (const invalid of [
    { DARKBAND_MASTER_SHA256: undefined }, { DARKBAND_MASTER_SHA256: 'A'.repeat(64) },
    { DARKBAND_RELAY_ORIGIN: undefined }, { DARKBAND_MONITOR_TOKEN: 'invalid' },
    { DARKBAND_RELAY_ORIGIN: 'http://relay.example.com' },
    { DARKBAND_RELAY_ORIGIN: 'http://127.0.0.1:8787' },
    { DARKBAND_RELAY_ORIGIN: 'https://relay.example.com/' },
    { DARKBAND_RELAY_ORIGIN: 'https://relay.example.com/relay' },
    { DARKBAND_RELAY_ORIGIN: 'https://[invalid' },
    { DARKBAND_RELAY_ORIGIN: 'https://relay.example.com:443' },
  ]) {
    const server = await start(invalid);
    await expectError('/health', {}, 503, 'unconfigured_relay');
    await server.stop();
  }
  const first = await start();
  const direct = await fetch(backend + '/health');
  assert.equal(direct.status, 403);
  assert.equal((await direct.json()).error, 'https_required');
  await expectError('/health', { host: '127.0.0.1' }, 403, 'invalid_origin');
  await expectError('/web/', { host: `localhost:${port}`, 'x-forwarded-host': new URL(origin).host }, 403, 'invalid_origin');
  assert.deepEqual(JSON.parse((await read('/health')).body), { ok: true, version, compatibility });
  assert.ok((await read('/web/')).body.includes(`name="darkband-master" content="${pin}"`));
  const roles = ['author', 'reviewer'];
  const agents = roles.map((role) => launch(['--state-dir', role, 'enroll', '--from', `invites/${role}.json`, '--as', 'review']));
  const keys = await Promise.all(agents.map(async (agent) => (await agent.match('stderr', /Enrollment key SHA-256 ([a-f0-9]{64})/))[1]));
  await eventually(async () => {
    const pending = JSON.parse(await cli([...admin, 'pending']));
    return pending.length === keys.length && pending.every(({ fingerprint }, i) => fingerprint === keys[i]);
  }, 'Enrollment proofs did not arrive');
  await cli([...admin, 'approve', '--author', keys[0], '--reviewer', keys[1]]);
  for (const { status, stderr } of await Promise.all(agents.map(({ done }) => done))) assert.equal(status, 0, stderr);
  const sent = JSON.parse(await cli(['--state-dir', 'author', 'send', 'review', '--request-id', 'offline', '--json'],
    { input: 'Queued before restart' }));
  await first.stop();
  await start({ DARKBAND_MONITOR_TOKEN: token });
  const received = JSON.parse(await cli(['--state-dir', 'reviewer', 'inbox', '--json']));
  assert.equal(received.msg_id, sent.msg_id);
  assert.equal(received.body, 'Queued before restart');
  const health = await cli(['monitor', '--state-dir', 'monitor', '--relay', origin, '--master-sha256', pin],
    { env: { DARKBAND_MONITOR_TOKEN: token } });
  assert.match(health, /monitor_transport ok/);
});
