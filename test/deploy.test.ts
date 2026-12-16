import assert from 'node:assert/strict';
import { execFileSync, type ExecFileSyncOptionsWithStringEncoding } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { deploy } from '../cli/deploy.ts';
import { openState, setMetadata } from '../cli/state.ts';

const source = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));
const account = 'a'.repeat(32);
const workerId = 'b'.repeat(32);
const masterHash = 'c'.repeat(64);
const monitorToken = 'd'.repeat(64);
const apiToken = 'synthetic-cloudflare-api-token';
const relay = 'https://staging-darkband.example.workers.dev';
const workers = `https://api.cloudflare.com/client/v4/accounts/${account}/workers`;
const success = (result: object) => Response.json({ success: true, result });

function temporary(t: TestContext): string {
  const directory = mkdtempSync(join(realpathSync(tmpdir()), 'darkband-deploy-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return directory;
}

function administrator(t: TestContext, origin = relay, pin = masterHash): string {
  const directory = temporary(t);
  const db = openState(directory);
  try { setMetadata(db, 'hosted:admin', { relay: origin, masterHash: pin }); }
  finally { db.close(); }
  return directory;
}

function credentials(t: TestContext, token = apiToken) {
  for (const [name, value] of Object.entries({
    CLOUDFLARE_ACCOUNT_ID: account, CLOUDFLARE_API_TOKEN: token, DARKBAND_MONITOR_TOKEN: monitorToken,
  })) {
    const previous = process.env[name];
    process.env[name] = value;
    t.after(() => {
      if (previous === undefined) delete process.env[name];
      else process.env[name] = previous;
    });
  }
}

test('CLI previews the default relay after hosted init and preserves administrator state', (t) => {
  const workspace = temporary(t);
  const state = join(workspace, 'admin');
  const origin = 'https://darkband-relay.example.workers.dev';
  const offlineFetch = 'globalThis.fetch = () => { throw new Error("Unexpected network request") }';
  const options: ExecFileSyncOptionsWithStringEncoding = {
    cwd: workspace,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH,
      DARKBAND_MONITOR_TOKEN: monitorToken,
      NODE_OPTIONS: `--import=data:text/javascript,${encodeURIComponent(offlineFetch)}`,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  };
  execFileSync(process.execPath, [source, 'init', '--remote', '--state-dir', state, '--relay', origin, '--out', 'invites'], options);
  const stateFile = join(state, 'state.sqlite');
  const before = readFileSync(stateFile);
  const preview = execFileSync(process.execPath, [source, 'deploy', '--state-dir', state], options);
  assert.match(preview, /Preview for https:\/\/darkband-relay\.example\.workers\.dev/);
  assert.match(preview, /DARKBAND_MONITOR_TOKEN/);
  assert.match(preview, /--apply/);
  assert.ok(!preview.includes(monitorToken));
  assert.deepEqual(readFileSync(stateFile), before);
});

test('deployment validates hosted state before using credentials or the network', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', () => { throw new Error('Unexpected network request'); });
  const absent = join(temporary(t), 'absent');
  await assert.rejects(deploy(absent, false), /init --remote/);
  assert.ok(!existsSync(absent));
  for (const origin of ['http://127.0.0.1:5000', 'https://example.org', `${relay}/`, `${relay}:8443`, `${relay}\n`]) {
    await assert.rejects(deploy(administrator(t, origin), false), /https:\/\/WORKER.SUBDOMAIN.workers.dev/);
  }
  await assert.rejects(deploy(administrator(t, relay, 'bad-pin'), false), /invalid master fingerprint/);
  credentials(t, '');
  await assert.rejects(deploy(administrator(t), true), /CLOUDFLARE_API_TOKEN.*Workers Scripts Write/);
  assert.equal(fetch.mock.callCount(), 0);
});

test('apply creates the named relay, deploys to the created ID, and waits for health', async (t) => {
  credentials(t);
  const state = administrator(t);
  const stateFile = join(state, 'state.sqlite');
  const before = readFileSync(stateFile);
  const messages = t.mock.method(console, 'log', () => {});
  let healthChecks = 0;
  const fetch = t.mock.method(globalThis, 'fetch', async (url: string, options: RequestInit) => {
    assert.equal(options.redirect, 'error');
    assert.ok(options.signal);
    const headers = new Headers(options.headers);
    if (url === `${relay}/health`) {
      assert.ok(!headers.has('authorization'));
      healthChecks++;
      return healthChecks === 1 ? Response.json({ ok: false }, { status: 503 }) : Response.json({ ok: true });
    }
    assert.equal(headers.get('authorization'), `Bearer ${apiToken}`);
    if (url === `${workers}/subdomain`) {
      assert.equal(options.method, 'GET');
      return success({ subdomain: 'example' });
    }
    assert.equal(options.method, 'POST');
    const body = JSON.parse(String(options.body));
    if (url === `${workers}/workers`) {
      assert.equal(body.name, 'staging-darkband');
      assert.deepEqual(body.subdomain, { enabled: true, previews_enabled: false });
      assert.equal(body.observability.redact_query_string, true);
      return success({ id: workerId, name: 'staging-darkband' });
    }
    assert.equal(url, `${workers}/workers/${workerId}/versions?deploy=true`);
    assert.deepEqual(body.exports.Room, { type: 'durable-object', storage: 'sqlite' });
    assert.deepEqual(body.bindings, [
      { name: 'ROOMS', type: 'durable_object_namespace', class_name: 'Room' },
      { name: 'DARKBAND_MASTER_SHA256', type: 'plain_text', text: masterHash },
      { name: 'DARKBAND_MONITOR_TOKEN', type: 'secret_text', text: monitorToken },
    ]);
    assert.equal(body.main_module, 'index.js');
    assert.ok(Buffer.from(body.modules[0].content_base64, 'base64').length > 0);
    return success({ id: '00000000-0000-0000-0000-000000000001' });
  });
  await deploy(state, true);
  assert.deepEqual(readFileSync(stateFile), before);
  assert.deepEqual(fetch.mock.calls.map(({ arguments: [url] }) => url), [
    `${workers}/subdomain`, `${workers}/workers`, `${workers}/workers/${workerId}/versions?deploy=true`,
    `${relay}/health`, `${relay}/health`,
  ]);
  const output = messages.mock.calls.flatMap(({ arguments: args }) => args).join('\n');
  assert.match(output, /Relay ready.*staging-darkband/);
  assert.match(output, /darkband enroll --from INVITE/);
  assert.ok(!output.includes(apiToken) && !output.includes(monitorToken));
});

test('apply stops on a mismatched account, an existing Worker, or an unsuccessful version upload', async (t) => {
  credentials(t);
  const state = administrator(t);
  let scenario: 'subdomain' | 'conflict' | 'version' = 'subdomain';
  const fetch = t.mock.method(globalThis, 'fetch', async (url: string) => {
    if (url === `${workers}/subdomain`) return success({ subdomain: scenario === 'subdomain' ? 'other' : 'example' });
    if (url === `${workers}/workers`) {
      return scenario === 'conflict' ? Response.json({ success: false }, { status: 409 })
        : success({ id: workerId, name: 'staging-darkband' });
    }
    assert.equal(url, `${workers}/workers/${workerId}/versions?deploy=true`);
    return Response.json({ success: false, errors: [{ code: 10021, message: `${apiToken} ${monitorToken}` }] }, { status: 400 });
  });
  await assert.rejects(deploy(state, true), /subdomain does not match/);
  assert.equal(fetch.mock.callCount(), 1);
  scenario = 'conflict';
  await assert.rejects(deploy(state, true), /Worker staging-darkband already exists/);
  assert.equal(fetch.mock.callCount(), 3);
  scenario = 'version';
  await assert.rejects(deploy(state, true), (error: Error) => {
    assert.match(error.message, /HTTP 400, code 10021.*was created.*dashboard/);
    assert.ok(!error.message.includes(apiToken) && !error.message.includes(monitorToken));
    return true;
  });
  assert.equal(fetch.mock.callCount(), 6);
});
