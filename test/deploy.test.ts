import assert from 'node:assert/strict';
import { execFileSync, type ExecFileSyncOptionsWithStringEncoding } from 'node:child_process';
import { hash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, realpathSync, renameSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import timers from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { deploy } from '../cli/deploy.ts';
import { setupClient, setupIdentity } from '../cli/setup.ts';
import { openState, setMetadata } from '../cli/state.ts';
import { compatibility, version } from '../cli/version.ts';

const source = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));
const account = 'a'.repeat(32);
const workerId = 'b'.repeat(32);
const masterHash = 'c'.repeat(64);
const monitorToken = 'd'.repeat(64);
const apiToken = 'synthetic-cloudflare-api-token';
const relay = 'https://staging-darkband.example.workers.dev';
const workers = `https://api.cloudflare.com/client/v4/accounts/${account}/workers`;
const hostname = 'chat.example.com';
const customRelay = `https://${hostname}`;
const customName = `darkband-${hash('sha256', hostname).slice(0, 24)}`;
const zone = { id: 'f'.repeat(32), name: 'example.com', status: 'active', account: { id: account } };
const zones = 'https://api.cloudflare.com/client/v4/zones';
const zoneURL = (name: string) => `${zones}?name=${name}&account.id=${account}`;
const domainsURL = `${workers}/domains?hostname=${hostname}`;
const dnsURL = `${zones}/${zone.id}/dns_records?name=${hostname}`;
const domain = { hostname, zone_id: zone.id, service: customName, enabled: true, previews_enabled: false };
const createdMapping = { ...domain, id: '1'.repeat(40) };
const mapping = { ...createdMapping, environment: 'production' };
const oldVersion = '00000000-0000-0000-0000-000000000001';
const newVersion = '00000000-0000-0000-0000-000000000002';
const deploymentId = (n: number) => `10000000-0000-0000-0000-00000000000${n}`;
const namespaceId = 'e'.repeat(32);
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
  for (const origin of ['http://127.0.0.1:5000', 'https://127.0.0.1', 'https://localhost', 'https://workers.dev',
    'https://a.workers.dev', 'https://a.b.c.workers.dev', 'https://bad_name.example.com', 'https://-a.example.com',
    `${customRelay}:8443`, `${customRelay}/web`, `${relay}/`, `${relay}:8443`, `${relay}\n`]) {
    await assert.rejects(deploy(administrator(t, origin), false), /https:\/\/WORKER.SUBDOMAIN.workers.dev/);
  }
  await assert.rejects(deploy(administrator(t, relay, 'bad-pin'), false), /invalid master fingerprint/);
  credentials(t, '');
  await assert.rejects(deploy(administrator(t), true), /CLOUDFLARE_API_TOKEN.*Workers Scripts Write/);
  assert.equal(fetch.mock.callCount(), 0);
});

function recordDelays(t: TestContext) {
  const delays: number[] = [];
  t.mock.method(timers, 'setTimeout', async (ms = 0) => { delays.push(ms); });
  return delays;
}

test('guided Cloudflare deployment requires the reviewed target and keeps credentials local', async t => {
  credentials(t);
  const root = temporary(t);
  setupIdentity(root);
  using db = openState(root);
  let active = true;
  let lockDuringLookup = true;
  const request = setupClient(db, root, () => active);
  const call = async (action: string, input = {}) => {
    const result = await request(action, input);
    const json = JSON.stringify(result);
    for (const secret of [apiToken, monitorToken, account]) assert.ok(!json.includes(secret));
    return JSON.parse(json);
  };
  const fetch = t.mock.method(globalThis, 'fetch', async (url: string, options: RequestInit) => {
    const auth = new Headers(options.headers).get('authorization');
    if (url.startsWith(workers + '/')) {
      assert.equal(auth, 'Bearer ' + apiToken);
      if (url === workers + '/subdomain') {
        if (lockDuringLookup) active = false;
        return success({ subdomain: 'example' });
      }
      if (url === workers + '/workers') return success({ id: workerId, name: 'staging-darkband' });
      assert.equal(url, workers + '/workers/' + workerId + '/versions?deploy=true');
      const upload = JSON.parse(String(options.body));
      assert.equal(upload.bindings.find((b: {name: string}) => b.name === 'DARKBAND_MASTER_SHA256').text, pin);
      return success({ id: oldVersion });
    }
    assert.equal(auth, null);
    if (url === relay + '/health') return Response.json({ ok: true, version, compatibility, workerVersionId: oldVersion });
    assert.equal(url, relay + '/web/');
    return new Response(`<meta name="darkband-master" content="${pin}">`);
  });
  await call('setup');
  const options = { provider: 'cloudflare', label: 'Team', owner: 'alice', relay, policy: 'strict',
    allowCoHosted: false, coHosted: false };
  await assert.rejects(call('initialize', { ...options, relay: 'https://workers.dev' }), /custom domain/);
  const { masterHash: pin } = await call('initialize', options);
  renameSync(join(root, 'master.json'), join(root, 'offline.json'));
  const preview = await call('backup', { confirmed: true });
  assert.equal(preview.worker, 'staging-darkband');
  assert.equal(preview.accountSuffix, account.slice(-6));
  await assert.rejects(call('deploy', { relay }), /Invalid setup/);
  await assert.rejects(call('deploy', { relay: customRelay, confirmed: true }), /Invalid setup/);
  assert.equal(fetch.mock.callCount(), 0);
  await assert.rejects(call('deploy', { relay, confirmed: true }), /Check the terminal/);
  assert.equal(fetch.mock.callCount(), 1);
  lockDuringLookup = false;
  active = true;
  assert.equal((await call('deploy', { relay, confirmed: true })).stage, 'enroll');
  await assert.rejects(call('deploy', { relay, confirmed: true }), /Invalid setup/);
  assert.equal(fetch.mock.calls.filter(c => c.arguments[0] === workers + '/workers').length, 1);
});

test('apply creates the named relay, deploys to the created ID, and keeps the short workers.dev wait', async (t) => {
  credentials(t);
  const delays = recordDelays(t);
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
      return healthChecks !== 2 ? Response.json({ ok: false }, { status: 503 })
        : Response.json({ ok: true, version, compatibility, workerVersionId: oldVersion });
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
      { name: 'DARKBAND_WORKER_VERSION', type: 'version_metadata' },
      { name: 'DARKBAND_MONITOR_TOKEN', type: 'secret_text', text: monitorToken },
    ]);
    assert.equal(body.main_module, 'index.js');
    assert.ok(Buffer.from(body.modules[0].content_base64, 'base64').length > 0);
    return success({ id: oldVersion });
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

  delays.length = 0;
  await assert.rejects(deploy(state, true), /did not become healthy/);
  assert.deepEqual(delays, [1000, 2000, 4000, 4000, 4000]);
});

function customSetup(t: TestContext) {
  credentials(t);
  const state = administrator(t, customRelay);
  const messages = t.mock.method(console, 'log', () => {});
  const writes: string[] = [];
  const scenario = {
    zones: [zone], occupied: false, dnsConflict: false, raced: false, workersDev: false,
    attached: { ...createdMapping }, observed: { ...createdMapping }, pin: masterHash, active: newVersion,
    unhealthyChecks: 0, unavailablePages: 0, attachStatus: 200,
    dnsResponse: undefined as Response | undefined,
  };
  const fetch = t.mock.method(globalThis, 'fetch', async (url: string, request: RequestInit) => {
    assert.equal(request.redirect, 'error');
    const headers = new Headers(request.headers);
    if (url.startsWith(customRelay)) {
      assert.ok(!headers.has('authorization'));
      if (url === `${customRelay}/health`) {
        if (scenario.unhealthyChecks-- > 0) return new Response(null, { status: 503 });
        return Response.json({ ok: true, workerVersionId: newVersion, version, compatibility });
      }
      assert.equal(url, `${customRelay}/web/`);
      if (scenario.unavailablePages-- > 0) return new Response(null, { status: 503 });
      return new Response(`<meta name="darkband-master" content="${scenario.pin}">`);
    }
    assert.equal(headers.get('authorization'), `Bearer ${apiToken}`);
    if (request.method === 'GET') {
      if (url === zoneURL(hostname)) return success([]);
      if (url === zoneURL(zone.name)) return success(scenario.zones);
      if (url === domainsURL) return success(scenario.occupied || writes.includes('PUT') ? [scenario.observed] : []);
      if (url === dnsURL) return scenario.dnsResponse
        ?? success(scenario.dnsConflict || (scenario.raced && writes.length) ? [{ name: hostname }] : []);
      if (url === `${workers}/scripts/${customName}/deployments?per_page=2`) {
        return success({ deployments: [{ id: deploymentId(1), versions: [{ version_id: scenario.active, percentage: 100 }] }] });
      }
      assert.equal(url, `${workers}/workers/${customName}`);
      return success({
        id: workerId, name: customName, subdomain: { enabled: scenario.workersDev, previews_enabled: false },
        observability: { redact_query_string: true },
      });
    }
    writes.push(request.method!);
    const body = JSON.parse(String(request.body));
    if (url === `${workers}/workers`) {
      assert.equal(body.name, customName);
      assert.deepEqual(body.subdomain, { enabled: false, previews_enabled: false });
      return success({ name: customName, id: workerId });
    }
    if (url === `${workers}/workers/${workerId}/versions?deploy=true`) {
      assert.equal(body.bindings.find((b: { name: string }) => b.name === 'DARKBAND_MASTER_SHA256').text, masterHash);
      return success({ id: newVersion });
    }
    assert.equal(url, `${workers}/domains`);
    assert.deepEqual(body, { ...domain, environment: 'production' });
    if (scenario.attachStatus !== 200) {
      return Response.json({ success: false, errors: [{ message: `${apiToken} ${monitorToken}` }] }, { status: scenario.attachStatus });
    }
    return success(scenario.attached);
  });
  return { state, writes, scenario, messages, fetch };
}

test('custom domain deploy creates a private Worker before attaching and verifying the exact hostname', async (t) => {
  const { state, writes, fetch, messages } = customSetup(t);
  await deploy(state, false);
  assert.equal(fetch.mock.callCount(), 0);
  await deploy(state, true);
  assert.deepEqual(writes, ['POST', 'POST', 'PUT']);
  const urls = fetch.mock.calls.map(({ arguments: [url] }) => url);
  assert.ok(!urls.includes(`${workers}/subdomain`));
  assert.deepEqual(urls.filter(url => String(url).startsWith(customRelay)), [`${customRelay}/health`, `${customRelay}/web/`]);
  assert.ok(urls.lastIndexOf(domainsURL) > urls.indexOf(`${workers}/domains`));
  const output = messages.mock.calls.flatMap(({ arguments: args }) => args).join('\n');
  assert.ok(output.includes(`Relay ready at ${customRelay}`));
  assert.ok(!output.includes(apiToken) && !output.includes(monitorToken));
});

test('custom creation waits past the workers.dev budget for health and a reachable inbox without reattaching', async (t) => {
  const { state, scenario, writes, messages } = customSetup(t);
  const delays = recordDelays(t);
  scenario.unhealthyChecks = 6;
  scenario.unavailablePages = 1;
  await deploy(state, true);
  assert.ok(delays.reduce((sum, ms) => sum + ms, 0) > 15_000);
  assert.deepEqual(writes, ['POST', 'POST', 'PUT']);
  assert.ok(messages.mock.calls.some(call => call.arguments[0] === `Relay ready at ${customRelay}`));
});

test('custom creation times out on health alone after five minutes of retries', async (t) => {
  const { state, scenario, fetch } = customSetup(t);
  const delays = recordDelays(t);
  scenario.unhealthyChecks = Infinity;
  await assert.rejects(deploy(state, true), (error: Error) => {
    assert.match(error.message, /\/health.*DNS and TLS.*was deployed/);
    assert.doesNotMatch(error.message, /pin/);
    return true;
  });
  assert.equal(delays.reduce((sum, ms) => sum + ms, 0), 300_000);
  assert.ok(!fetch.mock.calls.some(call => call.arguments[0] === `${customRelay}/web/`));
});

test('custom creation times out on an unavailable inbox even when health is ready', async (t) => {
  const { state, scenario } = customSetup(t);
  const delays = recordDelays(t);
  scenario.unavailablePages = Infinity;
  await assert.rejects(deploy(state, true), (error: Error) => {
    assert.match(error.message, /timed out/i);
    assert.match(error.message, /\/web\/.*DNS and TLS.*was deployed/);
    assert.doesNotMatch(error.message, /pin/i);
    return true;
  });
  assert.equal(delays.reduce((sum, ms) => sum + ms, 0), 300_000);
});

for (const status of [401, 403]) {
  test(`custom domain attach HTTP ${status} names account and zone permissions and omits secrets`, async (t) => {
    const { state, scenario, fetch, messages } = customSetup(t);
    scenario.attachStatus = status;
    await assert.rejects(deploy(state, true), (error: Error) => {
      assert.ok(error.message.includes(`Custom domain attachment failed (HTTP ${status})`));
      assert.match(error.message, /Workers Scripts Write on the account.*whether Cloudflare requires Workers Routes Write on the relay zone/);
      assert.ok(!error.message.includes(apiToken) && !error.message.includes(monitorToken));
      return true;
    });
    assert.ok(!fetch.mock.calls.some(call => String(call.arguments[0]).startsWith(customRelay)));
    assert.equal(messages.mock.callCount(), 0);
  });
}

test('custom domain setup rejects ambiguous or foreign zones and occupied hostnames before any write', async (t) => {
  const { state, writes, scenario } = customSetup(t);
  for (const zones of [[], [zone, zone], [{ ...zone, status: 'pending' }], [{ ...zone, account: { id: workerId } }],
    [{ ...zone, name: 'other.com' }]]) {
    scenario.zones = zones;
    await assert.rejects(deploy(state, true), /zone/i);
  }
  scenario.zones = [zone];
  scenario.occupied = true;
  await assert.rejects(deploy(state, true), /already in use/);
  scenario.occupied = false;
  scenario.dnsConflict = true;
  await assert.rejects(deploy(state, true), /already in use/);
  scenario.dnsResponse = Response.json({ success: true, result: [], result_info: { total_count: 1 } });
  await assert.rejects(deploy(state, true), /incomplete results/);
  scenario.dnsResponse = Response.json({ success: false, errors: [{ message: apiToken }] }, { status: 403 });
  await assert.rejects(deploy(state, true), (error: Error) => {
    assert.match(error.message, /DNS Read/);
    return !error.message.includes(apiToken);
  });
  assert.deepEqual(writes, []);
});

test('custom domain setup stops before upload on workers.dev exposure and before attachment on a DNS race', async (t) => {
  const { state, writes, scenario } = customSetup(t);
  scenario.workersDev = true;
  await assert.rejects(deploy(state, true), /workers.dev settings.*was created/);
  assert.deepEqual(writes, ['POST']);
  writes.length = 0;
  scenario.workersDev = false;
  scenario.raced = true;
  await assert.rejects(deploy(state, true), /already in use.*was deployed/);
  assert.deepEqual(writes, ['POST', 'POST']);
  writes.length = 0;
  scenario.raced = false;
  scenario.active = oldVersion;
  await assert.rejects(deploy(state, true), /version changed during setup/);
  assert.deepEqual(writes, ['POST', 'POST']);
});

test('custom domain setup withholds readiness for a wrong mapping, inbox pin or changed domain ID', async (t) => {
  const { state, writes, scenario, messages } = customSetup(t);
  scenario.attached.service = 'wrong';
  await assert.rejects(deploy(state, true), /did not confirm the custom domain.*was deployed/);
  writes.length = 0;
  scenario.attached.service = customName;
  scenario.pin = '0'.repeat(64);
  const delays = recordDelays(t);
  await assert.rejects(deploy(state, true), (error: Error) => {
    assert.match(error.message, /web inbox pin.*was deployed/);
    assert.doesNotMatch(error.message, /\/health|DNS|TLS/);
    return true;
  });
  assert.deepEqual(delays, []);
  writes.length = 0;
  scenario.pin = masterHash;
  scenario.observed.id = '2'.repeat(32);
  await assert.rejects(deploy(state, true), /domain changed during setup/);
  assert.equal(messages.mock.callCount(), 0);
});

function existingRelay(t: TestContext, origin = relay) {
  credentials(t);
  delete process.env.DARKBAND_MONITOR_TOKEN;
  const state = administrator(t, origin);
  const bindings: { name: string; type: string; namespace_id?: string; class_name?: string; text?: string }[] = [
    { name: 'ROOMS', type: 'durable_object_namespace', class_name: 'Room', namespace_id: namespaceId },
    { name: 'DARKBAND_MASTER_SHA256', type: 'plain_text', text: masterHash },
    { name: 'DARKBAND_MONITOR_TOKEN', type: 'secret_text' },
  ];
  const previous = {
    id: oldVersion,
    migration_tag: 'v1' as string | undefined,
    compatibility_date: '2026-12-10',
    compatibility_flags: [] as string[],
    main_module: 'index.js',
    exports: {
      Room: { type: 'durable-object', storage: 'sqlite', state: 'created' },
      default: { type: 'worker', cache: { enabled: false }, state: 'created' },
    },
    limits: { cpu_ms: 42 },
    annotations: undefined as Record<string, string> | undefined,
    bindings,
  };
  const config = {
    id: workerId,
    name: origin === customRelay ? customName : 'staging-darkband',
    subdomain: { enabled: origin === relay, previews_enabled: false, url: relay },
    observability: { redact_query_string: true, logs: { enabled: false } },
  };
  const versionsURL = `${workers}/workers/${workerId}/versions`;
  const deploymentsURL = `${workers}/scripts/${config.name}/deployments`;
  const deployments = [{ id: deploymentId(1), versions: [{ version_id: oldVersion, percentage: 100 }] }];
  const posts: string[] = [];
  const scenario = {
    mapping: { ...mapping }, remapAfterUpload: false,
    healthy: true, staleHealth: 0, stagedNamespace: namespaceId, deployedNamespace: namespaceId,
    drift: false, webPin: masterHash, deployedWebPin: masterHash, unavailablePages: 0,
    healthOverride: undefined as object | undefined, stagedMigration: undefined as string | undefined,
    recheckedMigration: undefined as string | undefined, deployedMigration: undefined as string | undefined,
    stagedLookupStatuses: [] as number[],
    switchResponse: undefined as ((deployment: typeof deployments[number]) => object) | undefined,
  };
  let staged: typeof previous | undefined;
  let stagedReads = 0;
  const fetch = t.mock.method(globalThis, 'fetch', async (url: string, request: RequestInit) => {
    const headers = new Headers(request.headers);
    assert.equal(request.redirect, 'error');
    const liveVersion = deployments[0].versions[0].version_id;
    if (url.startsWith(origin)) {
      assert.equal(headers.has('authorization'), false);
      if (!scenario.healthy && liveVersion === newVersion) return new Response(null, { status: 503 });
      if (url === `${origin}/health`) {
        const served = scenario.staleHealth-- > 0 ? deployments[1].versions[0].version_id : liveVersion;
        return Response.json(scenario.healthOverride ?? (served === newVersion
          ? { ok: true, version, compatibility, workerVersionId: served } : { ok: true }));
      }
      assert.equal(url, `${origin}/web/`);
      if (scenario.unavailablePages-- > 0) return new Response(null, { status: 503 });
      const pin = liveVersion === newVersion ? scenario.deployedWebPin : scenario.webPin;
      return new Response(`<meta name="darkband-master" content="${pin}">`);
    }
    assert.equal(headers.get('authorization'), `Bearer ${apiToken}`);
    if (request.method === 'POST') {
      posts.push(url);
      const body = JSON.parse(String(request.body));
      assert.ok(!String(request.body).includes(monitorToken));
      if (url === `${versionsURL}?deploy=false`) {
        assert.deepEqual(body.bindings, [
          { ...previous.bindings[0], namespace_id: namespaceId },
          previous.bindings[1],
          { name: 'DARKBAND_WORKER_VERSION', type: 'version_metadata' },
          { name: 'DARKBAND_MONITOR_TOKEN', type: 'inherit', version_id: oldVersion },
        ]);
        assert.deepEqual(body.exports, {
          Room: { type: 'durable-object', storage: 'sqlite' },
          default: { type: 'worker', cache: { enabled: false } },
        });
        assert.deepEqual(body.limits, previous.limits);
        assert.deepEqual(body.compatibility_flags, ['global_fetch_strictly_public']);
        assert.equal(body.migrations, undefined);
        staged = {
          ...previous, id: newVersion, compatibility_flags: body.compatibility_flags, annotations: body.annotations, migration_tag: scenario.stagedMigration,
          bindings: [
            { ...previous.bindings[0], namespace_id: scenario.stagedNamespace },
            ...previous.bindings.slice(1),
            { name: 'DARKBAND_WORKER_VERSION', type: 'version_metadata' },
          ],
        };
        stagedReads = 0;
        if (scenario.remapAfterUpload) scenario.mapping.id = '2'.repeat(32);
        if (scenario.drift) deployments.unshift({ id: deploymentId(9), versions: deployments[0].versions });
        return success({ id: newVersion });
      }
      assert.equal(url, deploymentsURL);
      assert.equal(body.strategy, 'percentage');
      assert.deepEqual(body.code_update_strategy, { mode: 'immediate' });
      assert.deepEqual(body.versions, [{ version_id: liveVersion === oldVersion ? newVersion : oldVersion, percentage: 100 }]);
      const deployment = { id: deploymentId(deployments.length + 1), ...body };
      deployments.unshift(deployment);
      return success(scenario.switchResponse?.(deployment) ?? deployment);
    }
    assert.equal(request.method, 'GET');
    if (origin === customRelay) {
      if (url === zoneURL(hostname)) return success([]);
      if (url === zoneURL(zone.name)) return success([zone]);
      if (url === domainsURL) return success([scenario.mapping]);
    } else if (url === `${workers}/subdomain`) return success({ subdomain: 'example' });
    if (url === `${workers}/durable_objects/namespaces?per_page=100&page=1`) {
      return Response.json({
        success: true, result: [{ id: namespaceId, script: config.name, class: 'Room', use_sqlite: true }],
        result_info: { total_pages: 1 },
      });
    }
    if (url === `${workers}/workers/${config.name}`) return success(config);
    if (url === `${deploymentsURL}?per_page=2`) return success({ deployments: deployments.slice(0, 2) });
    if (url === `${versionsURL}/${oldVersion}`) return success(previous);
    assert.equal(url, `${versionsURL}/${newVersion}`);
    assert.ok(staged);
    const stagedLookupStatus = scenario.stagedLookupStatuses.shift();
    if (stagedLookupStatus !== undefined && stagedLookupStatus !== 200) {
      return Response.json({ success: false, errors: [{ code: 10090 }] }, { status: stagedLookupStatus });
    }
    if (liveVersion === newVersion) return success({
      ...staged, migration_tag: scenario.deployedMigration,
      bindings: staged.bindings.map((binding) => binding.name === 'ROOMS'
        ? { ...binding, namespace_id: scenario.deployedNamespace } : binding),
    });
    if (++stagedReads === 2 && scenario.recheckedMigration !== undefined) {
      return success({ ...staged, migration_tag: scenario.recheckedMigration });
    }
    return success(staged);
  });
  return { state, previous, config, deployments, posts, scenario, fetch, versionsURL, deploymentsURL };
}

test('webhook upgrade refuses unrelated runtime flags and rollback drift', async (t) => {
  const { state, previous, posts } = existingRelay(t);
  t.mock.method(console, 'log', () => {});
  previous.compatibility_flags = ['nodejs_compat'];
  await assert.rejects(deploy(state, true, true), /runtime compatibility settings/);
  assert.deepEqual(posts, []);
  previous.compatibility_flags = [];
  await deploy(state, true, true);
  previous.compatibility_flags = ['nodejs_compat'];
  await assert.rejects(deploy(state, true, false, true), /runtime settings/);
  assert.equal(posts.length, 2);
});

test('custom domain upgrade and rollback preserve routing and reject exposure or reassignment', async (t) => {
  const { state, config, scenario, posts, versionsURL, deploymentsURL, fetch } = existingRelay(t, customRelay);
  t.mock.method(console, 'log', () => {});
  await deploy(state, false, true);
  assert.deepEqual(posts, []);
  await deploy(state, true, true);
  await deploy(state, false, false, true);
  config.subdomain.previews_enabled = true;
  await assert.rejects(deploy(state, true, false, true), /workers.dev settings/);
  config.subdomain.previews_enabled = false;
  for (const change of [{ id: '1'.repeat(39) }, { id: 'z'.repeat(40) }, { service: 'other' },
    { hostname: 'other.example.com' }, { zone_id: workerId }, { enabled: false },
    { previews_enabled: true }, { environment: 'staging' }]) {
    scenario.mapping = { ...mapping, ...change };
    await assert.rejects(deploy(state, true, false, true), /did not confirm the custom domain/);
  }
  scenario.mapping = { ...mapping };
  await deploy(state, true, false, true);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL, deploymentsURL]);
  assert.ok(fetch.mock.calls.every(({ arguments: [url, request] }) =>
    url !== `${workers}/subdomain` && url !== dnsURL && request?.method !== 'PUT'));
});

test('a custom domain replaced during staging blocks the traffic switch', async (t) => {
  const { state, posts, scenario, versionsURL } = existingRelay(t, customRelay);
  t.mock.method(console, 'log', () => {});
  scenario.remapAfterUpload = true;
  await assert.rejects(deploy(state, true, true), /deployment changed during review/);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`]);
});

test('upgrade and rollback retry an unavailable inbox after switching traffic', async (t) => {
  const { state, scenario, deployments } = existingRelay(t, customRelay);
  t.mock.method(console, 'log', () => {});
  const delays = recordDelays(t);
  scenario.switchResponse = (deployment) => {
    scenario.unavailablePages = 1;
    return deployment;
  };
  await deploy(state, true, true);
  assert.equal(deployments[0].versions[0].version_id, newVersion);
  assert.deepEqual(delays, [1000]);
  await deploy(state, true, false, true);
  assert.equal(deployments[0].versions[0].version_id, oldVersion);
  assert.deepEqual(delays, [1000, 1000]);
});

test('upgrade and rollback wait for stale edge health without repeating the traffic switch', async (t) => {
  const { state, scenario, posts, versionsURL, deploymentsURL } = existingRelay(t, customRelay);
  t.mock.method(console, 'log', () => {});
  const delays = recordDelays(t);
  scenario.switchResponse = (deployment) => {
    scenario.staleHealth = 8;
    return deployment;
  };
  await deploy(state, true, true);
  assert.equal(delays.reduce((sum, ms) => sum + ms, 0), 60_000);
  delays.length = 0;
  await deploy(state, true, false, true);
  assert.equal(delays.reduce((sum, ms) => sum + ms, 0), 60_000);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL, deploymentsURL]);
});

test('upgrade waits for a newly staged version without uploading it again', async (t) => {
  const { state, scenario, posts, versionsURL, deploymentsURL, deployments } = existingRelay(t, customRelay);
  t.mock.method(console, 'log', () => {});
  const delays = recordDelays(t);
  scenario.stagedLookupStatuses = [404, 200, 404, 200, 404];
  await deploy(state, true, true);
  assert.deepEqual(delays, [1000, 2000, 4000]);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL]);
  assert.equal(deployments[0].versions[0].version_id, newVersion);
});

for (const [status, expectedDelays] of [
  [404, [1000, 2000, 4000, 4000, 4000]],
  [403, []],
] as const) {
  test(`upgrade leaves the active version alone after staged lookup HTTP ${status}`, async (t) => {
    const { state, scenario, posts, versionsURL, deployments } = existingRelay(t);
    t.mock.method(console, 'log', () => {});
    const delays = recordDelays(t);
    scenario.stagedLookupStatuses = Array(expectedDelays.length + 1).fill(status);
    await assert.rejects(deploy(state, true, true), error => {
      assert.ok(error instanceof Error);
      assert.match(error.message, new RegExp(`HTTP ${status}`));
      assert.ok(error.message.includes(newVersion), error.message);
      if (status === 403) {
        assert.match(error.message, /Workers Scripts Write/);
        assert.doesNotMatch(error.message, /before retrying/);
      }
      return true;
    });
    assert.deepEqual(delays, expectedDelays);
    assert.deepEqual(posts, [`${versionsURL}?deploy=false`]);
    assert.equal(deployments[0].versions[0].version_id, oldVersion);
  });
}

test('upgrade reports the active and prior version IDs when final lookup returns HTTP 403', async (t) => {
  const { state, scenario, posts, deployments, versionsURL, deploymentsURL } = existingRelay(t);
  t.mock.method(console, 'log', () => {});
  const delays = recordDelays(t);
  scenario.stagedLookupStatuses = [200, 200, 403];
  await assert.rejects(deploy(state, true, true), (error: Error) => {
    assert.match(error.message, /HTTP 403/);
    assert.match(error.message, /Workers Scripts Write/);
    assert.doesNotMatch(error.message, /before retrying/);
    assert.ok(error.message.includes(`Previous version ${oldVersion}, requested version ${newVersion}`));
    return true;
  });
  assert.deepEqual(delays, []);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL]);
  assert.equal(deployments[0].versions[0].version_id, newVersion);
});

for (const [endpoint, failure, message] of [
  ['/health', { healthy: false }, /Timed out.*\/health/],
  ['/web/', { unavailablePages: Infinity }, /Timed out.*\/web\//],
] as const) {
  test(`a persistent ${endpoint} failure after switching traffic reports a timeout and both version IDs`, async (t) => {
    const { state, posts, deployments, scenario, versionsURL, deploymentsURL } = existingRelay(t, customRelay);
    t.mock.method(console, 'log', () => {});
    const delays = recordDelays(t);
    scenario.switchResponse = (deployment) => {
      Object.assign(scenario, failure);
      return deployment;
    };
    await assert.rejects(deploy(state, true, true), (error: Error) => {
      assert.match(error.message, message);
      assert.doesNotMatch(error.message, /pin/i);
      assert.ok(error.message.includes(`Previous version ${oldVersion}, requested version ${newVersion}`));
      return true;
    });
    assert.deepEqual(delays, [1000, 2000, 4000, 4000, 4000, 15000, 15000, 15000, 15000, 15000]);
    assert.equal(deployments[0].versions[0].version_id, newVersion);
    assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL]);
  });
}

test('upgrade and rollback tolerate an omitted deployed migration tag, even when upgraded health is broken', async (t) => {
  const fixture = existingRelay(t);
  const { state, posts, deployments, scenario, versionsURL, deploymentsURL } = fixture;
  const stateFile = join(state, 'state.sqlite');
  const before = readFileSync(stateFile);
  const messages = t.mock.method(console, 'log', () => {});
  await deploy(state, false, true);
  assert.deepEqual(posts, []);
  await deploy(state, true, true);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL]);
  assert.equal(deployments[0].versions[0].version_id, newVersion);
  scenario.healthy = false;
  await deploy(state, false, false, true);
  assert.equal(posts.length, 2);
  const priorId = deployments[1].id;
  deployments[1].id = deploymentId(9);
  await assert.rejects(deploy(state, true, false, true), /recorded rollback target/);
  assert.equal(posts.length, 2);
  deployments[1].id = priorId;
  await deploy(state, true, false, true);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL, deploymentsURL]);
  assert.equal(deployments[0].versions[0].version_id, oldVersion);
  assert.deepEqual(readFileSync(stateFile), before);
  const output = messages.mock.calls.flatMap(({ arguments: args }) => args).join('\n');
  assert.match(output, /Upgrade .* from legacy .* to dev/);
  assert.match(output, /Rollback .* from dev .* to legacy/);
  assert.ok(!output.includes(apiToken) && !output.includes(monitorToken));
});

test('ID-only responses allow upgrade and immediate rollback when deployment populates the migration tag', async (t) => {
  const { state, posts, deployments, scenario, versionsURL, deploymentsURL } = existingRelay(t);
  t.mock.method(console, 'log', () => {});
  scenario.deployedMigration = 'room-exports-v2';
  scenario.switchResponse = ({ id }) => ({ id });
  await deploy(state, true, true);
  assert.equal(deployments[0].versions[0].version_id, newVersion);
  await deploy(state, true, false, true);
  assert.equal(deployments[0].versions[0].version_id, oldVersion);
  assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL, deploymentsURL]);
});

for (const [label, response, message] of [
  ['invalid deployment ID', { id: 'invalid' }, /Cloudflare did not confirm the deployment ID/],
  ['different deployment ID', { id: deploymentId(9) }, /deployment changed during the traffic switch/],
  ['malformed versions', { versions: null }, /100% of traffic/],
  ['split traffic', { versions: [{ version_id: newVersion, percentage: 50 },
    { version_id: oldVersion, percentage: 50 }] }, /100% of traffic/],
  ['wrong version', { versions: [{ version_id: oldVersion, percentage: 100 }] }, /Cloudflare reported 100% of traffic for a different Worker version/],
] as const) {
  test(`traffic switch rejects a response with ${label}`, async (t) => {
    const { state, scenario } = existingRelay(t);
    t.mock.method(console, 'log', () => {});
    scenario.switchResponse = ({ id }) => ({ id, ...response });
    await assert.rejects(deploy(state, true, true), (error: Error) => {
      assert.match(error.message, message);
      assert.ok(error.message.includes(`Previous version ${oldVersion}, requested version ${newVersion}`));
      return true;
    });
  });
}

for (const [label, field, value, message] of [
  ['web pin', 'deployedWebPin', 'f'.repeat(64), /web inbox pin.*\/web\//],
  ['Room namespace', 'deployedNamespace', 'f'.repeat(32), /version configuration changed during the traffic switch/],
] as const) {
  test(`a wrong ${label} after the traffic switch reports both version IDs and leaves the new version active`, async (t) => {
    const { state, posts, deployments, scenario, versionsURL, deploymentsURL } = existingRelay(t);
    t.mock.method(console, 'log', () => {});
    const delays = recordDelays(t);
    scenario[field] = value;
    await assert.rejects(deploy(state, true, true), (error: Error) => {
      assert.match(error.message, message);
      assert.ok(error.message.includes(`Previous version ${oldVersion}, requested version ${newVersion}`));
      return true;
    });
    assert.deepEqual(delays, []);
    assert.equal(deployments[0].versions[0].version_id, newVersion);
    assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL]);
  });
}

test('upgrade preflight checks an unavailable inbox once before any write', async (t) => {
  const { state, posts, scenario, fetch } = existingRelay(t);
  const delays = recordDelays(t);
  scenario.unavailablePages = 1;
  await assert.rejects(deploy(state, true, true), /live origin/);
  assert.equal(fetch.mock.calls.filter(call => call.arguments[0] === `${relay}/web/`).length, 1);
  assert.deepEqual(delays, []);
  assert.deepEqual(posts, []);
});

test('preflight blocks split traffic, foreign or unexpected bindings, and an unrecognized legacy web inbox', async (t) => {
  const { state, previous, config, deployments, posts, scenario } = existingRelay(t);
  deployments[0].versions[0].percentage = 80;
  await assert.rejects(deploy(state, true, true), /100% of traffic/);
  deployments[0].versions[0].percentage = 100;
  previous.bindings.push({ name: 'EXTRA', type: 'plain_text', text: 'synthetic' });
  await assert.rejects(deploy(state, true, true), /unexpected Worker bindings/);
  previous.bindings.pop();
  config.subdomain.url = 'https://staging-darkband.other.workers.dev';
  await assert.rejects(deploy(state, true, true), /Worker identity/);
  config.subdomain.url = relay;
  scenario.webPin = 'f'.repeat(64);
  await assert.rejects(deploy(state, true, true), /live origin/);
  assert.deepEqual(posts, []);
});

test('a staged Room namespace change or deployment drift blocks the traffic switch', async (t) => {
  const { state, posts, scenario, versionsURL } = existingRelay(t);
  t.mock.method(console, 'log', () => {});
  const delays = recordDelays(t);
  scenario.stagedLookupStatuses = [404];
  scenario.stagedNamespace = 'f'.repeat(32);
  await assert.rejects(deploy(state, true, true), /change the Room namespace/);
  assert.deepEqual(delays, [1000]);
  scenario.stagedNamespace = namespaceId;
  scenario.stagedMigration = 'unexpected-migration';
  await assert.rejects(deploy(state, true, true), /conflicting Durable Object migration tag/);
  scenario.stagedMigration = undefined;
  scenario.recheckedMigration = 'unexpected-migration';
  await assert.rejects(deploy(state, true, true), /conflicting Durable Object migration tag/);
  scenario.recheckedMigration = undefined;
  scenario.drift = true;
  await assert.rejects(deploy(state, true, true), /deployment changed during review/);
  assert.deepEqual(posts, Array(4).fill(`${versionsURL}?deploy=false`));
});

test('incompatible versions and stale health stop an upgrade before staging', async (t) => {
  const { state, previous, posts, scenario } = existingRelay(t);
  previous.bindings.push({ name: 'DARKBAND_WORKER_VERSION', type: 'version_metadata' });
  previous.annotations = { 'workers/tag': 'dev', 'workers/message': `Darkband relay compatibility ${compatibility + 1}` };
  await assert.rejects(deploy(state, true, true), /incompatible Darkband release/);
  previous.annotations['workers/message'] = `Darkband relay compatibility ${compatibility}`;
  scenario.healthOverride = { ok: true, version, compatibility, workerVersionId: newVersion };
  await assert.rejects(deploy(state, true, true), /live origin/);
  previous.annotations['workers/tag'] = 'v1.0.0';
  await assert.rejects(deploy(state, true, true), /at least as recent/);
  assert.deepEqual(posts, []);
});

test('upgrade preview resolves an omitted legacy binding ID and recognizes a source-built relay', async (t) => {
  const { state, previous, posts, scenario, fetch } = existingRelay(t);
  delete previous.bindings[0].namespace_id;
  scenario.healthOverride = { ok: true, version: 'dev', compatibility };
  t.mock.method(console, 'log', () => {});
  await deploy(state, false, true);
  assert.deepEqual(posts, []);
  assert.ok(fetch.mock.calls.some(({ arguments: [url] }) => String(url).includes('/durable_objects/namespaces?')));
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
