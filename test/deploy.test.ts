import assert from 'node:assert/strict';
import { execFileSync, type ExecFileSyncOptionsWithStringEncoding } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { deploy } from '../cli/deploy.ts';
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
      return healthChecks === 1 ? Response.json({ ok: false }, { status: 503 })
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
});

function existingRelay(t: TestContext) {
  credentials(t);
  delete process.env.DARKBAND_MONITOR_TOKEN;
  const state = administrator(t);
  const bindings: { name: string; type: string; namespace_id?: string; class_name?: string; text?: string }[] = [
    { name: 'ROOMS', type: 'durable_object_namespace', class_name: 'Room', namespace_id: namespaceId },
    { name: 'DARKBAND_MASTER_SHA256', type: 'plain_text', text: masterHash },
    { name: 'DARKBAND_MONITOR_TOKEN', type: 'secret_text' },
  ];
  const previous = {
    id: oldVersion,
    migration_tag: 'v1' as string | undefined,
    compatibility_date: '2026-12-10',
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
    name: 'staging-darkband',
    subdomain: { enabled: true, previews_enabled: false, url: relay },
    observability: { redact_query_string: true, logs: { enabled: false } },
  };
  const versionsURL = `${workers}/workers/${workerId}/versions`;
  const deploymentsURL = `${workers}/scripts/staging-darkband/deployments`;
  const deployments = [{ id: deploymentId(1), versions: [{ version_id: oldVersion, percentage: 100 }] }];
  const posts: string[] = [];
  const scenario = {
    healthy: true, stagedNamespace: namespaceId, deployedNamespace: namespaceId,
    drift: false, webPin: masterHash, deployedWebPin: masterHash,
    healthOverride: undefined as object | undefined, stagedMigration: undefined as string | undefined,
    recheckedMigration: undefined as string | undefined, deployedMigration: undefined as string | undefined,
    switchResponse: undefined as ((deployment: typeof deployments[number]) => object) | undefined,
  };
  let staged: typeof previous | undefined;
  let stagedReads = 0;
  const fetch = t.mock.method(globalThis, 'fetch', async (url: string, request: RequestInit) => {
    const headers = new Headers(request.headers);
    assert.equal(request.redirect, 'error');
    const liveVersion = deployments[0].versions[0].version_id;
    if (url.startsWith(relay)) {
      assert.equal(headers.has('authorization'), false);
      if (!scenario.healthy && liveVersion === newVersion) return new Response(null, { status: 503 });
      if (url === `${relay}/health`) return Response.json(scenario.healthOverride ?? (liveVersion === newVersion
        ? { ok: true, version, compatibility, workerVersionId: liveVersion } : { ok: true }));
      assert.equal(url, `${relay}/web/`);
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
        assert.equal(body.migrations, undefined);
        staged = {
          ...previous, id: newVersion, annotations: body.annotations, migration_tag: scenario.stagedMigration,
          bindings: [
            { ...previous.bindings[0], namespace_id: scenario.stagedNamespace },
            ...previous.bindings.slice(1),
            { name: 'DARKBAND_WORKER_VERSION', type: 'version_metadata' },
          ],
        };
        stagedReads = 0;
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
    if (url === `${workers}/subdomain`) return success({ subdomain: 'example' });
    if (url === `${workers}/durable_objects/namespaces?per_page=100&page=1`) {
      return Response.json({
        success: true, result: [{ id: namespaceId, script: config.name, class: 'Room', use_sqlite: true }],
        result_info: { total_pages: 1 },
      });
    }
    if (url === `${workers}/workers/staging-darkband`) return success(config);
    if (url === `${deploymentsURL}?per_page=2`) return success({ deployments: deployments.slice(0, 2) });
    if (url === `${versionsURL}/${oldVersion}`) return success(previous);
    assert.equal(url, `${versionsURL}/${newVersion}`);
    assert.ok(staged);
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
  ['web pin', 'deployedWebPin', 'f'.repeat(64), /The requested Worker version or web inbox could not be verified at the live origin/],
  ['Room namespace', 'deployedNamespace', 'f'.repeat(32), /version configuration changed during the traffic switch/],
] as const) {
  test(`a wrong ${label} after the traffic switch reports both version IDs and leaves the new version active`, async (t) => {
    const { state, posts, deployments, scenario, versionsURL, deploymentsURL } = existingRelay(t);
    t.mock.method(console, 'log', () => {});
    scenario[field] = value;
    await assert.rejects(deploy(state, true, true), (error: Error) => {
      assert.match(error.message, message);
      assert.ok(error.message.includes(`Previous version ${oldVersion}, requested version ${newVersion}`));
      return true;
    });
    assert.equal(deployments[0].versions[0].version_id, newVersion);
    assert.deepEqual(posts, [`${versionsURL}?deploy=false`, deploymentsURL]);
  });
}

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
  scenario.stagedNamespace = 'f'.repeat(32);
  await assert.rejects(deploy(state, true, true), /change the Room namespace/);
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
