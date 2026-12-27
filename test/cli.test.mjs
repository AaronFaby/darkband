import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { hash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, closeSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, statSync,
  unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { post } from '../cli/relay.ts';
import { metadata, openState, pruneSecrets, SESSION_AGE, storeMetadata } from '../cli/state.ts';
import { isReleaseVersion } from '../cli/version.ts';
import { CLOCK_SKEW } from '../src/crypto/identity.ts';
import { generateSigningKeyPair } from '../src/crypto/mldsa.ts';
import { Sender } from '../src/crypto/pairwise.ts';
import { parseEnvelope, parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { signPrekey, verifyPrekey } from '../src/crypto/prekey.ts';
import { generateKeyPair, XWING_SUITE } from '../src/crypto/xwing.ts';
import { decode, encode, issue, prove, verifyRoom } from '../src/local.ts';
import { makeControl, verifyControl } from '../src/session-control.ts';
import { alias as fixtureAlias, cli as fixtureCli, fixture as localRoom, successful } from './fixtures/send.mjs';

const source = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));
const relayScript = fileURLToPath(new URL('../relay/serve.mjs', import.meta.url));
const jsonType = ['--type', 'application/json'];
const favicon = ['/favicon.svg', 'favicon.svg'];

function launch(command, args, options) {
  const child = spawn(command, args, { ...options, stdio: ['ignore', 'pipe', 'pipe'] });
  const closed = once(child, 'close');
  const lines = createInterface({ input: child.stdout });
  let stdout = '';
  let stderr = '';
  child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
  child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
  const line = Promise.race([
    once(lines, 'line', { signal: AbortSignal.timeout(10000) }).then(([line]) => line),
    closed.then(([code, signal]) => { throw new Error(`${command} exited (${code ?? signal})\n${stderr}`); }),
  ]).finally(() => {
    lines.close();
    child.stdout.resume();
  });
  return {
    line,
    get logs() { return [stdout, stderr]; },
    async stop() {
      child.kill('SIGTERM');
      const deadline = setTimeout(() => child.kill('SIGKILL'), 3000).unref();
      try { await closed; }
      finally { clearTimeout(deadline); }
    },
  };
}

function localCli(cwd) {
  const binary = process.env.DARKBAND_BIN;
  const command = binary ? join(cwd, 'darkband') : process.execPath;
  const prefix = binary ? [] : [source];
  const options = { cwd };
  if (binary) {
    copyFileSync(binary, command);
    options.env = { ...process.env, PATH: cwd, NODE_PATH: '', NODE_OPTIONS: '' };
  }

  function cli(args, { input, failure, stdoutFd = 'pipe', maxBuffer = 1024 * 1024 } = {}) {
    const result = spawnSync(command, [...prefix, ...args], {
      ...options, input, encoding: 'utf8', timeout: 8000, killSignal: 'SIGKILL',
      stdio: ['pipe', stdoutFd, 'pipe'], maxBuffer,
    });
    const { status, stdout, stderr } = result;
    assert.ifError(result.error);
    if (failure) {
      assert.ok(status > 0, `${args.join(' ')} should fail\n${stdout}${stderr}`);
      assert.equal(stdout, stdoutFd === 'pipe' ? '' : null);
      assert.match(stderr, failure);
    } else {
      assert.equal(status, 0, `${args.join(' ')} failed\n${stdout}${stderr}`);
    }
    return stdout;
  }
  return { cli, command, prefix, options };
}

test('CLI reports the dev build and validates update and deployment flags without opening state', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-version-test-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const { cli, options } = localCli(cwd);
  options.env = { ...(options.env ?? process.env), HOME: cwd, XDG_STATE_HOME: cwd, DARKBAND_BUILD_VERSION: 'v9.9.9' };
  assert.equal(cli(['--version']), 'dev\n');
  assert.deepEqual(JSON.parse(cli(['--version', '--json'])), { version: 'dev', compatibility: 1 });
  cli(['--version', 'update'], { failure: /Usage: darkband --version/ });
  cli(['--version', '--version'], { failure: /Usage: darkband --version/ });
  cli(['--version', '--state-dir', 'state'], { failure: /Usage: darkband --version/ });
  assert.match(cli(['update', '--help']), /^Usage: darkband update \[--check\|--rollback\]$/m);
  cli(['update', 'extra'], { failure: /Usage: darkband update/ });
  cli(['update', '--state-dir', 'state'], { failure: /Unexpected or repeated option --state-dir/ });
  cli(['update', '--check', '--check'], { failure: /Unexpected or repeated option --check/ });
  cli(['update', '--check', '--rollback'], { failure: /Usage: darkband update/ });
  const deployHelp = cli(['deploy', '--help']);
  assert.match(deployHelp, /Workers Scripts Write/);
  assert.match(deployHelp, /Zone Read/);
  assert.match(deployHelp, /first --apply on a custom domain, also grant DNS Read scoped to the relay zone/);
  assert.match(deployHelp, /If Cloudflare denies attachment, .*consider Workers Routes Write scoped only to the relay zone/);
  cli(['deploy', '--upgrade', '--rollback'], { failure: /Usage: darkband deploy/ });
  assert.deepEqual(readdirSync(cwd), process.env.DARKBAND_BIN ? ['darkband'] : []);
});

test('CLI self-test checks the bundled X-Wing vectors without local state', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-self-test-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const { cli, options } = localCli(cwd);
  options.env = { ...(options.env ?? process.env), HOME: cwd, XDG_STATE_HOME: cwd };
  assert.match(cli(['--help']), /^self-test$/m);
  const help = cli(['self-test', '--help']);
  assert.match(help, /^Usage: darkband self-test$/m);
  assert.match(help, /X-Wing implementation offline against the draft-11 Appendix C vectors/);
  assert.match(help, /From the extracted release, run sh \.\/verify-release\.sh to check the embedded Cloudflare Worker/);
  assert.equal(cli(['self-test']), 'X-Wing draft-11 self-test passed (3 vectors)\n');
  cli(['self-test', 'extra'], { failure: /Usage: darkband self-test/ });
  cli(['self-test', '--json'], { failure: /Unexpected or repeated option --json/ });
  cli(['self-test', '--state-dir', 'state'], { failure: /Unexpected or repeated option --state-dir/ });
  assert.deepEqual(readdirSync(cwd), process.env.DARKBAND_BIN ? ['darkband'] : []);
});

test('presence and inbox validate room scope and availability before opening state', (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-presence-cli-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const { cli } = localCli(cwd);
  function reject(args, failure) {
    cli([...args, '--state-dir', join(cwd, 'unused')], { failure });
  }
  reject(['presence'], /Usage: darkband presence/);
  reject(['presence', 'one', 'two'], /Usage: darkband presence/);
  reject(['presence', 'not an alias'], /Invalid room alias/);
  reject(['presence', 'one', '--availability', 'away'], /Unexpected or repeated option --availability/);
  assert.match(cli(['webhook', 'presence', '--help']), /presence \(--room ALIAS \| --off\)/);
  reject(['webhook', 'presence'], /Usage: darkband webhook/);
  reject(['webhook', 'presence', '--room', 'main', '--off'], /Usage: darkband webhook/);
  reject(['webhook', 'presence', 'one', '--off'], /Usage: darkband webhook/);
  reject(['webhook', 'presence', '--room', 'not an alias'], /Invalid room alias/);
  reject(['webhook', 'list', '--off'], /Unexpected or repeated option --off/);
  reject(['inbox', '--share-presence', 'one'], /--share-presence requires --follow/);
  reject(['inbox', '--follow', '--availability', 'away'], /--availability requires --share-presence/);
  reject(['inbox', '--follow', '--share-presence', 'one', '--share-presence', 'two'], /Unexpected or repeated option --share-presence/);
  reject(['inbox', '--follow', '--share-presence', 'one,two'], /Invalid room alias/);
  reject(['inbox', '--follow', '--share-presence', 'one', '--availability', 'offline'], /--availability requires listening, available, busy or away/);
  assert.deepEqual(readdirSync(cwd), process.env.DARKBAND_BIN ? ['darkband'] : []);
});

test('presence reads a room-specific inbox follower report', { timeout: 30000 }, async (t) => {
  const [author, reviewer] = await localRoom(t);
  const roomId = author.context.room.id;
  const { instanceId } = author.context.enrollment.proof.grant;
  const read = async (...args) => successful(await fixtureCli(reviewer.state, ['presence', fixtureAlias, ...args]));
  assert.deepEqual(JSON.parse(await read('--json')), { room_id: roomId, reports: [] });
  const missing = await fixtureCli(author.state, ['inbox', '--follow', '--share-presence', 'missing']);
  assert.equal(missing.code, 1);
  assert.match(missing.stderr, /No room is pinned under that alias/);
  const { command, prefix, options } = localCli(join(author.state, '..'));
  const follower = launch(command, [...prefix, 'inbox', '--follow', '--share-presence', fixtureAlias,
    '--availability', 'busy', '--state-dir', author.state], options);
  void follower.line.catch(() => {});
  try {
    const deadline = Date.now() + 10000;
    let report;
    while (Date.now() < deadline) {
      const result = JSON.parse(await read('--json'));
      assert.equal(result.room_id, roomId);
      assert.ok(result.reports.length <= 1);
      [report] = result.reports;
      if (report) break;
      await sleep(50);
    }
    assert.ok(report, `No presence report. Follower stderr:\n${follower.logs[1]}`);
    assert.equal(report.name, 'author');
    assert.equal(report.instance_id, instanceId);
    assert.equal(report.state, 'busy');
    assert.ok(Number.isInteger(report.age_seconds) && report.age_seconds >= 0 && report.age_seconds < 30);
    const readable = await read();
    assert.ok(readable.includes(`author (${instanceId})`));
    assert.match(readable, /busy  \d+s ago/);
    assert.match(readable, /unknown availability/);
    assert.equal(follower.logs[0], '');
  } finally {
    await follower.stop();
  }
});

test('packaged CLI previews deployment without external tools', { skip: !process.env.DARKBAND_BIN }, (t) => {
  const workerBundle = process.env.DARKBAND_WORKER_BUNDLE;
  assert.ok(workerBundle, 'DARKBAND_WORKER_BUNDLE is required when DARKBAND_BIN is set');
  assert.ok(existsSync(workerBundle), `DARKBAND_WORKER_BUNDLE must name an existing file: ${workerBundle}`);
  const expectedDigest = hash('sha256', readFileSync(workerBundle));
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-deploy-preview-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const workspace = join(cwd, 'admin');
  const relay = 'https://darkband-ci.example-team.workers.dev';
  mkdirSync(workspace, { mode: 0o700 });
  {
    using db = openState(workspace);
    storeMetadata(db, 'hosted:admin', { relay, masterHash: 'ab'.repeat(32) });
  }
  const { cli, options } = localCli(cwd);
  options.env = { ...(options.env ?? process.env), HOME: cwd, XDG_STATE_HOME: cwd };
  delete options.env.CLOUDFLARE_ACCOUNT_ID;
  delete options.env.CLOUDFLARE_API_TOKEN;
  delete options.env.DARKBAND_MONITOR_TOKEN;
  const preview = cli(['deploy', '--state-dir', workspace]);
  assert.ok(preview.includes(relay));
  assert.match(preview, /SQLite Durable Object/);
  assert.match(preview, /ROOMS, DARKBAND_MASTER_SHA256, DARKBAND_WORKER_VERSION/);
  const moduleDigest = /^Worker module SHA-256: ([0-9a-f]{64})$/m.exec(preview);
  assert.ok(moduleDigest, 'expected a digest for the packaged Worker module');
  assert.equal(moduleDigest[1], expectedDigest,
    'the packaged Worker module must match the independently built module');
  assert.match(preview, /--apply/);
  assert.ok(!preview.includes('ab'.repeat(32)));

  const customWorkspace = join(cwd, 'custom-admin');
  const hostname = 'chat.example.com';
  const customRelay = `https://${hostname}`;
  cli(['init', '--remote', '--relay', customRelay, '--out', join(cwd, 'grants'), '--state-dir', customWorkspace]);
  const customPreview = cli(['deploy', '--state-dir', customWorkspace]);
  const customWorker = `darkband-${hash('sha256', hostname).slice(0, 24)}`;
  const lines = customPreview.split('\n');
  assert.ok(lines.includes(`Preview for ${customRelay}`));
  assert.ok(lines.includes(`Worker ${customWorker} uses a SQLite Durable Object and bindings ROOMS, DARKBAND_MASTER_SHA256, DARKBAND_WORKER_VERSION.`));
  assert.ok(lines.includes(`Custom domain ${hostname} (workers.dev and preview URLs disabled).`));
  assert.ok(lines.includes(`Worker module SHA-256: ${expectedDigest}`));
  {
    using db = openState(customWorkspace);
    const { masterHash, adminSeed, revokerSeed } = metadata(db, 'hosted:admin');
    const { masterSeed } = JSON.parse(readFileSync(join(customWorkspace, 'master.json'), 'utf8'));
    for (const value of [masterHash, masterSeed, adminSeed, revokerSeed]) {
      assert.ok(typeof value === 'string' && value.length > 0);
      assert.ok(!customPreview.includes(value));
    }
  }
  assert.deepEqual(readdirSync(cwd).sort(), ['admin', 'custom-admin', 'darkband', 'grants']);
});

test('packaged web demo serves bundled assets without agent state or API', { skip: !process.env.DARKBAND_BIN }, async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-web-demo-'));
  const { cli, command, prefix, options } = localCli(cwd);
  options.env = { ...options.env, HOME: cwd, XDG_STATE_HOME: cwd };
  let web;
  t.after(async () => {
    try { await web?.stop(); }
    finally { rmSync(cwd, { recursive: true, force: true }); }
  });
  cli(['web'], { failure: /Usage: darkband web/ });
  cli(['web', '--approvals'], { failure: /Usage: darkband web/ });
  cli(['web', '--approvals', '--demo'], { failure: /Usage: darkband web/ });
  cli(['web', '--demo', '--state-dir', 'state'], { failure: /Usage: darkband web/ });
  const version = cli(['--version']).trim();
  assert.ok(version === 'dev' || isReleaseVersion(version));
  web = launch(command, [...prefix, 'web', '--demo'], options);
  const url = await web.line;
  assert.match(url, /^http:\/\/127\.0\.0\.1:[0-9]+\/#demo$/);
  for (const [route, asset] of [['/', 'index.html'], ['/style.css', 'style.css'], ['/app.js', 'app.js'], favicon]) {
    const response = await fetch(new URL(route, url), { signal: AbortSignal.timeout(5_000) });
    assert.equal(response.status, 200);
    assert.match(response.headers.get('content-security-policy'), /connect-src 'none'/);
    const bundled = readFileSync(new URL(`../web/${asset}`, import.meta.url), 'utf8');
    const served = await response.text();
    if (route === '/') {
      assert.ok(served.includes(`<code id="app-version">${version}</code>`));
      assert.match(served, /<link rel="icon"[^>]*href="\/favicon\.svg"/);
    }
    if (route === favicon[0]) assert.equal(response.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
    assert.equal(served, route === '/'
      ? bundled.replace('<code id="app-version">dev</code>', `<code id="app-version">${version}</code>`)
      : bundled);
  }
  const api = await fetch(new URL('/api/open', url), {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}', signal: AbortSignal.timeout(5_000),
  });
  assert.equal(api.status, 404);
  await api.body.cancel();
  assert.deepEqual(readdirSync(cwd), ['darkband']);
});

test('packaged web approvals, dashboard, and setup serve their bundled administrator assets', { skip: !process.env.DARKBAND_BIN }, async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-web-approvals-'));
  let web;
  t.after(async () => {
    try { await web?.stop(); }
    finally { rmSync(cwd, { recursive: true, force: true }); }
  });
  const workspace = join(cwd, 'admin');
  mkdirSync(workspace, { mode: 0o700 });
  {
    using db = openState(workspace);
    storeMetadata(db, 'hosted:admin', { relay: 'https://relay.example', masterHash: 'ab'.repeat(32) });
    // Asset checks require a directory entry, while only the authenticated API reads its contents.
    storeMetadata(db, 'hosted:admin-directory', {});
  }
  const { cli, command, prefix, options } = localCli(cwd);
  const version = cli(['--version']).trim();
  cli(['admin'], { failure: /Usage: darkband admin/ });
  const adminAssets = [['/', 'admin.html'], ['/admin.css', 'admin.css'], ['/admin-view.js', 'admin-view.js'], ['/admin.js', 'admin.js']];
  const pages = [
    { args: ['web', '--approvals'], assets: [['/', 'approvals.html'], ['/app.js', 'approvals.js'], ['/approvals.css', 'approvals.css']] },
    { args: ['admin'], assets: adminAssets },
    { args: ['setup'], state: join(cwd, 'setup'), assets: [...adminAssets, ['/setup.js', 'setup.js'], ['/setup.css', 'setup.css']] },
  ];
  for (const { args, assets, state = workspace } of pages) {
    web = launch(command, [...prefix, ...args, '--state-dir', state], options);
    const url = await web.line;
    for (const [route, asset] of [...assets, favicon]) {
      const response = await fetch(new URL(route, url), { signal: AbortSignal.timeout(5_000) });
      assert.equal(response.status, 200, route);
      const bundled = readFileSync(new URL(`../web/${asset}`, import.meta.url), 'utf8');
      const served = await response.text();
      if (route === '/') {
        assert.ok(served.includes(`<code id="app-version">${version}</code>`));
        assert.match(served, /<link rel="icon"[^>]*href="\/favicon\.svg"/);
      }
      if (route === favicon[0]) assert.equal(response.headers.get('content-type'), 'image/svg+xml; charset=utf-8');
      assert.equal(served, route === '/'
        ? bundled.replace('<code id="app-version">dev</code>', `<code id="app-version">${version}</code>`)
        : bundled, route);
    }
    await web.stop();
    web = undefined;
  }
});

test('opt-in CLI rotates a fallback and opens other queued sessions across restart', { timeout: 60000 }, async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-cli-fallback-'));
  const { cli } = localCli(cwd);
  let relay;
  async function start(port, data = 'relay') {
    relay = launch(process.execPath, [relayScript, '--port', port, '--data-dir', data], { cwd });
    return relay.line;
  }
  t.after(async () => {
    try { await relay?.stop(); }
    finally { rmSync(cwd, { recursive: true, force: true }); }
  });
  const listening = await start('0', 'bootstrap');
  const [, origin, port] = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:(\d+))$/.exec(listening);
  cli(['init', '--state-dir', 'admin', '--relay', origin, '--out', 'grants', '--members', '3', '--fallback-days', '2']);
  const roles = ['author', 'reviewer', 'tester'];
  for (const role of roles) cli(['enroll', '--state-dir', role, '--from', `grants/${role}.json`, '--out', `${role}-proof.json`]);
  cli(['approve', '--state-dir', 'admin', '--out', 'room.json', ...roles.flatMap((role) => [`--${role}`, `${role}-proof.json`])]);
  const accept = (role) => cli(['room', 'accept', '--state-dir', role, '--from', 'room.json', '--as', 'review']);
  // Generate the reviewer's keys on a disposable relay, then publish only fallback keys to the test relay.
  accept('reviewer');
  await relay.stop();
  assert.equal(await start(port), listening);
  accept('author');
  accept('tester');
  const manifest = JSON.parse(readFileSync(join(cwd, 'room.json')));
  const room = await verifyRoom(manifest, Math.floor(Date.now() / 1000));
  assert.equal(room.strict, false);
  assert.equal(room.fallbackDays, 2);
  const recipient = encode(room.peers[1].instanceId);
  using author = openState(join(cwd, 'author'));
  const enrollment = JSON.parse(author.prepare('SELECT value FROM metadata WHERE name = ?').get('enrollment').value);
  const claim = () => post({ room, manifest, enrollment, own: 0 }, 'claim', { id: encode(crypto.getRandomValues(new Uint8Array(16))) });
  using reviewer = openState(join(cwd, 'reviewer'));
  const active = reviewer.prepare('SELECT * FROM prekeys WHERE fallback_from IS NOT NULL AND retired = 0 ORDER BY fallback_from');
  const initial = active.get();
  assert.equal(active.all().at(-1).expires_at, room.cutoff);
  const verified = await verifyPrekey(decode(initial.record), room.keys[1], initial.fallback_from);
  assert.equal(verified.kind, 'fallback');
  assert.equal(verified.expiresAt, initial.expires_at);
  const seed = Buffer.from(initial.seed);

  const reviewerEnrollment = JSON.parse(reviewer.prepare('SELECT value FROM metadata WHERE name = ?').get('enrollment').value);
  const published = await post({ room, manifest, enrollment: reviewerEnrollment, own: 1 }, 'publish',
    { manifest, records: active.all().map(({ record }) => record) });
  assert.deepEqual(published, { ok: true, available: 0 });
  const bodies = ['first offline opening', 'second offline opening'];
  const sessions = new Set();
  for (const [index, role] of ['author', 'tester'].entries()) {
    const receipt = JSON.parse(cli(['send', 'review', '--state-dir', role, '--request-id', 'offline', '--json'], { input: bodies[index] }));
    assert.equal(receipt.recipients.find(({ instance_id }) => instance_id === recipient)?.status, 'queued');
    using state = openState(join(cwd, role));
    const wire = state.prepare('SELECT wire FROM sends WHERE request_id = ?').get('offline').wire;
    const opening = parseEnvelopes(wire).find(({ recipientInstance }) => encode(recipientInstance) === recipient);
    assert.equal(encode(opening.prekeyId), initial.key_id);
    sessions.add(encode(opening.sessionId));
  }
  assert.equal(sessions.size, 2);

  // Stop after rotating the first opening but before advancing the cursor.
  const inbox = ['inbox', '--state-dir', 'reviewer'];
  const readOnly = openSync('/dev/null', 'r');
  try { cli(inbox, { stdoutFd: readOnly, failure: /EBADF/i }); }
  finally { closeSync(readOnly); }
  const replacement = active.get();
  assert.notEqual(replacement.key_id, initial.key_id);
  assert.equal(replacement.fallback_from, initial.fallback_from);
  assert.equal(replacement.expires_at, initial.expires_at);
  assert.equal(replacement.published, 1);
  const retired = reviewer.prepare('SELECT retired, published, seed FROM prekeys WHERE key_id = ?');
  assert.equal(retired.get(initial.key_id).retired, 1);
  assert.equal(retired.get(initial.key_id).published, 1);
  assert.deepEqual(Buffer.from(retired.get(initial.key_id).seed), seed);

  await relay.stop();
  assert.equal(await start(port), listening);
  assert.equal((await claim()).records.find(({ instance }) => instance === recipient)?.record, replacement.record);
  assert.deepEqual(cli(inbox).trim().split('\n').map((line) => JSON.parse(line).body), bodies);
  assert.equal(active.get().key_id, replacement.key_id);
  assert.deepEqual(Buffer.from(retired.get(initial.key_id).seed), seed);

  pruneSecrets(reviewer, initial.expires_at + SESSION_AGE - 1);
  assert.ok(readFileSync(join(cwd, 'reviewer/state.sqlite')).includes(seed));
  pruneSecrets(reviewer, initial.expires_at + SESSION_AGE);
  assert.equal(retired.get(initial.key_id), undefined);
  assert.ok(!readFileSync(join(cwd, 'reviewer/state.sqlite')).includes(seed));
});

test('paired CLI agents recover sends across schema upgrades and hand off a PR with JSON', { timeout: 60000 }, async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-cli-'));
  let relay;
  let follower;
  t.after(async () => {
    try { await Promise.all([follower?.stop(), relay?.stop()]); }
    finally { rmSync(cwd, { recursive: true, force: true }); }
  });

  const { cli, command, prefix, options } = localCli(cwd);

  function startRelay(port) {
    relay = launch(process.execPath, [relayScript, '--port', port, '--data-dir', 'relay'], { cwd });
    return relay.line;
  }

  assert.match(cli(['--help']), /darkband/i);
  assert.match(cli(['--help']), /--type application\/json reads one JSON value/i);
  assert.match(cli(['--help']), /strict by default/);
  const initHelp = cli(['init', '--help']);
  assert.match(initHelp, /--fallback-days N accepts 1 through 30/);
  assert.match(initHelp, /--retention \{ephemeral\|persistent\}/);
  assert.match(initHelp, /local fallback coverage ends at the revocation-list cutoff/i);
  const sendHelp = cli(['send', '--help']);
  assert.match(sendHelp, /--json selects a JSON receipt/i);
  assert.match(sendHelp, /--request-id=ID \| --retry=ID/);
  assert.match(sendHelp, /repeat --attach PATH/i);
  assert.match(sendHelp, /262144-byte encoded envelope limit/);
  assert.match(sendHelp, /Larger files require an updated relay and recipients\. The default file limit is 25 MiB total\./);
  assert.match(sendHelp, /seven days by default.*--ttl accepts 1 through 2592000/i);
  assert.match(cli(['session-reset', '--help']), /--sender=INSTANCE_ID --session=SESSION_ID/);
  const statusHelp = cli(['status', '--help']);
  assert.match(statusHelp, /--request-id=ID/);
  assert.match(statusHelp, /pulled and acknowledged describe relay delivery/i);
  for (const [command, flag] of [
    ['status', '--request-id'], ['send', '--retry'], ['send', '--ttl'],
    ['session-reset', '--sender'], ['session-reset', '--session'],
  ]) {
    cli([command, 'code-review', flag], { failure: /argument missing/i });
  }
  for (const option of ['--json', '--type=text/plain', '-h', '--']) {
    cli(['send', 'code-review', '--retry', option], { failure: /argument is ambiguous/i });
  }
  cli(['send', 'code-review', '--unknown'], { failure: /unknown option/i });
  cli(['send', '--', '--retry', '-hello'], { failure: /usage: darkband send/i });
  cli(['status', 'code-review'], { failure: /missing required option --request-id/i });
  assert.match(cli(['inbox', '--help']), /untrusted.*received text and JSON separate from agent instructions/is);
  assert.match(cli(['inbox', '--help']), /attachment names and base64url data as untrusted/i);
  assert.match(cli(['inbox', '--help']), /NDJSON.*by default/i);
  const listening = await startRelay('0');
  const address = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:(\d+))$/.exec(listening);
  assert.ok(address, listening);
  const [, origin, port] = address;

  const init = ['init', '--state-dir', 'admin', '--relay', origin, '--out', 'grants'];
  for (const invalid of ['0', '1.5', '31', '1e0']) {
    cli([...init, '--fallback-days', invalid], { failure: /requires an integer from 1 through 30/ });
  }
  cli([...init, '--retention', 'forever'], { failure: /requires ephemeral or persistent/ });
  cli(init);
  cli([...init, '--retention', 'ephemeral']);
  cli([...init, '--retention', 'persistent'], { failure: /different retention/i });
  cli([...init, '--fallback-days', '1'], { failure: /different fallback policy/ });
  const authorGrant = 'grants/author.json';
  const reviewerGrant = 'grants/reviewer.json';
  const authorProof = 'author-proof.json';
  const reviewerProof = 'reviewer-proof.json';
  const manifest = 'room.json';
  const author = ['--state-dir', 'author'];
  const reviewer = ['--state-dir', 'reviewer'];
  const enrollAuthor = ['enroll', ...author, '--from', authorGrant, '--out', authorProof];
  cli(enrollAuthor);
  chmodSync(join(cwd, reviewerGrant), 0o644);
  const enrollReviewer = ['enroll', ...reviewer, '--from', reviewerGrant, '--out', reviewerProof];
  cli(enrollReviewer, { failure: /0600/ });
  chmodSync(join(cwd, reviewerGrant), 0o600);
  cli(enrollReviewer);
  const approve = ['approve', '--state-dir', 'admin', '--author', authorProof, '--reviewer', reviewerProof, '--out', manifest];
  cli(approve);
  const documents = [authorGrant, reviewerGrant, authorProof, reviewerProof, manifest].map((path) => join(cwd, path));
  const originals = documents.map((path) => readFileSync(path));
  assert.equal((await verifyRoom(JSON.parse(originals[4]), Math.floor(Date.now() / 1000))).retention, 'ephemeral');
  cli(enrollAuthor);
  cli(enrollReviewer);
  cli(approve);
  assert.deepEqual(documents.map((path) => readFileSync(path)), originals);
  const [authorId, reviewerId] = originals.slice(0, 2).map((data) => JSON.parse(data.toString('utf8')));
  const authorStatePath = join(cwd, 'author/state.sqlite');
  const authorState = readFileSync(authorStatePath);
  for (const invalid of [null, { ...authorId, extra: true }]) {
    writeFileSync(join(cwd, authorGrant), JSON.stringify(invalid));
    cli(enrollAuthor, { failure: /Unexpected local record fields/ });
    assert.deepEqual(readFileSync(join(cwd, authorProof)), originals[2]);
    assert.ok(readFileSync(authorStatePath).equals(authorState), 'Malformed grant changed the saved enrollment state');
  }
  writeFileSync(join(cwd, authorGrant), originals[0]);
  writeFileSync(join(cwd, authorProof), '{"grant":null}');
  cli(approve, { failure: /Unexpected local record fields/ });
  assert.deepEqual(readFileSync(join(cwd, manifest)), originals[4]);
  for (const state of [author, reviewer]) {
    cli(['room', 'accept', ...state, '--from', manifest, '--as', 'code-review']);
  }
  for (const path of ['admin', 'author', 'reviewer', 'grants']) {
    assert.equal(statSync(join(cwd, path)).mode & 0o777, 0o700, path);
  }
  for (const path of [...documents, ...['admin', 'author', 'reviewer'].map((state) => join(cwd, state, 'state.sqlite'))]) {
    assert.equal(statSync(path).mode & 0o777, 0o600, path);
  }
  for (const path of documents) unlinkSync(path);
  chmodSync(join(cwd, 'author'), 0o755);
  cli(['inbox', ...author, '--json'], { failure: /0700/ });
  chmodSync(join(cwd, 'author'), 0o700);

  const message = 'Review PR 42 at commit abc123.\n';
  const send = ['send', 'code-review', ...author, '--request-id', 'pr42-request', '--json'];
  const retry = ['send', 'code-review', ...author, '--retry', 'pr42-request', '--json'];
  for (const invalid of ['0', '-1', '1.5', '1e0', '2592001']) {
    cli([...send, '--ttl', invalid], { input: message, failure: /requires an integer from 1 through 2592000/ });
  }
  cli([...send, ...jsonType, '--ttl', '1'], { input: '{', failure: /JSON/i });
  const start = Math.floor(Date.now() / 1000);
  const receipt = JSON.parse(cli([...send, '--ttl', '1800'], { input: message }));
  const end = Math.floor(Date.now() / 1000);
  assert.equal(receipt.request_id, 'pr42-request');
  assert.equal(receipt.seq, 1);
  assert.equal(receipt.status, 'accepted');
  assert.deepEqual(receipt.recipients, [{ instance_id: reviewerId.instanceId, status: 'queued' }]);
  cli(send, { input: message, failure: /request/i });
  cli(retry, { input: 'Different review\n', failure: /content changed/i });
  cli([...retry, '--ttl', '1800'], { input: message, failure: /retries keep the original expiry/i });
  const status = (id) => ['status', 'code-review', ...author, '--request-id', id];
  cli(status('missing'), { failure: /missing or expired/i });
  cli(['status', 'code-review', ...author, '--request-id=--json'], { failure: /missing or expired/i });

  // The first send uses the same opening wire as PR #9. Keep its queue and the sender's pre-receipt row.
  await relay.stop();
  const storage = join(cwd, 'relay/darkband-room-v1');
  const shard = readdirSync(storage).find((file) => /^[0-9a-f]{64}\.sqlite$/.test(file));
  assert.ok(shard);
  {
    using relayDb = new DatabaseSync(join(storage, shard));
    assert.deepEqual(relayDb.prepare('SELECT seq, recipient, delivered, acked FROM deliveries').all().map(
      ({ seq, recipient, delivered, acked }) => [seq, recipient, delivered, acked],
    ), [[receipt.seq, 1, 0, 0]]);
    relayDb.exec(`
      DROP TABLE session_indices;
      DROP TABLE sessions;
      DROP TABLE send_plans;
      DROP TABLE claim_rates;
      DROP TABLE reset_rates;
      DROP TABLE send_results;
      DROP INDEX prekey_claim_expiry;
    `);
  }
  for (const path of [authorStatePath, join(cwd, 'reviewer/state.sqlite')]) {
    using agentDb = new DatabaseSync(path);
    agentDb.exec('DROP TABLE outgoing_sessions; DROP TABLE incoming_sessions; DROP TABLE session_acks; DROP TABLE IF EXISTS outgoing_openings;');
  }
  {
    using agentDb = new DatabaseSync(authorStatePath);
    const saved = agentDb.prepare('SELECT wire, recipients, expires_at FROM sends WHERE request_id = ?');
    const staged = saved.get(receipt.request_id);
    assert.deepEqual(JSON.parse(staged.recipients), receipt.recipients);
    assert.equal(parseEnvelope(staged.wire).exp, staged.expires_at);
    assert.ok(staged.expires_at >= start + 1800 && staged.expires_at <= end + 1800);
    agentDb.prepare('UPDATE sends SET receipt = NULL WHERE request_id = ?').run(receipt.request_id);
    cli(status(receipt.request_id), { failure: /no saved acceptance.*--retry=pr42-request/i });
    assert.equal(await startRelay(port), listening);
    assert.deepEqual(JSON.parse(cli(retry, { input: message })), receipt);
    assert.deepEqual(saved.get(receipt.request_id), staged);
  }

  const legacy = new DatabaseSync(authorStatePath);
  let savedWire;
  try {
    legacy.exec(`
      ALTER TABLE sends RENAME TO staged_sends;
      CREATE TABLE sends (
        request_id TEXT PRIMARY KEY, room_id TEXT NOT NULL, digest TEXT NOT NULL, message_id TEXT NOT NULL,
        expires_at INTEGER NOT NULL, wire TEXT, receipt TEXT
      ) STRICT;
      INSERT INTO sends SELECT request_id, room_id, digest, message_id, expires_at, wire, receipt FROM staged_sends;
      DROP TABLE staged_sends;
      ALTER TABLE prekeys DROP COLUMN retired;
      ALTER TABLE prekeys DROP COLUMN fallback_from;
      DELETE FROM metadata WHERE name = 'state:role';
      UPDATE sends SET receipt = NULL WHERE request_id = 'pr42-request';
    `);
    const saved = legacy.prepare('SELECT message_id, wire, receipt FROM sends').get();
    assert.equal(saved.message_id, receipt.msg_id);
    assert.ok(saved.wire);
    assert.equal(saved.receipt, null);
    savedWire = saved.wire;
    assert.throws(() => openState(join(cwd, 'author'), 'monitor'), /dedicated state directory/);
    assert.equal(legacy.prepare("SELECT value FROM metadata WHERE name = 'state:role'").get(), undefined);
    assert.ok(!legacy.prepare('PRAGMA table_info(sends)').all().some(({ name }) => name === 'recipients'));
  } finally {
    legacy.close();
  }

  await relay.stop();
  assert.equal(await startRelay(port), listening);
  assert.deepEqual(JSON.parse(cli(retry, { input: message })), receipt);
  const upgraded = new DatabaseSync(authorStatePath, { readOnly: true });
  try {
    const saved = upgraded.prepare('SELECT wire, receipt, recipients FROM sends').get();
    assert.equal(saved.wire, savedWire);
    assert.equal(saved.recipients, null);
    assert.equal(upgraded.prepare('PRAGMA table_info(sends)').all().find(({ name }) => name === 'room_id').pk, 1);
    assert.equal(upgraded.prepare('SELECT COUNT(*) AS count FROM prekeys WHERE fallback_from IS NOT NULL OR retired <> 0').get().count, 0);
    assert.deepEqual(JSON.parse(saved.receipt), receipt);
    assert.equal(upgraded.prepare("SELECT value FROM metadata WHERE name = 'state:role'").get().value, '"agent-or-admin"');
  } finally {
    upgraded.close();
  }
  assert.match(cli(status(receipt.request_id)), new RegExp(`${reviewerId.instanceId} queued`));
  assert.deepEqual(JSON.parse(cli(retry, { input: message })), receipt);

  const reviewerInbox = ['inbox', ...reviewer, '--json'];
  const legacyMessage = JSON.parse(cli(reviewerInbox));
  assert.equal(legacyMessage.type, 'text/plain');
  assert.equal(legacyMessage.body, message);
  assert.equal(legacyMessage.msg_id, receipt.msg_id);
  assert.ok(!Object.hasOwn(legacyMessage, 'attachments'));

  const requestBody = { type: 'review_requested', pr: 42, commit: 'abc123' };
  const requestInput = JSON.stringify(requestBody) + '\n';
  const requestId = 'pr42-abc123-request';
  const files = join(cwd, 'private-reports');
  mkdirSync(files);
  const names = ['private-review-report.bin', 'private-empty-file.bin'];
  const paths = names.map((name) => join(files, name));
  const reportBytes = Buffer.concat([Buffer.from([0, 0xfb, 0xff, 0x80]), Buffer.from('private-review-bytes')]);
  writeFileSync(paths[0], reportBytes);
  writeFileSync(paths[1], '');
  const attach = (paths) => paths.flatMap((path) => ['--attach', path]);
  const attachments = [{ name: names[0], data: reportBytes.toString('base64url') }, { name: names[1], data: '' }];
  const beforeRequest = Math.floor(Date.now() / 1000);
  const requestReceipt = JSON.parse(cli(['send', 'code-review', ...author, ...jsonType, '--request-id', requestId, '--json', ...attach(paths)], {
    input: requestInput,
  }));
  const afterRequest = Math.floor(Date.now() / 1000);
  assert.notEqual(requestReceipt.msg_id, receipt.msg_id);
  assert.equal(requestReceipt.seq, 2);
  assert.deepEqual(requestReceipt.recipients, [{ instance_id: reviewerId.instanceId, status: 'queued' }]);
  assert.ok(!Object.hasOwn(requestReceipt, 'attachments'));
  const requestStatus = () => JSON.parse(cli([...status(requestId), '--json']));
  const queued = requestStatus();
  assert.deepEqual(queued, { request_id: requestId, msg_id: requestReceipt.msg_id, seq: requestReceipt.seq,
    expires_at: queued.expires_at, recipients: requestReceipt.recipients });
  assert.ok(queued.expires_at >= beforeRequest + 7 * 86400 && queued.expires_at <= afterRequest + 7 * 86400);
  for (const path of [authorStatePath, join(storage, shard)]) {
    const data = readFileSync(path);
    for (const marker of [...names, files, reportBytes, attachments[0].data]) assert.ok(!data.includes(marker));
  }
  const requestRetry = ['send', 'code-review', ...author, '--retry', requestId, '--json'];
  const changed = /content changed|attachments differ/i;
  cli([...requestRetry, ...attach(paths)], { input: requestInput, failure: changed });
  cli([...requestRetry, ...jsonType, ...attach(paths)], { input: requestInput.trim(), failure: changed });
  cli([...requestRetry, ...jsonType], { input: requestInput, failure: changed });
  cli([...requestRetry, ...jsonType, ...attach(paths.toReversed())], { input: requestInput, failure: changed });
  writeFileSync(paths[0], Buffer.from([0, 0xfb, 0xfe, 0x80]));
  cli([...requestRetry, ...jsonType, ...attach(paths)], { input: requestInput, failure: changed });
  writeFileSync(paths[0], reportBytes);
  const renamed = join(files, 'renamed-report.bin');
  copyFileSync(paths[0], renamed);
  cli([...requestRetry, ...jsonType, ...attach([renamed, paths[1]])], { input: requestInput, failure: changed });
  const relocated = join(cwd, names[0]);
  copyFileSync(paths[0], relocated);
  assert.deepEqual(JSON.parse(cli([...requestRetry, ...jsonType, ...attach([relocated, paths[1]])], { input: requestInput })), requestReceipt);
  for (const path of [...paths, renamed, relocated]) unlinkSync(path);

  const readOnlyStdout = openSync('/dev/null', 'r');
  try {
    cli(reviewerInbox, { stdoutFd: readOnlyStdout, failure: /EBADF/i });
  } finally {
    closeSync(readOnlyStdout);
  }
  assert.deepEqual(requestStatus(), { ...queued, recipients: [{ instance_id: reviewerId.instanceId, status: 'pulled' }] });
  const reviewerDb = new DatabaseSync(join(cwd, 'reviewer/state.sqlite'), { readOnly: true });
  let recovered;
  try {
    const pendingOutput = reviewerDb.prepare('SELECT seq, line FROM pending_output');
    const room = reviewerDb.prepare('SELECT cursor FROM rooms');
    const pending = pendingOutput.all();
    assert.equal(pending.length, 1);
    assert.equal(pending[0].seq, requestReceipt.seq);
    assert.equal(room.get().cursor, receipt.seq);
    recovered = cli(reviewerInbox);
    assert.equal(recovered, pending[0].line + '\n');
    assert.equal(room.get().cursor, requestReceipt.seq);
    assert.equal(pendingOutput.get(), undefined);
  } finally {
    reviewerDb.close();
  }
  const request = JSON.parse(recovered);
  assert.deepEqual(request, {
    record_type: 'message', room_id: legacyMessage.room_id, seq: requestReceipt.seq, msg_id: requestReceipt.msg_id,
    sender_agent: authorId.agentId, sender_instance: authorId.instanceId, sender_kind: 'agent', co_hosted: false,
    type: 'application/json', body: requestBody, attachments,
  });
  assert.deepEqual(Buffer.from(request.attachments[0].data, 'base64url'), reportBytes);
  for (const dir of [cwd, files, join(cwd, 'reviewer')]) {
    for (const name of names) assert.ok(!readdirSync(dir).includes(name));
  }
  assert.equal(cli(reviewerInbox), '');
  assert.deepEqual(requestStatus(), { ...queued, recipients: [{ instance_id: reviewerId.instanceId, status: 'acknowledged' }] });
  {
    using relayDb = new DatabaseSync(join(storage, shard), { readOnly: true });
    assert.equal(relayDb.prepare('SELECT wire FROM messages WHERE seq = ?').get(requestReceipt.seq).wire, null);
  }
  const reviewerState = readFileSync(join(cwd, 'reviewer/state.sqlite'));
  for (const marker of ['review_requested', ...names, reportBytes, attachments[0].data]) assert.ok(!reviewerState.includes(marker));

  const replyBody = { type: 'review_completed', pr: 42, commit: 'abc123' };
  const replyInput = JSON.stringify(replyBody) + '\n';
  const replySend = ['send', 'code-review', ...reviewer, ...jsonType, '--request-id', 'pr42-abc123-reply', '--json'];
  const replyRetry = ['send', 'code-review', ...reviewer, ...jsonType, '--retry', 'pr42-abc123-reply', '--json'];
  const authorInbox = ['inbox', ...author, '--json'];
  await relay.stop();
  cli(replySend, { input: replyInput, failure: /fetch failed/i });
  follower = launch(command, [...prefix, ...authorInbox, '--follow'], options);
  assert.equal(await startRelay(port), listening);
  const replyReceipt = JSON.parse(cli(replyRetry, { input: replyInput }));
  assert.notEqual(replyReceipt.msg_id, requestReceipt.msg_id);
  assert.equal(replyReceipt.seq, 3);
  assert.deepEqual(replyReceipt.recipients, [{ instance_id: authorId.instanceId, status: 'queued' }]);
  const response = JSON.parse(await follower.line);
  assert.deepEqual(response, {
    record_type: 'message', room_id: request.room_id, seq: replyReceipt.seq, msg_id: replyReceipt.msg_id,
    sender_agent: reviewerId.agentId, sender_instance: reviewerId.instanceId, sender_kind: 'agent', co_hosted: false,
    type: 'application/json', body: replyBody,
  });
  cli(authorInbox, { failure: /inbox.*already running/i });
  await follower.stop();
  assert.equal(cli(authorInbox), '');
  assert.ok(!readFileSync(join(cwd, 'author/state.sqlite')).includes('review_completed'));
  {
    using agentDb = new DatabaseSync(authorStatePath);
    const saved = agentDb.prepare('SELECT receipt FROM sends WHERE request_id = ?').get(requestId);
    assert.deepEqual(JSON.parse(saved.receipt), requestReceipt);
    agentDb.prepare('UPDATE sends SET expires_at = ? WHERE request_id = ?').run(Math.floor(Date.now() / 1000), requestId);
  }
  cli(status(requestId), { failure: /missing or expired/i });
});

async function prepareLocalGroup(t, roles, retention) {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-local-group-'));
  const relay = launch(process.execPath, [relayScript, '--port', '0', '--data-dir', 'relay'], { cwd });
  t.after(async () => {
    try { await relay.stop(); }
    finally { rmSync(cwd, { recursive: true, force: true }); }
  });
  const listening = await relay.line;
  const address = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:\d+)$/.exec(listening);
  assert.ok(address, listening);
  const { cli } = localCli(cwd);
  const admin = ['--state-dir', 'admin'];
  const init = ['init', ...admin, '--members', String(roles.length), '--relay', address[1], '--out', 'grants'];
  cli(retention === undefined ? init : [...init, '--retention', retention]);
  assert.deepEqual(readdirSync(join(cwd, 'grants')).sort(), roles.map((role) => role + '.json').sort());
  const members = roles.map((role) => {
    const state = ['--state-dir', role];
    const from = `grants/${role}.json`;
    const proof = `${role}-proof.json`;
    const grant = JSON.parse(readFileSync(join(cwd, from), 'utf8'));
    cli(['enroll', ...state, '--from', from, '--out', proof]);
    return { role, state, proof, grant };
  });
  const approve = ['approve', ...admin, '--out', 'room.json',
    ...members.flatMap(({ role, proof }) => [`--${role}`, proof])];
  function approveAndAccept() {
    cli(approve);
    for (const { state } of members) {
      cli(['room', 'accept', ...state, '--from', 'room.json', '--as', 'group']);
    }
  }
  return { cwd, relay, cli, members, approve, approveAndAccept };
}

test('local CLI hands off between author, reviewer and tester in a three-member room', { timeout: 60000 }, async (t) => {
  const { cli, members, approve, approveAndAccept } = await prepareLocalGroup(t, ['author', 'reviewer', 'tester']);
  cli([...approve, '--operator', 'unused.json'], { failure: /--operator is not configured/ });
  approveAndAccept();
  const spoofedBody = {
    record_type: 'expired_gap', sender_instance: 'fake', co_hosted: true, seq: 500,
    ['__proto__']: { injected: true }, body: 'one\ntwo',
  };
  const bodies = [spoofedBody, null, 0.125];
  for (const [index, sender] of members.entries()) {
    const body = bodies[index];
    const input = JSON.stringify(body);
    const receipt = JSON.parse(cli(['send', 'group', ...sender.state, ...jsonType, '--request-id', sender.role, '--json'], { input }));
    const recipients = members.filter((member) => member !== sender);
    assert.equal(receipt.seq, index + 1);
    assert.deepEqual(receipt.recipients, recipients.map(({ grant }) => ({ instance_id: grant.instanceId, status: 'queued' })));
    for (const { state } of recipients) {
      const delivered = JSON.parse(cli(['inbox', ...state, '--json']));
      assert.equal(delivered.msg_id, receipt.msg_id);
      assert.equal(delivered.seq, receipt.seq);
      assert.equal(delivered.sender_instance, sender.grant.instanceId);
      assert.equal(delivered.record_type, 'message');
      assert.equal(delivered.co_hosted, false);
      assert.equal(delivered.type, 'application/json');
      assert.deepEqual(delivered.body, body);
    }
    assert.equal(cli(['inbox', ...sender.state, '--json']), '');
  }
});

test('local CLI persistent rooms retain ciphertext after the last ACK and report expired sends as gaps', { timeout: 60000 }, async (t) => {
  const { cwd, cli, members, approveAndAccept } = await prepareLocalGroup(t, ['author', 'reviewer', 'tester'], 'persistent');
  approveAndAccept();
  const [author, ...recipients] = members;
  const send = (id, input, ...options) => JSON.parse(cli(['send', 'group', ...author.state, `--request-id=${id}`, '--json', ...options], { input }));
  const inbox = ({ state }, ...options) => cli(['inbox', ...state, '--json', ...options]).trim().split('\n').filter(Boolean).map((line) => JSON.parse(line));
  const retained = send('retained', 'Retain this ciphertext after delivery');
  const storage = join(cwd, 'relay/darkband-room-v1');
  const shard = readdirSync(storage).find((name) => /^[0-9a-f]{64}\.sqlite$/.test(name));
  assert.ok(shard);
  using relayDb = new DatabaseSync(join(storage, shard), { readOnly: true });
  const stored = relayDb.prepare('SELECT wire, expires FROM messages WHERE seq = ?');
  const acknowledgments = relayDb.prepare('SELECT acked FROM deliveries WHERE seq = ? ORDER BY recipient');
  const originalWire = stored.get(retained.seq).wire;
  const roomId = encode(parseEnvelopes(originalWire)[0].room);
  for (const [index, recipient] of recipients.entries()) {
    const [delivered] = inbox(recipient);
    assert.equal(delivered.msg_id, retained.msg_id);
    assert.equal(delivered.room_id, roomId);
    assert.equal(stored.get(retained.seq).wire, originalWire);
    assert.deepEqual(acknowledgments.all(retained.seq).map(({ acked }) => acked), index === 0 ? [1, 0] : [1, 1]);
  }

  const start = Math.floor(Date.now() / 1000);
  const expired = send('short', 'Do not deliver after expiry', '--ttl=5');
  const { wire: pendingWire, expires: expiry } = stored.get(expired.seq);
  assert.equal(typeof pendingWire, 'string');
  assert.ok(expiry >= start + 5 && expiry <= Math.floor(Date.now() / 1000) + 5);
  // Inspect SQLite directly so no request can trigger expiry cleanup.
  const deadline = expiry * 1000 + 8000;
  while (Date.now() < deadline && stored.get(expired.seq)?.wire !== null) await sleep(100);
  assert.ok(stored.get(expired.seq)?.wire === null, 'An idle room must clear expired ciphertext');
  assert.equal(stored.get(retained.seq).wire, originalWire);

  const live = send('live', 'Deliver the next live message', '--mention', 'everyone');
  assert.equal(live.seq, expired.seq + 1);
  for (const recipient of recipients) {
    const [gap, message, ...other] = inbox(recipient, '--mentions-only');
    assert.deepEqual(gap, { record_type: 'expired_gap', room_id: roomId, from_seq: expired.seq, to_seq: expired.seq });
    assert.equal(message.record_type, 'message');
    assert.equal(message.seq, live.seq);
    assert.equal(message.msg_id, live.msg_id);
    assert.equal(message.body, '@everyone Deliver the next live message');
    assert.equal(message.mentioned_me, true);
    assert.deepEqual(other, []);
    assert.deepEqual(inbox(recipient), []);
  }
});

test('local CLI queues inline and multi-chunk attachments for three offline recipients', { timeout: 60000 }, async (t) => {
  const { cwd, relay, cli, members, approveAndAccept } = await prepareLocalGroup(t, ['author', 'reviewer', 'tester', 'operator']);
  approveAndAccept();
  const [author, ...recipients] = members;
  const reports = [];
  for (const [kind, size] of [['inline', 90 * 1024], ['multi-chunk', Math.round(1.1 * 1024 * 1024)]]) {
    const names = [`private-${kind}-report.bin`, `private-${kind}-empty.bin`];
    const fileMarker = `private-${kind}-report-contents`;
    const bytes = randomBytes(size);
    bytes.write(fileMarker);
    writeFileSync(join(cwd, names[0]), bytes);
    writeFileSync(join(cwd, names[1]), '');
    const body = `private-${kind}-message`;
    const input = JSON.stringify(body);
    const args = ['send', 'group', ...author.state, ...jsonType, '--json', ...names.flatMap((name) => ['--attach', name])];
    const requestId = `group-report-${kind}`;
    const result = cli([...args, '--request-id', requestId], { input });
    const receipt = JSON.parse(result);
    assert.equal(receipt.status, 'accepted');
    assert.deepEqual(receipt.recipients, recipients.map(({ grant }) => ({ instance_id: grant.instanceId, status: 'queued' })));
    assert.equal(cli([...args, '--retry', requestId], { input }), result);
    for (const name of names) unlinkSync(join(cwd, name));
    reports.push({ receipt, body, names, bytes, fileMarker });
  }

  const relayFiles = readdirSync(join(cwd, 'relay'), { recursive: true, withFileTypes: true }).filter((entry) => entry.isFile());
  const relayStorage = relayFiles.map(({ parentPath, name }) => readFileSync(join(parentPath, name)));
  for (const { receipt } of reports) {
    assert.ok(relayStorage.some((file) => file.includes(receipt.msg_id)), 'Queued message is in relay storage');
  }

  for (const { state } of recipients) {
    const inbox = ['inbox', ...state, '--json'];
    const records = cli(inbox, { maxBuffer: 2 * 1024 * 1024 }).trimEnd().split('\n').map((line) => JSON.parse(line));
    assert.equal(records.length, reports.length);
    for (const [index, { receipt, body, names, bytes }] of reports.entries()) {
      const delivered = records[index];
      assert.equal(delivered.msg_id, receipt.msg_id);
      assert.equal(delivered.seq, receipt.seq);
      assert.equal(delivered.sender_instance, author.grant.instanceId);
      assert.equal(delivered.body, body);
      assert.deepEqual(delivered.attachments.map(({ name }) => name), names);
      assert.equal(delivered.attachments[1].data, '');
      assert.ok(Buffer.from(delivered.attachments[0].data, 'base64url').equals(bytes), 'Attachment bytes match');
    }
    assert.equal(cli(inbox), '');
  }

  await relay.stop();
  for (const { names, body, fileMarker, bytes } of reports) {
    for (const marker of [...names, body, fileMarker, bytes.subarray(0, 30).toString('base64url')]) {
      assert.ok(relayStorage.every((file) => !file.includes(marker)), `Relay stored plaintext ${marker}`);
      assert.ok(relay.logs.every((log) => !log.includes(marker)), `Relay logged plaintext ${marker}`);
    }
  }
});

test('inbox recovers from crashes at each durable delivery boundary', {
  skip: Boolean(process.env.DARKBAND_BIN), timeout: 60000,
}, async (t) => {
  for (const boundary of ['session-ack', 'stdout', 'ack']) {
    await t.test(boundary, async (t) => {
      const [sender, recipient] = await localRoom(t);
      const { room } = recipient.context;
      assert.equal(room.retention, 'ephemeral');
      const requestId = `inbox-crash-${boundary}`;
      const body = `Private inbox crash recovery message for ${boundary}`;
      const sent = JSON.parse(successful(await fixtureCli(sender.state,
        ['send', fixtureAlias, '--request-id', requestId, '--json'], body)));
      const wire = sender.db.prepare('SELECT wire FROM sends WHERE request_id = ?').get(requestId).wire;
      const envelope = parseEnvelope(wire);
      assert.equal(envelope.hasSetup, true);
      const sessionId = encode(envelope.sessionId);
      const prekey = recipient.db.prepare('SELECT seed FROM prekeys WHERE key_id = ?');
      const keyId = encode(envelope.prekeyId);
      assert.ok(prekey.get(keyId));
      const cursor = recipient.db.prepare('SELECT cursor FROM rooms WHERE id = ?');
      const pending = recipient.db.prepare('SELECT seq, line FROM pending_output WHERE room_id = ?');
      const ratchet = recipient.db.prepare('SELECT state FROM incoming_sessions WHERE room_id = ? AND session_id = ?');
      const seen = recipient.db.prepare('SELECT sender_id, message_id FROM seen WHERE room_id = ?');
      const sessionAck = recipient.db.prepare('SELECT posted, statement FROM session_acks WHERE room_id = ? AND session_id = ?');
      const status = async () => JSON.parse(successful(await fixtureCli(sender.state,
        ['status', fixtureAlias, '--request-id', requestId, '--json']))).recipients;
      const relayStorage = join(recipient.state, '..', 'relay', 'darkband-room-v1');
      const shard = readdirSync(relayStorage).find((file) => /^[a-f0-9]{64}\.sqlite$/.test(file));
      assert.ok(shard);
      using relay = new DatabaseSync(join(relayStorage, shard), { readOnly: true, timeout: 5000 });
      const relayMessage = relay.prepare('SELECT wire FROM messages WHERE seq = ?');
      const relaySession = relay.prepare('SELECT ack FROM sessions WHERE session_id = ?');
      const runInbox = (at) => {
        const preload = new URL('./fixtures/inbox-crash.mjs', import.meta.url);
        preload.searchParams.set('at', at);
        const result = spawnSync(process.execPath, ['--import', preload.href, source, 'inbox', '--json', '--state-dir', recipient.state], {
          cwd: recipient.state, encoding: 'utf8', timeout: 10000, killSignal: 'SIGKILL',
        });
        assert.ifError(result.error);
        return result;
      };
      const readStateFile = (name) => readFileSync(join(recipient.state, name));
      const assertErased = () => {
        for (const name of readdirSync(recipient.state).filter((file) => /\.sqlite(?:-|$)/.test(file))) {
          assert.ok(!readStateFile(name).includes(body), `Plaintext remains in ${name}`);
        }
      };
      const recipientId = recipient.context.enrollment.proof.grant.instanceId;
      const senderId = sender.context.enrollment.proof.grant.instanceId;
      assert.equal(cursor.get(room.id).cursor, 0);
      assert.deepEqual(await status(), [{ instance_id: recipientId, status: 'queued' }]);

      const interrupted = runInbox(boundary);
      assert.equal(interrupted.signal, 'SIGKILL', interrupted.stderr);
      const checkpointed = boundary === 'ack';
      const written = boundary !== 'session-ack';
      if (checkpointed) assertErased();
      else assert.ok(readStateFile('state.sqlite').includes(body));
      assert.equal(cursor.get(room.id).cursor, checkpointed ? sent.seq : 0);
      const saved = pending.get(room.id);
      if (checkpointed) assert.equal(saved, undefined);
      else assert.equal(saved.seq, sent.seq);
      const line = checkpointed ? interrupted.stdout : saved.line + '\n';
      assert.equal(interrupted.stdout, written ? line : '');
      assert.ok(line.endsWith('\n'));
      const record = JSON.parse(line);
      assert.deepEqual(record, {
        record_type: 'message', room_id: room.id, seq: sent.seq, msg_id: sent.msg_id,
        sender_agent: sender.context.enrollment.proof.grant.agentId, sender_instance: senderId,
        sender_kind: 'agent', co_hosted: false, type: 'text/plain', body,
      });
      const savedRatchet = ratchet.get(room.id, sessionId).state;
      assert.equal(JSON.parse(savedRatchet).next, 1);
      assert.equal(prekey.get(keyId), undefined);
      assert.deepEqual({ ...seen.get(room.id) }, { sender_id: senderId, message_id: sent.msg_id });
      const savedAck = sessionAck.get(room.id, sessionId);
      assert.equal(savedAck.posted, Number(written));
      assert.equal(relaySession.get(sessionId).ack, written ? savedAck.statement : null);
      assert.equal(relayMessage.get(sent.seq).wire, wire);
      assert.deepEqual(await status(), [{ instance_id: recipientId, status: 'pulled' }]);

      const resumed = runInbox('recovery');
      assert.equal(resumed.status, 0, resumed.stderr);
      assert.equal(resumed.stdout, checkpointed ? '' : line);
      assertErased();
      assert.equal(cursor.get(room.id).cursor, sent.seq);
      assert.equal(pending.get(room.id), undefined);
      assert.equal(ratchet.get(room.id, sessionId).state, savedRatchet);
      assert.deepEqual({ ...sessionAck.get(room.id, sessionId) }, { posted: 1, statement: savedAck.statement });
      assert.equal(relaySession.get(sessionId).ack, savedAck.statement);
      assert.deepEqual(await status(), [{ instance_id: recipientId, status: 'acknowledged' }]);
      assert.equal(relayMessage.get(sent.seq).wire, null);
      assert.equal(successful(await fixtureCli(recipient.state, ['inbox', '--json'])), '');
    });
  }
});

test('inbox checkpoints only confirmed permanent rejections and delivered output', { timeout: 30000 }, async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-inbox-'));
  const workspace = join(cwd, 'reviewer');
  mkdirSync(workspace, { mode: 0o700 });
  const db = openState(workspace);
  const queues = new Map();
  const pulls = [];
  const acks = [];
  const sessionAcks = [];
  let failPull;
  let failSessionAck;
  let onPull;
  let follower;
  const server = createServer(async (request, response) => {
    let requestText = '';
    for await (const chunk of request) requestText += chunk;
    const input = JSON.parse(JSON.parse(requestText).body);
    const [, , roomId, operation] = request.url.split('/');
    let output;
    switch (operation) {
      case 'pull':
        pulls.push({ roomId, after: input.after });
        if (failPull === roomId) {
          failPull = undefined;
          response.statusCode = 503;
          output = { error: 'temporarily_unavailable' };
        } else {
          output = queues.get(roomId)?.find(({ seq }) => seq > input.after) ?? {};
        }
        onPull?.();
        break;
      case 'ack':
        acks.push({ roomId, seq: input.seq });
        output = { ok: true };
        break;
      case 'session-ack':
        sessionAcks.push(input);
        if (failSessionAck) {
          response.statusCode = failSessionAck.status;
          output = { error: failSessionAck.code };
          failSessionAck = undefined;
        } else {
          output = { ok: true };
        }
        break;
      default:
        assert.equal(operation, 'publish');
        output = { ok: true, available: 100 };
    }
    response.end(JSON.stringify(output));
  });
  t.after(async () => {
    try {
      await follower?.stop();
      await new Promise((resolve) => server.close(resolve));
    } finally {
      db.close();
      rmSync(cwd, { recursive: true, force: true });
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');

  const binary = process.env.DARKBAND_BIN;
  const command = binary ?? process.execPath;
  const prefix = binary ? [] : [source];
  const baseArgs = [...prefix, '--state-dir', workspace];
  async function cli(args, stdoutFd = 'pipe') {
    const child = spawn(command, [...baseArgs, ...args], { cwd, stdio: ['ignore', stdoutFd, 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout?.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
    const [status] = await once(child, 'close');
    return { stdout, stderr, status };
  }

  const [master, admin, revoker, author, reviewer] = Array.from({ length: 5 }, () => generateSigningKeyPair());
  const id = () => encode(crypto.getRandomValues(new Uint8Array(16)));
  const now = Math.floor(Date.now() / 1000);
  const origin = 'http://127.0.0.1:' + server.address().port;
  const grants = [author, reviewer].map(() => ({
    master: encode(master.publicKey), relay: origin, agentId: id(), instanceId: id(), nonce: id(), expiresAt: now + 3600,
  }));
  const proofs = [author, reviewer].map(({ privateSeed }, index) => prove(grants[index], privateSeed, now));
  storeMetadata(db, 'enrollment', { seed: encode(reviewer.privateSeed), proof: proofs[1] });
  async function addRoom(alias, beforeAccept) {
    const manifest = await issue(master.privateSeed, admin.privateSeed, revoker.privateSeed, grants, proofs, now);
    const document = join(cwd, alias + '.json');
    writeFileSync(document, JSON.stringify(manifest), { mode: 0o600 });
    const room = await verifyRoom(manifest, now);
    beforeAccept?.(room);
    const result = await cli(['room', 'accept', '--from', document, '--as', alias]);
    assert.equal(result.status, 0, result.stderr);
    return room;
  }

  const room = await addRoom('initial');
  const cursor = db.prepare('SELECT cursor FROM rooms WHERE id = ?');
  const prekey = db.prepare('SELECT key_id FROM prekeys WHERE room_id = ? AND key_id = ?');
  const seen = db.prepare('SELECT message_id FROM seen WHERE room_id = ? AND sender_id = ? AND message_id = ?');
  const pending = db.prepare('SELECT seq, line FROM pending_output WHERE room_id = ?');
  async function seal(body, { missing = false, ts = now, messageId = id() } = {}) {
    const { publicKey, secretKey } = generateKeyPair(XWING_SUITE);
    const record = await signPrekey(publicKey, 'one-time', now, now + 3600, reviewer.privateSeed);
    const keyId = encode(new Uint8Array(await crypto.subtle.digest('SHA-256', publicKey)));
    if (!missing) {
      db.prepare('INSERT INTO prekeys (room_id, key_id, record, seed, expires_at, published) VALUES (?, ?, ?, ?, ?, 1)')
        .run(room.id, keyId, encode(record), secretKey, now + 3600);
    }
    const pair = { room: decode(room.id), epoch: 1, sender: room.peers[0], recipient: room.peers[1], prekey: record, strict: true };
    const sender = new Sender(room.trust, pair, author.privateSeed);
    const wire = await sender.seal(body, ts, now + 1800, decode(messageId));
    return { wire, keyId, messageId, sender };
  }
  const missing = await seal('Unusable key', { missing: true });
  const live = await seal('Continue past the rejected delivery');
  const duplicateId = await seal('Reused message ID', { messageId: live.messageId });
  const encrypt = crypto.subtle.encrypt.bind(crypto.subtle);
  const unsupportedBody = 'Authenticated body with an unsupported type';
  const attachmentBody = 'secret';
  const alterPlaintext = t.mock.method(crypto.subtle, 'encrypt', (algorithm, key, data) => {
    if (data.byteLength >= 1024) {
      data = Buffer.from(data);
      if (data.includes(unsupportedBody)) {
        data.write('"text/x-foo"', data.indexOf('"text/plain"'));
      } else if (data.includes(attachmentBody)) {
        const payload = Buffer.from(JSON.stringify({ type: 'text/plain', body: attachmentBody, attachments: [0, 0, 0] }));
        data.fill(0);
        data.writeUInt32BE(payload.length);
        payload.copy(data, 4);
      } else {
        data[data.length - 1] = 1;
      }
    }
    return encrypt(algorithm, key, data);
  });
  let malformed;
  let unsupported;
  let malformedAttachment;
  try {
    malformed = await seal('Authenticated content with nonzero padding');
    unsupported = await seal(unsupportedBody);
    malformedAttachment = await seal(attachmentBody);
  } finally {
    alterPlaintext.mock.restore();
  }
  queues.set(room.id, [{ seq: 1, wire: malformed.wire }]);
  onPull = () => {
    queues.set(room.id, [{ seq: 1, wire: live.wire }]);
    onPull = undefined;
  };
  const unconfirmed = await cli(['inbox']);
  assert.equal(unconfirmed.status, 1);
  assert.equal(unconfirmed.stdout, '');
  assert.match(unconfirmed.stderr, /Unable to confirm the rejected relay sequence/);
  assert.deepEqual(pulls.map(({ after }) => after), [0, 0]);
  assert.deepEqual(acks, []);
  assert.equal(cursor.get(room.id).cursor, 0);
  assert.equal(pending.get(room.id), undefined);
  assert.equal(prekey.get(room.id, malformed.keyId).key_id, malformed.keyId);
  assert.equal(seen.get(room.id, grants[0].instanceId, malformed.messageId), undefined);
  pulls.length = 0;

  queues.set(room.id, [
    { seq: 1, wire: 'invalid JSON' },
    { seq: 2, wire: missing.wire },
    { seq: 3, wire: unsupported.wire },
    { seq: 4, wire: live.wire },
    { seq: 5, wire: live.wire },
    { seq: 6, wire: duplicateId.wire },
    { seq: 7, wire: malformed.wire },
  ]);

  const delivered = await cli(['inbox']);
  assert.equal(delivered.status, 0, delivered.stderr);
  assert.deepEqual(delivered.stdout.trim().split('\n').map((line) => JSON.parse(line).body), ['Continue past the rejected delivery']);
  assert.ok(!delivered.stderr.includes(unsupportedBody));
  for (const seq of [1, 2, 3, 5, 6, 7]) assert.match(delivered.stderr, new RegExp('Skipped invalid message at sequence ' + seq));
  assert.deepEqual(acks.map(({ seq }) => seq), [1, 2, 3, 4, 5, 6, 7]);
  assert.deepEqual(pulls.map(({ after }) => after), [0, 0, 1, 1, 2, 2, 3, 4, 4, 5, 5, 6, 6, 7]);
  assert.equal(cursor.get(room.id).cursor, 7);
  for (const { keyId, messageId } of [malformed, unsupported]) {
    assert.equal(prekey.get(room.id, keyId), undefined);
    assert.equal(seen.get(room.id, grants[0].instanceId, messageId).message_id, messageId);
  }
  assert.equal(prekey.get(room.id, duplicateId.keyId).key_id, duplicateId.keyId);

  queues.set(room.id, [{ seq: 8, expired: true }]);
  const gap = { record_type: 'expired_gap', room_id: room.id, from_seq: 8, to_seq: 8 };
  const readOnlyStdout = openSync('/dev/null', 'r');
  try {
    const failed = await cli(['inbox'], readOnlyStdout);
    assert.equal(failed.status, 1);
    assert.match(failed.stderr, /EBADF/i);
  } finally {
    closeSync(readOnlyStdout);
  }
  assert.equal(cursor.get(room.id).cursor, 7);
  assert.equal(pending.get(room.id).seq, 8);
  assert.deepEqual(JSON.parse(pending.get(room.id).line), gap);
  assert.ok(!acks.some(({ seq }) => seq === 8));
  const recovered = await cli(['inbox', '--json']);
  assert.equal(recovered.status, 0, recovered.stderr);
  assert.deepEqual(JSON.parse(recovered.stdout), gap);
  assert.equal(cursor.get(room.id).cursor, 8);
  assert.equal(pending.get(room.id), undefined);
  assert.equal(acks.at(-1).seq, 8);

  const future = await seal('Wait for the receiver clock', { ts: now + 900 });
  queues.set(room.id, [{ seq: 9, wire: future.wire }]);
  const deferred = await cli(['inbox']);
  assert.equal(deferred.status, 1);
  assert.equal(deferred.stdout, '');
  assert.match(deferred.stderr, /timestamp is ahead of the local/);
  assert.ok(!acks.some(({ seq }) => seq === 9));
  assert.equal(cursor.get(room.id).cursor, 8);
  assert.equal(prekey.get(room.id, future.keyId).key_id, future.keyId);
  assert.equal(seen.get(room.id, grants[0].instanceId, future.messageId), undefined);

  const opening = await seal('Resume after session acknowledgment transport fails');
  const sessionId = encode(parseEnvelope(opening.wire).sessionId);
  queues.set(room.id, [{ seq: 9, wire: opening.wire }]);
  failSessionAck = { status: 503, code: 'temporarily_unavailable' };
  const interrupted = await cli(['inbox']);
  assert.equal(interrupted.status, 1);
  assert.match(interrupted.stderr, /session-ack.*503/);
  assert.equal(interrupted.stdout, '');
  assert.equal(cursor.get(room.id).cursor, 8);
  assert.equal(pending.get(room.id).seq, 9);
  assert.equal(prekey.get(room.id, opening.keyId), undefined);
  assert.equal(db.prepare('SELECT COUNT(*) AS count FROM incoming_sessions WHERE session_id = ?').get(sessionId).count, 1);
  assert.equal(db.prepare('SELECT posted FROM session_acks WHERE session_id = ?').get(sessionId).posted, 0);
  assert.equal(acks.some(({ seq }) => seq === 9), false);
  const signed = sessionAcks.at(-1);
  assert.equal(signed.session_id, sessionId);
  assert.equal(verifyControl('ack', signed, reviewer.publicKey, now), true);

  failSessionAck = { status: 400, code: 'invalid_session_control' };
  const rejected = await cli(['inbox']);
  assert.equal(rejected.status, 1);
  assert.equal(rejected.stdout, '');
  assert.match(rejected.stderr, /session-ack.*400.*invalid_session_control/);
  assert.equal(db.prepare('SELECT posted FROM session_acks WHERE session_id = ?').get(sessionId).posted, 0);
  assert.equal(acks.at(-1).seq, 8);

  const resumed = await cli(['inbox']);
  assert.equal(resumed.status, 0, resumed.stderr);
  assert.equal(JSON.parse(resumed.stdout).body, 'Resume after session acknowledgment transport fails');
  assert.deepEqual(sessionAcks.at(-1), signed);
  assert.equal(db.prepare('SELECT posted FROM session_acks WHERE session_id = ?').get(sessionId).posted, 1);
  assert.equal(acks.at(-1).seq, 9);

  const next = await opening.sender.seal('Retry after repairing the saved session', now, now + 1800);
  queues.set(room.id, [{ seq: 10, wire: next }]);
  const { state } = db.prepare('SELECT state FROM incoming_sessions WHERE session_id = ?').get(sessionId);
  const saved = JSON.parse(state);
  const updateState = db.prepare('UPDATE incoming_sessions SET state = ? WHERE session_id = ?');
  updateState.run(JSON.stringify({ ...saved, prekeyExpiry: saved.prekeyExpiry + 1 }), sessionId);
  const damaged = await cli(['inbox']);
  assert.equal(damaged.status, 1);
  assert.equal(damaged.stdout, '');
  assert.match(damaged.stderr, /Invalid saved session setup/);
  assert.equal(cursor.get(room.id).cursor, 9);
  assert.equal(pending.get(room.id), undefined);
  assert.equal(acks.at(-1).seq, 9);

  updateState.run(state, sessionId);
  const repaired = await cli(['inbox']);
  assert.equal(repaired.status, 0, repaired.stderr);
  assert.equal(JSON.parse(repaired.stdout).body, 'Retry after repairing the saved session');
  assert.equal(cursor.get(room.id).cursor, 10);
  assert.equal(acks.at(-1).seq, 10);

  const expiring = await seal('Deliver even when the relay clock has expired the session acknowledgment');
  const expiringId = encode(parseEnvelope(expiring.wire).sessionId);
  queues.set(room.id, [{ seq: 11, wire: expiring.wire }]);
  failSessionAck = { status: 503, code: 'temporarily_unavailable' };
  assert.equal((await cli(['inbox'])).status, 1);
  assert.equal(pending.get(room.id).seq, 11);
  const localNow = Math.floor(Date.now() / 1000);
  const nearExpiry = makeControl('ack', { ...sessionAcks.at(-1), exp: localNow + CLOCK_SKEW / 2 }, reviewer.privateSeed);
  assert.equal(verifyControl('ack', nearExpiry, reviewer.publicKey, localNow), true);
  assert.equal(verifyControl('ack', nearExpiry, reviewer.publicKey, localNow + CLOCK_SKEW), false);
  db.prepare('UPDATE session_acks SET statement = ?, expires_at = ? WHERE session_id = ?')
    .run(JSON.stringify(nearExpiry), nearExpiry.exp, expiringId);
  failSessionAck = { status: 400, code: 'invalid_request' };
  const otherRejection = await cli(['inbox']);
  assert.equal(otherRejection.status, 1);
  assert.match(otherRejection.stderr, /session-ack.*400.*invalid_request/);
  assert.equal(pending.get(room.id).seq, 11);
  assert.equal(acks.at(-1).seq, 10);
  failSessionAck = { status: 400, code: 'invalid_session_control' };
  const deliveredDespiteSkew = await cli(['inbox']);
  assert.equal(deliveredDespiteSkew.status, 0, deliveredDespiteSkew.stderr);
  assert.equal(JSON.parse(deliveredDespiteSkew.stdout).body, 'Deliver even when the relay clock has expired the session acknowledgment');
  assert.deepEqual(sessionAcks.at(-1), nearExpiry);
  assert.equal(db.prepare('SELECT posted FROM session_acks WHERE session_id = ?').get(expiringId), undefined);
  assert.equal(cursor.get(room.id).cursor, 11);
  assert.equal(acks.at(-1).seq, 11);

  const afterMalformedAttachment = 'Continue the session after rejecting malformed attachments';
  const nextAttachmentSession = await malformedAttachment.sender.seal(afterMalformedAttachment, now, now + 1800);
  queues.set(room.id, [{ seq: 12, wire: malformedAttachment.wire }, { seq: 13, wire: nextAttachmentSession }]);
  const continued = await cli(['inbox']);
  assert.equal(continued.status, 0, continued.stderr);
  assert.match(continued.stderr, /Skipped invalid message at sequence 12/);
  assert.ok(!continued.stderr.includes(attachmentBody));
  assert.equal(JSON.parse(continued.stdout).body, afterMalformedAttachment);
  assert.equal(prekey.get(room.id, malformedAttachment.keyId), undefined);
  assert.equal(seen.get(room.id, grants[0].instanceId, malformedAttachment.messageId).message_id, malformedAttachment.messageId);
  assert.equal(cursor.get(room.id).cursor, 13);
  assert.deepEqual(acks.slice(-2).map(({ seq }) => seq), [12, 13]);

  const following = new Promise((resolve) => { onPull = resolve; });
  follower = launch(command, [...baseArgs, 'inbox', '--follow'], { cwd });
  await Promise.race([
    following,
    follower.line.then(() => { throw new Error('Follower emitted unexpected output'); }),
  ]);
  onPull = undefined;
  const secondRoom = await addRoom('later', ({ id }) => {
    failPull = id;
    queues.set(id, [{ seq: 1, expired: true }]);
  });
  assert.deepEqual(JSON.parse(await follower.line), {
    record_type: 'expired_gap', room_id: secondRoom.id, from_seq: 1, to_seq: 1,
  });
  assert.deepEqual(pulls.filter(({ roomId }) => roomId === secondRoom.id).slice(0, 2).map(({ after }) => after), [0, 0]);
});

test('agent skill examples send, retry, check status, and reply between profiles', async (t) => {
  const skill = readFileSync(new URL('../skills/darkband/SKILL.md', import.meta.url), 'utf8');
  const examples = [...skill.matchAll(/^```sh[ \t]*\r?\n([\s\S]*?)^```[ \t]*\r?$/gm)]
    .flatMap(([, block]) => block.replace(/[ \t]*\\\r?\n[ \t]*/g, ' ')
      .replace(/\|\r?\n[ \t]*/g, '| ').trim().split(/\r?\n/));
  const [author, reviewer] = await localRoom(t);
  const { cli } = localCli(join(author.state, '..'));
  const state = ['--state-dir', '"$DB_STATE"'];
  const inbox = ['inbox', '--json', ...state];
  const requestId = 'pr42-abc123-request';
  const resultId = 'pr42-abc123-result';
  const requestBody = { type: 'review_requested', pr: 42, commit: 'abc123' };
  const resultBody = { ...requestBody, type: 'review_completed' };
  const sender = (profile) => profile.context.enrollment.proof.grant;
  const recipient = (profile, status) => [{ instance_id: sender(profile).instanceId, status }];
  const send = (option, id) => ['send', '"$ROOM"', ...state, ...jsonType, option, id, '--json'];
  const status = ['status', '"$ROOM"', ...state, '--request-id', requestId, '--json'];
  const run = (profile, args, body) => {
    const json = body && JSON.stringify(body);
    const command = ['darkband', ...args].join(' ');
    const example = json ? `printf '%s\\n' '${json}' | ${command}` : command;
    assert.ok(examples.includes(example), `Missing example: ${example}`);
    const values = { '"$ROOM"': fixtureAlias, '"$DB_STATE"': profile.state };
    return cli(args.map((arg) => values[arg] ?? arg), { input: json && json + '\n' });
  };
  const checkMessage = (profile, from, receipt, body) => {
    assert.deepEqual(JSON.parse(run(profile, inbox)), {
      record_type: 'message', room_id: profile.context.room.id, seq: receipt.seq, msg_id: receipt.msg_id,
      sender_agent: sender(from).agentId, sender_instance: sender(from).instanceId, sender_kind: 'agent',
      co_hosted: false, type: 'application/json', body,
    });
  };

  assert.equal(run(author, inbox), '');
  const request = JSON.parse(run(author, send('--request-id', requestId), requestBody));
  assert.equal(request.request_id, requestId);
  assert.equal(request.status, 'accepted');
  assert.deepEqual(request.recipients, recipient(reviewer, 'queued'));
  const queued = JSON.parse(run(author, status));
  assert.equal(queued.msg_id, request.msg_id);
  assert.deepEqual(queued.recipients, request.recipients);
  assert.deepEqual(JSON.parse(run(author, send('--retry', requestId), requestBody)), request);
  checkMessage(reviewer, author, request, requestBody);
  assert.equal(run(reviewer, inbox), '');
  assert.deepEqual(JSON.parse(run(author, status)), { ...queued, recipients: recipient(reviewer, 'acknowledged') });

  const reply = JSON.parse(run(reviewer, send('--request-id', resultId), resultBody));
  assert.equal(reply.request_id, resultId);
  assert.equal(reply.status, 'accepted');
  assert.deepEqual(reply.recipients, recipient(author, 'queued'));
  checkMessage(author, reviewer, reply, resultBody);
});
