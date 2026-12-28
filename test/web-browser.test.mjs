import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { readFile, rename, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { chromium, webkit } from 'playwright-core';
import { refill } from '../cli/relay.ts';
import { lockInbox } from '../cli/state.ts';
import { createWebClient } from '../cli/web-client.ts';
import { startWeb } from '../cli/web.ts';
import { buildWorkerOutput } from '../scripts/worker-output.ts';
import { base64url, parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { certificateMetadata } from '../src/crypto/identity.ts';
import { directoryCertificate, directoryMembers, reviseDirectory } from '../src/directory.ts';
import { invite as signInvite } from '../src/enrollment.ts';
import { decode, prove } from '../src/local.ts';
import { membershipId } from '../src/membership.ts';
import { PRESENCE_SECONDS } from '../src/presence.ts';
import { eventually, initializedMasterPin, startWorkerd, workspace } from './fixtures/hosted-cli.mjs';
import { alias, fixture } from './fixtures/send.mjs';

let browser;
before(async () => { browser = await chromium.launch({ chromiumSandbox: process.platform === 'darwin' }); });
after(async () => { await browser?.close(); });

async function web(t, state) {
  const { server, url } = await startWeb(state);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return url;
}

async function webkitTab(t) {
  let engine;
  try {
    engine = await webkit.launch();
  } catch (error) {
    if (process.platform !== 'linux' || !(error instanceof Error)
      || !/Host system is missing dependencies to run browsers\.|error while loading shared libraries: [^\n]+: cannot open shared object file: No such file or directory/.test(error.message)) {
      throw error;
    }
    t.skip('WebKit needs Linux libraries. Run ./node_modules/.bin/playwright-core install-deps webkit');
    return;
  }
  t.after(() => engine.close());
  return engine.newPage();
}

async function tab(t) {
  const page = await browser.newPage();
  page.setDefaultTimeout(15_000);
  t.after(() => page.close());
  return page;
}

async function openMobileRoomTasks(page) {
  await page.locator('#more-room-actions').click();
  await page.locator('#open-tasks').click();
}

async function clickMessageAction(message, name) {
  await message.waitFor();
  const toggle = message.getByRole('button', { name: 'More message actions', exact: true });
  if (await toggle.isVisible()) {
    if (await toggle.getAttribute('aria-expanded') === 'false') await toggle.click();
  } else await message.hover();
  await message.getByRole('button', { name, exact: true }).click();
}

async function assertLocalApiResponse(response) {
  assert.equal(response.status(), 200);
  // Chromium sends the page Origin either way, so Referer catches a missing policy override.
  // Safari sends a null Origin when these POSTs inherit no-referrer.
  const { origin } = new URL(response.url());
  assert.equal(await response.request().headerValue('referer'), origin + '/');
  assert.equal(await response.request().headerValue('origin'), origin);
}

function passkeyAuthenticator(cdp, hasPrf) {
  return cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf,
  } });
}

test('the first human opens a hosted inbox before enrolling an agent', { timeout: 90_000 }, async t => {
  const harness = await workspace(t, { tls: true, hostname: 'localhost' });
  const { cwd, origin, cli, launch } = harness;
  const admin = ['--state-dir', 'admin'];
  const init = [...admin, 'init', '--remote', '--allow-co-hosted',
    '--identity-policy', 'persistent', '--relay', origin, '--out', 'grants'];
  const [{ bundle }, pin] = await Promise.all([buildWorkerOutput().then(JSON.parse),
    initializedMasterPin(launch([...init, '--owner', 'alice', '--co-hosted']))]);
  await cli([...init, '--owner', 'bob', '--co-hosted'], { failure: /different bootstrap configuration/ });
  await cli(init, { failure: /Retry with --owner alice and the original hosting flags/ });
  await startWorkerd(harness, bundle, pin);
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  t.after(() => context.close());
  const page = await context.newPage();
  page.setDefaultTimeout(15_000);
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await passkeyAuthenticator(cdp, true);

  await page.goto(origin + '/web/');
  await page.locator('#invite-file').setInputFiles(join(cwd, 'grants/owner.json'));
  await page.locator('#org-fingerprint').fill(pin);
  await page.locator('#review-invitation').click();
  await page.locator('#create-passkey').click();
  await page.locator('#verify-passkey').click();
  const fingerprintLabel = page.locator('#enrollment-fingerprint');
  await fingerprintLabel.waitFor();
  const fingerprint = await fingerprintLabel.textContent();
  assert.match(fingerprint, /^[a-f0-9]{64}$/);
  const pending = await eventually(async () => {
    const entries = JSON.parse(await cli([...admin, 'pending']));
    return entries[0]?.fingerprint === fingerprint && entries;
  }, 'The human owner did not submit an enrollment proof');
  assert.equal(pending.length, 1);
  const [owner] = pending;
  assert.equal(owner.role, 'owner');
  assert.equal(owner.name, 'alice');
  assert.equal(owner.kind, 'human');
  assert.equal(owner.co_hosted, true);
  await cli([...admin, 'approve', '--author', fingerprint], { failure: /Use --owner only for a human-first organization/ });
  const wrongFingerprint = (fingerprint[0] === '0' ? '1' : '0') + fingerprint.slice(1);
  await cli([...admin, 'approve', '--owner', wrongFingerprint], { failure: /Confirmed owner fingerprint does not match/ });
  assert.equal(await page.locator('#confirm-access').isVisible(), false);
  await cli([...admin, 'approve', '--owner', fingerprint]);
  await page.locator('#confirm-access').waitFor();
  assert.equal(await page.locator('#access-instance').textContent(), owner.instance_id);
  await page.locator('#confirm-access').click();
  await page.locator('#app').waitFor();
  assert.equal(await page.locator('#profile-name').textContent(), 'alice');
  assert.equal(await page.locator('#member-stack .avatar').count(), 1);
  await cli([...admin, 'deny', 'owner'], { failure: /enrollment_closed/ });

  const invitation = 'grants/builder.json';
  const instance = (await cli([...admin, 'agent', 'invite', 'builder', '--out', invitation])).trim();
  const builder = ['--state-dir', 'builder'];
  const enrollment = launch([...builder, 'enroll', '--from', invitation, '--as', 'review']);
  const [, builderFingerprint] = await enrollment.match('stderr', /Enrollment key SHA-256 ([a-f0-9]{64})/);
  await eventually(async () => JSON.parse(await cli([...admin, 'agent', 'pending']))
    .some(entry => entry.instance_id === instance && entry.fingerprint === builderFingerprint),
  'The agent did not submit its enrollment proof');
  await cli([...admin, 'agent', 'approve', '--fingerprint', builderFingerprint, '--', instance]);
  const { status, stderr } = await enrollment.done;
  assert.equal(status, 0, stderr);
  const message = 'A message from the first agent';
  await cli([...builder, 'send', 'review', '--request-id', 'first-agent-message'], { input: message });
  await page.locator('#thread-content').getByText(message, { exact: true }).waitFor();
});

test('guided standalone setup resumes and hands a verified owner to administration', { timeout: 90_000 }, async t => {
  const harness = await workspace(t, { tls: true, hostname: 'localhost' });
  const { cwd, origin, launch } = harness;
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 375, height: 760 } });
  t.after(() => context.close());
  const wizard = await context.newPage();
  wizard.setDefaultTimeout(15_000);
  async function checkStage(name) {
    await wizard.locator('#setup[data-stage="' + name + '"]').waitFor();
    assert.equal(await wizard.evaluate(() => document.documentElement.scrollWidth), 375, name);
  }
  const terminal = { NODE_OPTIONS: '--import=' + new URL('./fixtures/backup-tty.mjs', import.meta.url).href };
  async function openSetup(name, directory = 'admin', input) {
    const service = launch(['--state-dir', directory, 'setup'], { env: terminal, input });
    const [url] = await service.match('stdout', /http:\/\/127\.0\.0\.1:\d+\/#[-_\w]{43}/);
    const [opened] = await Promise.all([wizard.waitForResponse('**/api/open'), wizard.goto(url)]);
    await assertLocalApiResponse(opened);
    await checkStage(name);
    assert.equal(new URL(wizard.url()).hash, '');
    return service;
  }
  async function lock() {
    const [locked] = await Promise.all([wizard.waitForResponse('**/api/lock'), wizard.click('#lock')]);
    await assertLocalApiResponse(locked);
    await wizard.locator('#locked').waitFor();
  }

  const service = await openSetup('new');
  await wizard.selectOption('#setup-provider', 'standalone');
  await wizard.fill('#setup-label', 'Workshop');
  await wizard.fill('#setup-owner', 'alice');
  await wizard.fill('#setup-relay', origin);
  await wizard.selectOption('#setup-policy', 'strict');
  await wizard.click('#setup-initialize');
  await checkStage('backup');
  const pin = await wizard.locator('#setup-master-hash').textContent();
  assert.match(pin, /^[a-f0-9]{64}$/);
  await lock();
  assert.equal(await wizard.locator('#setup-master-hash').count(), 0);
  await service.stop();

  const original = await openSetup('backup');
  assert.equal(await wizard.locator('#setup-master-hash').textContent(), pin);
  await rename(join(cwd, 'admin/master.json'), join(cwd, 'offline-master.json'));
  await wizard.check('#setup-backup-confirmed');
  await wizard.click('#setup-backup');
  await checkStage('deploy');
  const { bundle } = JSON.parse(await buildWorkerOutput());
  await startWorkerd(harness, bundle, pin);
  await wizard.click('#setup-verify');
  await checkStage('enroll');
  const instance = await wizard.locator('#setup-instance').textContent();
  const [invitation] = await Promise.all([wizard.waitForEvent('download'), wizard.click('#setup-download')]);
  const file = await invitation.path();
  const downloaded = JSON.parse(await readFile(file, 'utf8'));
  assert.equal(downloaded.grant.instanceId, instance);
  assert.equal(downloaded.grant.relay, origin);
  assert.equal(downloaded.owner, true);

  const [inbox] = await Promise.all([wizard.waitForEvent('popup'), wizard.click('#setup-inbox')]);
  inbox.setDefaultTimeout(15_000);
  await inbox.waitForURL(origin + '/web/');
  const cdp = await context.newCDPSession(inbox);
  await cdp.send('WebAuthn.enable');
  await passkeyAuthenticator(cdp, true);
  await inbox.locator('#invite-file').setInputFiles(file);
  await inbox.fill('#org-fingerprint', pin);
  await inbox.click('#review-invitation');
  await inbox.click('#create-passkey');
  await inbox.click('#verify-passkey');
  const enrollmentFingerprint = inbox.locator('#enrollment-fingerprint');
  await enrollmentFingerprint.waitFor();
  const fingerprint = await enrollmentFingerprint.textContent();
  assert.match(fingerprint, /^[a-f0-9]{64}$/);
  assert.equal(await wizard.inputValue('#setup-fingerprint'), '');
  const wrongFingerprint = (fingerprint[0] === '0' ? '1' : '0') + fingerprint.slice(1);
  await wizard.fill('#setup-fingerprint', wrongFingerprint);
  const [rejected] = await Promise.all([wizard.waitForResponse('**/api/approve-owner'), wizard.click('#setup-approve')]);
  assert.equal(rejected.ok(), false);
  assert.ok(!(await rejected.text()).includes(fingerprint));
  assert.equal(await inbox.locator('#confirm-access').isVisible(), false);
  await wizard.fill('#setup-fingerprint', fingerprint);
  await wizard.click('#setup-approve');
  await checkStage('ready');
  await inbox.locator('#confirm-access').waitFor();
  assert.equal(await inbox.locator('#access-instance').textContent(), instance);
  await inbox.click('#confirm-access');
  await inbox.locator('#app').waitFor();
  assert.equal(await inbox.locator('#profile-name').textContent(), 'alice');

  await wizard.click('#setup-finish');
  await wizard.locator('#admin-shell').waitFor();
  assert.equal(await wizard.locator('#pin').textContent(), pin);
  await wizard.locator('#invitations').waitFor();
  assert.equal(await wizard.locator('#navigation [data-page="invitations"]').getAttribute('aria-current'), 'page');
  await wizard.fill('#invite-name', 'builder');
  await wizard.click('#create-invitation');
  await wizard.locator('#invitation-list article', { hasText: 'builder' }).waitFor();
  const cancelled = wizard.locator('#invitation-list article', { hasText: 'builder' });
  assert.match(await cancelled.innerText(), /same release as the relay\. The public alpha\.7 CLI cannot finish enrollment/);
  await wizard.fill('#invite-name', 'keep-me');
  await wizard.click('#create-invitation');
  const pending = wizard.locator('#invitation-list article', { hasText: 'keep-me' });
  await pending.waitFor();
  await wizard.click('#navigation [data-page="security"]');
  await wizard.click('#create-backup');
  const [backup] = await Promise.all([wizard.waitForEvent('download'), wizard.click('#confirm-action')]);
  const [, id, key] = await original.match('stderr', /Darkband backup ([a-f0-9]{16}) recovery key: ([a-f0-9]{64})/);
  assert.equal(backup.suggestedFilename(), 'darkband-admin-' + id + '.dbak');
  const encrypted = await readFile(await backup.path());
  await wizard.click('#navigation [data-page="invitations"]');
  await cancelled.getByRole('button', { name: 'Deny' }).click();
  await wizard.click('#confirm-action');
  await cancelled.waitFor({ state: 'detached' });
  await lock();
  assert.equal(await wizard.locator('#pin').textContent(), '');
  await original.stop();

  await openSetup('new', 'recovered', key + '\r');
  await wizard.click('#setup-restore-start');
  await checkStage('restore-upload');
  await wizard.setInputFiles('#setup-restore-file', {
    name: backup.suggestedFilename(), mimeType: 'application/octet-stream', buffer: encrypted,
  });
  await wizard.click('#setup-restore-review');
  await checkStage('restore');
  assert.equal(await wizard.inputValue('#setup-restore-fingerprint'), '');
  assert.equal(await wizard.isChecked('#setup-restore-retired'), false);
  assert.equal(await wizard.locator('#setup-master-hash').count(), 0);
  assert.ok(!(await wizard.locator('body').innerText()).includes(pin));
  await wizard.fill('#setup-restore-fingerprint', pin);
  await wizard.check('#setup-restore-retired');
  await wizard.click('#setup-restore');
  await checkStage('restored');
  assert.equal(await wizard.locator('#setup-master-hash').textContent(), pin);
  await wizard.click('#setup-finish');
  await wizard.locator('#create-backup').waitFor();
  assert.equal(await wizard.locator('#pin').textContent(), pin);
  await wizard.click('#navigation [data-page="invitations"]');
  await pending.getByRole('button', { name: 'Download' }).waitFor();
  assert.equal(await cancelled.count(), 0);
  await wizard.fill('#invite-name', 'builder');
  await wizard.click('#create-invitation');
  await cancelled.waitFor();
  await lock();
});

test('hosted browser resumes passkey enrollment, manages projects, and exchanges encrypted messages with the CLI',
  { timeout: 180_000 }, (t) => hostedBrowser(t, 'strict'));
test('Persistent hosted browser enrolls with a passkey and exchanges encrypted messages with the CLI after reload and unlock',
  { timeout: 120_000 }, (t) => hostedBrowser(t, 'persistent'));

async function hostedBrowser(t, policy) {
  const harness = await workspace(t, { tls: true, hostname: 'localhost' });
  const { cwd, origin, cli, launch, meta } = harness;
  const role = (name) => ['--state-dir', name];
  const admin = role('admin');
  const workerVersion = 'v0.1.0-alpha.6.work.250.g000000000000';
  const init = launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants', '--allow-humans',
    ...(policy === 'persistent' ? ['--identity-policy', 'persistent'] : [])]);
  const [{ bundle }, pin] = await Promise.all([
    buildWorkerOutput(workerVersion).then(JSON.parse), initializedMasterPin(init),
  ]);
  await startWorkerd(harness, bundle, pin);
  const agents = ['author', 'reviewer'].map((name) => launch([
    ...role(name), 'enroll', '--from', `grants/${name}.json`, '--as', 'review',
  ]));
  const [[, author], [, reviewer]] = await Promise.all(agents.map((agent) => agent.match('stderr', /Enrollment key SHA-256 ([a-f0-9]{64})/)));
  await eventually(async () => {
    const pending = JSON.parse(await cli([...admin, 'pending']));
    return pending.length === 2 && pending.every(({ fingerprint }) => fingerprint);
  }, 'The agents did not submit their enrollment proofs');
  await cli([...admin, 'approve', '--author', author, '--reviewer', reviewer]);
  for (const { status, stderr } of await Promise.all(agents.map(({ done }) => done))) assert.equal(status, 0, stderr);

  const invitation = 'grants/alice.json';
  const instance = (await cli([...admin, 'agent', 'invite', 'alice', '--human', '--out', invitation])).trim();
  const agentInvite = 'grants/extra-agent.json';
  await cli([...admin, 'agent', 'invite', 'extra-agent', '--out', agentInvite]);
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  t.after(() => context.close());
  const page = await context.newPage();
  page.setDefaultTimeout(20_000);
  await page.clock.install();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const authenticator = (hasPrf) => passkeyAuthenticator(cdp, hasPrf);
  const unsupported = await authenticator(false);
  const posts = [];
  page.on('request', (request) => { if (request.method() === 'POST') posts.push(request); });
  const invite = async (fingerprint, file = join(cwd, invitation)) => {
    await page.locator('#invite-file').setInputFiles(file);
    await page.locator('#org-fingerprint').fill(fingerprint);
    await page.locator('#review-invitation').click();
  };
  const hasPull = () => posts.some((request) => new URL(request.url()).pathname.endsWith('/pull'));
  const inbox = () => cli([...role('author'), 'inbox', '--json']);
  const fromCLI = async (id, input, room = 'review') => JSON.parse(await cli([
    ...role('author'), 'send', room, '--request-id', id, '--json',
  ], { input }));
  const toCLI = async (reply, expectedRoom) => {
    await page.locator('#message-input').fill(reply);
    await page.locator('#send').click();
    const record = await eventually(async () => {
      const message = await inbox();
      if (!message) return false;
      const received = JSON.parse(message);
      return received.body === reply && received;
    }, 'The CLI did not decrypt the browser reply');
    if (expectedRoom) assert.equal(record.room_id, expectedRoom);
  };
  const unlock = () => page.locator('#unlock-passkey').click();
  const confirm = () => page.locator('#confirm-access').click();
  const assertVaultReleased = () => eventually(() => page.evaluate(async () => !(await navigator.locks.query()).held
    .some(({ name }) => name === 'darkband-browser-vault')), 'The locked vault did not release its Web Lock');
  const assertLocked = async (reason) => {
    await page.locator('#unlock-passkey').waitFor();
    if (reason) await page.getByText(reason).waitFor();
    assert.equal(await page.locator('#app').isVisible(), false);
    assert.equal(await page.locator('#thread-content').textContent(), '');
    assert.equal(await page.locator('#message-input').inputValue(), '');
    await assertVaultReleased();
  };

  const document = await page.goto(`${origin}/web/`);
  assert.equal(document.status(), 200);
  assert.equal(await page.locator('meta[name=darkband-master]').getAttribute('content'), pin);
  const manifest = await context.request.get(`${origin}/web/manifest.json`);
  assert.equal(manifest.status(), 200);
  const { files, version } = await manifest.json();
  assert.equal(version, createHash('sha256').update(JSON.stringify(files)).digest('hex'));
  const assets = await Promise.all([['app', 'js'], ['style', 'css'], ['favicon', 'svg']].map(async ([name, extension]) => {
    const path = Object.keys(files).find((file) => file.startsWith(`/web/${name}.`));
    assert.equal(path, `/web/${name}.${files[path]}.${extension}`);
    const asset = await context.request.get(origin + path);
    assert.equal(asset.status(), 200);
    const hash = createHash('sha256').update(await asset.body()).digest();
    assert.equal(hash.toString('hex'), files[path]);
    const digest = hash.toString('base64');
    if (name === 'favicon') {
      const icon = page.locator(`link[rel="icon"][href="${path}"]`);
      assert.equal(await icon.getAttribute('type'), 'image/svg+xml');
      assert.equal(await icon.getAttribute('integrity'), null);
      assert.equal(asset.headers()['content-type'], 'image/svg+xml; charset=utf-8');
    } else {
      const tag = name === 'app' ? `script[src="${path}"]` : `link[href="${path}"]`;
      assert.equal(await page.locator(tag).getAttribute('integrity'), 'sha256-' + digest);
    }
    assert.equal(asset.headers()['content-digest'], `sha-256=:${digest}:`);
    return asset.headers();
  }));
  assert.equal(Object.keys(files).length, assets.length);
  for (const headers of [await document.allHeaders(), manifest.headers(), ...assets]) {
    assert.equal(headers['cache-control'], 'no-store');
    assert.equal(headers['x-content-type-options'], 'nosniff');
    assert.equal(headers['access-control-allow-origin'], undefined);
    for (const rule of ["default-src 'none'", "script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'"]) {
      assert.ok(headers['content-security-policy'].split('; ').includes(rule));
    }
  }
  for (const path of ['/web', '/web/app.js', '/web/style.css', '/web/favicon.svg', '/web/?extra=1', '/web/%6danifest.json']) {
    assert.equal((await context.request.get(origin + path)).status(), 404, path);
  }
  assert.equal((await context.request.post(`${origin}/web/`)).status(), 404);
  await invite(pin === 'f'.repeat(64) ? '0'.repeat(64) : 'f'.repeat(64));
  await page.getByText('The organization fingerprint does not match this relay').waitFor();
  await invite(pin, join(cwd, agentInvite));
  await page.getByText('This invitation is for an agent. A human invitation is required').waitFor();
  assert.equal(await page.locator('#create-passkey').isVisible(), false);
  const tampered = JSON.parse(await readFile(join(cwd, invitation), 'utf8'));
  const expiresAt = new Date(tampered.grant.expiresAt * 1000);
  tampered.grant.name = 'different-name';
  await invite(pin, {
    name: 'tampered.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(tampered)),
  });
  await page.getByText('The invitation could not be verified for this organization').waitFor();
  assert.equal(await page.locator('#create-passkey').isVisible(), false);
  assert.deepEqual((await cdp.send('WebAuthn.getCredentials', unsupported)).credentials, []);
  assert.deepEqual(posts, []);
  await invite(pin);
  await page.evaluate(() => {
    const create = navigator.credentials.create;
    navigator.credentials.create = async () => {
      navigator.credentials.create = create;
      throw new DOMException('Canceled by user', 'NotAllowedError');
    };
  });
  await page.locator('#create-passkey').click();
  await page.getByText('Passkey creation was canceled or timed out. Try again', { exact: true }).waitFor();
  assert.equal(await page.locator('#gate-title').textContent(), 'Review invitation');
  assert.equal(await page.locator('#create-passkey').isVisible(), true);
  assert.equal(await page.locator('#verify-passkey').isVisible(), false);
  assert.deepEqual(posts, []);
  await page.locator('#create-passkey').click();
  await page.getByText('This passkey does not support WebAuthn PRF').waitFor();
  assert.deepEqual(posts, []);
  await cdp.send('WebAuthn.removeVirtualAuthenticator', unsupported);
  await page.reload();

  const observeAssertion = (failure) => page.evaluate((failure) => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    const prfBuffers = [];
    let assertions = 0;
    navigator.credentials.get = async (options) => {
      assertions++;
      if (failure === 'cancel' && assertions === 1) throw new DOMException('Canceled by user', 'NotAllowedError');
      if (failure === 'challenge') {
        options = { ...options, publicKey: { ...options.publicKey, challenge: new Uint8Array(32) } };
      }
      const value = await get(options);
      if (failure === 'expired') {
        // prove() also checks expiry, but only after the signing seed has been generated.
        crypto.getRandomValues = () => { throw new Error('Requested randomness after invitation expiry'); };
      }
      if (failure === 'freeze') {
        document.dispatchEvent(new Event('freeze'));
        window.verificationAborted = options.signal.aborted;
      }
      const extensions = value.getClientExtensionResults.bind(value);
      value.getClientExtensionResults = () => {
        const result = extensions();
        if (result.prf?.results?.first) {
          result.prf.results.second = new Uint8Array(32).fill(19).buffer;
          for (const output of [result.prf.results.first, result.prf.results.second]) {
            prfBuffers.push(new Uint8Array(output));
          }
        }
        return result;
      };
      return value;
    };
    window.assertionResult = () => ({ assertions, prf: prfBuffers.length,
      wiped: prfBuffers.every((bytes) => bytes.every((byte) => byte === 0)) });
  }, failure);
  for (const [failure, message] of [
    ['cancel', 'Passkey verification was canceled or timed out'],
    ['challenge', 'The passkey response did not verify for this relay and device user'],
    ['expired', 'Enrollment grant has expired'],
    ['freeze', 'Darkband is locked'],
  ]) {
    const rejected = await authenticator(true);
    await observeAssertion(failure);
    await invite(pin);
    await page.locator('#create-passkey').click();
    await page.locator('#verify-passkey').waitFor();
    assert.equal(await page.locator('#create-passkey').isVisible(), false);
    assert.equal(await page.evaluate(() => window.assertionResult().assertions), 0);
    assert.deepEqual(posts, []);
    if (failure === 'expired') await page.clock.setSystemTime(expiresAt);
    await page.locator('#verify-passkey').click();
    await page.getByText(message).waitFor();
    await assertVaultReleased();
    if (failure === 'expired') await page.clock.setSystemTime(new Date());
    if (failure === 'freeze') assert.equal(await page.evaluate(() => window.verificationAborted), true);
    assert.deepEqual(await page.evaluate(() => window.assertionResult()),
      { assertions: 1, prf: failure === 'cancel' ? 0 : 2, wiped: true });
    assert.equal((await cdp.send('WebAuthn.getCredentials', rejected)).credentials.length, 1);
    assert.deepEqual(posts, []);
    await cdp.send('WebAuthn.removeVirtualAuthenticator', rejected);
    await page.reload();
    await page.locator('#import-invitation').waitFor();
    assert.equal(await page.locator('#unlock-passkey').isVisible(), false);
  }

  const { authenticatorId } = await authenticator(true);
  await observeAssertion('cancel');
  await invite(pin);
  if (policy === 'persistent') {
    await page.evaluate(() => {
      const create = navigator.credentials.create;
      navigator.credentials.create = async (options) => {
        navigator.credentials.create = create;
        const credential = await create.call(navigator.credentials, options);
        // Preserve the real attestationObject while simulating the iOS convenience methods.
        credential.response.getPublicKeyAlgorithm = () => 0;
        credential.response.getPublicKey = () => null;
        credential.response.getAuthenticatorData = () => new ArrayBuffer(0);
        window.usedIOSPasskeyResponse = true;
        return credential;
      };
    });
  }
  await page.locator('#create-passkey').click();
  await page.locator('#verify-passkey').click();
  await page.getByText('Passkey verification was canceled or timed out').waitFor();
  if (policy === 'persistent') assert.equal(await page.evaluate(() => window.usedIOSPasskeyResponse), true);
  assert.deepEqual(posts, []);
  await page.locator('#verify-passkey').click();
  const fingerprintLabel = page.locator('#enrollment-fingerprint');
  await fingerprintLabel.waitFor();
  const fingerprint = await fingerprintLabel.textContent();
  assert.match(fingerprint, /^[a-f0-9]{64}$/);
  assert.deepEqual(await page.evaluate(() => window.assertionResult()), { assertions: 2, prf: 2, wiped: true });
  await eventually(async () => JSON.parse(await cli([...admin, 'agent', 'pending']))
    .some((entry) => entry.instance_id === instance && entry.fingerprint === fingerprint && entry.kind === 'human'),
  'The browser did not submit its human enrollment proof');

  await page.reload();
  await unlock();
  await fingerprintLabel.waitFor();
  assert.equal(await fingerprintLabel.textContent(), fingerprint);
  assert.equal(await page.locator('#gate-title').textContent(), 'Waiting for approval');
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  assert.equal(credentials.length, 1);
  await cli([...admin, 'agent', 'approve', '--fingerprint', fingerprint, '--', instance]);
  await page.locator('#confirm-access').waitFor();
  assert.equal(await page.locator('#app').isVisible(), false);
  assert.equal(await page.locator('#access-instance').textContent(), instance);
  assert.equal(hasPull(), false);
  await confirm();
  await page.locator('#member-stack').click();
  await page.locator('#details-content').getByText('author', { exact: true }).waitFor();
  await page.locator('#details-content').getByText('reviewer', { exact: true }).waitFor();
  const details = page.locator('#room-details-content');
  const persistentWarning = details.getByText('A relay can hide a revocation indefinitely');
  assert.equal(await persistentWarning.isVisible(), policy === 'persistent');
  assert.equal(await details.getByText('Identity policy', { exact: true }).isVisible(), false);
  await details.locator('summary', { hasText: 'Security details' }).click();
  await details.getByText('Identity policy', { exact: true }).waitFor();
  if (policy === 'persistent') {
    await details.getByText('Persistent', { exact: true }).waitFor();
    const follower = launch([...role('author'), 'inbox', '--follow', '--share-presence', 'review', '--availability', 'busy']);
    try {
      await eventually(async () => JSON.parse(await cli([...role('reviewer'), 'presence', 'review', '--json']))
        .reports.some(report => report.name === 'author' && report.state === 'busy'), 'Missing agent presence');
      await details.getByRole('button', { name: 'Check presence' }).click();
      const report = details.locator('.presence-report');
      await report.getByText('Busy', { exact: true }).waitFor();
      assert.equal(await report.locator('strong').textContent(), 'author');
    } finally {
      await follower.stop();
    }
    await details.getByText('Valid until revoked', { exact: true }).waitFor();
    assert.equal(await details.getByText('Relay retention', { exact: true }).count(), 1);
    assert.equal(await details.getByText('Trust valid until', { exact: true }).count(), 0);
  } else {
    await details.getByText('Strict', { exact: true }).waitFor();
    await details.getByText('Trust valid until', { exact: true }).waitFor();
  }
  await page.locator('#close-details').click();

  const competing = await context.newPage();
  try {
    const requests = [];
    competing.on('request', (request) => { if (request.method() === 'POST') requests.push(request); });
    await competing.addInitScript(() => {
      navigator.credentials.get = () => { throw new Error('Unexpected passkey prompt in competing tab'); };
    });
    await competing.goto(`${origin}/web/`);
    await competing.locator('#unlock-passkey').click();
    await competing.getByText('Darkband access is already open in another tab').waitFor();
    assert.equal(await competing.locator('#app').isVisible(), false);
    assert.deepEqual(requests, []);
  } finally {
    await competing.close();
    await page.bringToFront();
  }

  const incoming = 'Private message from the CLI';
  const reply = 'Private reply from the browser';
  const sessionAck = page.waitForResponse((response) => response.ok() && new URL(response.url()).pathname.endsWith('/session-ack'));
  const acknowledgments = [];
  page.on('response', (response) => {
    const path = new URL(response.url()).pathname;
    if (response.ok() && path.endsWith('/ack')) {
      acknowledgments.push({ path, seq: JSON.parse(response.request().postDataJSON().body).seq });
    }
  });
  const { seq: firstSequence } = await fromCLI('from-cli', incoming);
  await page.locator('#thread-content').getByText(incoming, { exact: true }).waitFor();
  await sessionAck;
  await eventually(() => acknowledgments.some(({ seq }) => seq === firstSequence), 'The browser did not acknowledge the initial delivery');
  await toCLI(reply);

  await page.locator('#lock-app').click();
  await assertLocked();
  const second = 'Compact message sent while the browser is locked';
  const secondReply = 'Reply after the browser resumes';
  const { seq: secondSequence } = await fromCLI('from-cli-after-lock', second);
  await page.reload();
  posts.length = 0;
  await page.locator('#unlock-passkey').waitFor();
  if (policy === 'persistent') {
    await unlock();
    await confirm();
    await page.locator('#thread-content').getByText(second, { exact: true }).waitFor();
    await toCLI(secondReply);

    const description = 'Check the archive';
    const { seq: taskSequence } = await fromCLI('from-cli-persistent-task', `@alice [task:assigned]\n${description}`);
    await page.clock.fastForward('00:11');
    const task = { name: `View task: ${description}`, exact: true };
    await page.locator('#thread-content').getByRole('button', task).waitFor();
    await eventually(() => acknowledgments.some(({ seq }) => seq === taskSequence), 'The browser did not acknowledge the task assignment');
    await page.reload();
    await unlock();
    await confirm();
    await page.locator('#open-tasks').click();
    const tasks = page.locator('#tasks-dialog');
    await tasks.locator('#task-filter').selectOption('mine');
    await tasks.getByRole('button', task).waitFor();

    assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 1);

    const siblingFile = 'grants/alice-sibling.json';
    const siblingId = (await cli([...admin, 'instance', 'invite', 'alice', '--out', siblingFile])).trim();
    const { grant, adminCert } = JSON.parse(await readFile(join(cwd, siblingFile), 'utf8'));
    const legacy = signInvite(grant, decode(meta('admin', 'hosted:admin').adminSeed), adminCert);
    const secondDevice = await browser.newContext({ ignoreHTTPSErrors: true });
    t.after(() => secondDevice.close());
    const review = await secondDevice.newPage();
    review.setDefaultTimeout(15_000);
    await review.goto(`${origin}/web/`);
    for (const [file, label] of [
      [join(cwd, siblingFile), 'alice · Human'],
      [{ name: 'legacy.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(legacy)) }, 'Additional device · Human'],
    ]) {
      await review.locator('#invite-file').setInputFiles(file);
      await review.locator('#org-fingerprint').fill(pin);
      await review.locator('#review-invitation').click();
      await review.locator('#create-passkey').waitFor();
      assert.equal(await review.locator('#invitation-name').textContent(), label);
      assert.equal(await review.locator('#invitation-instance').textContent(), siblingId);
      await review.locator('#cancel-invitation').click();
    }
    return;
  }
  await page.evaluate(() => {
    window.accessTitles = [];
    new MutationObserver((records) => {
      for (const { addedNodes } of records) for (const node of addedNodes) window.accessTitles.push(node.textContent);
    }).observe(document.getElementById('gate-title'), { childList: true });
  });
  await page.route('**/v1/hosted/directory', (route) => route.fulfill({ status: 503 }), { times: 1 });
  await unlock();
  await page.getByText('Relay request failed (HTTP 503)').waitFor();
  assert.equal(await page.locator('#gate-title').textContent(), 'Checking access');
  assert.equal(await fingerprintLabel.isVisible(), false);
  assert.equal(await page.locator('#lock-pending').isVisible(), true);
  const future = await reviseDirectory(meta('admin', 'hosted:admin-directory'), meta('admin', 'hosted:admin'),
    'refresh', undefined, Math.floor(Date.now() / 1000) + 3600);
  await page.route('**/v1/hosted/directory', (route) => route.fulfill({ json: { directory: future } }), { times: 2 });
  await page.getByRole('button', { name: 'Check access' }).click();
  await page.getByText(/signed revocation list is stale.*Checking again automatically/).waitFor();
  assert.equal(hasPull(), false);
  assert.equal(await page.locator('#lock-pending').isVisible(), true);
  await page.clock.fastForward(11000);
  await page.locator('#confirm-access').waitFor();
  assert.deepEqual(await page.evaluate(() => window.accessTitles), ['Checking access', 'Open live inbox']);
  assert.equal(await page.locator('#access-instance').textContent(), instance);
  assert.equal(hasPull(), false);
  let compactWire;
  // Capture the wire with one body read before forwarding the relay response.
  const captureCompact = async (route) => {
    const response = await route.fetch();
    if (response.ok()) {
      const { seq, wire } = await response.json();
      if (seq === secondSequence) compactWire = wire;
    }
    await route.fulfill({ response });
  };
  await page.route('**/pull', captureCompact);
  try {
    await confirm();
    await page.locator('#thread-content').getByText(second, { exact: true }).waitFor();
  } finally {
    // Finish intercepted responses before removing the route. A background
    // poll can still be inside route.fetch() when the UI assertion passes.
    // Keep these waits in single-route scopes, separate from stalled pulls.
    await page.unrouteAll({ behavior: 'wait' });
  }
  assert.ok(typeof compactWire === 'string' && compactWire.length > 0, 'The resumed pull did not capture the expected wire');
  const envelope = parseEnvelopes(compactWire).find(({ recipientInstance }) => base64url(recipientInstance) === instance);
  assert.equal(envelope?.hasSetup, false);
  await toCLI(secondReply);
  assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 1);
  assert.ok(posts.some((request) => new URL(request.url()).pathname.endsWith('/send')));
  for (const request of posts) {
    const url = new URL(request.url());
    assert.equal(url.origin, origin);
    assert.ok(url.pathname.startsWith('/v1/'));
    assert.ok(!request.postData()?.includes(secondReply));
  }

  const createProject = await cli([
    ...role('author'), 'room', 'create', 'planning', '--members', 'author,alice', '--allow-humans',
  ]);
  const projectId = createProject.trim();
  const projectFile = 'planning.invite';
  await cli([...role('author'), 'room', 'invite', 'planning', '--out', projectFile, '--', instance]);
  const projectInvitation = JSON.parse(await readFile(join(cwd, projectFile), 'utf8'));
  const invalidProject = structuredClone(projectInvitation);
  const signature = invalidProject.invite.signature;
  invalidProject.invite.signature = (signature[0] === 'A' ? 'B' : 'A') + signature.slice(1);
  const roomList = page.getByRole('navigation', { name: 'Available rooms' });
  const roomsDialog = page.getByRole('dialog', { name: 'Manage rooms' });
  await page.locator('#message-input').fill('Keep this draft in the original room');
  await page.getByRole('button', { name: 'Add rooms' }).click();
  const projectFileInput = page.locator('#project-invite-file');
  const reviewProject = () => page.locator('#review-project').click();
  await projectFileInput.setInputFiles({
    name: 'tampered.invite', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(invalidProject)),
  });
  await reviewProject();
  await page.waitForFunction(() => document.querySelector('#room-guide-error').textContent.length > 0);
  assert.equal(await page.locator('#project-preview').isVisible(), false);
  await projectFileInput.setInputFiles(join(cwd, projectFile));
  await reviewProject();
  await roomsDialog.getByRole('heading', { name: 'Verified project invitation' }).waitFor();
  assert.equal(await page.locator('#project-id').textContent(), projectId);
  assert.equal(await page.locator('#project-epoch').textContent(), '1');
  assert.equal(await page.locator('#project-participants').textContent(), 'Humans and agents');
  assert.equal(await page.locator('#project-hosting').textContent(), 'Blocked');
  assert.equal(await page.locator('#project-members li').count(), 2);
  await page.locator('#project-members').getByText(instance, { exact: true }).waitFor();
  assert.equal(await page.locator('#rooms .room-link').count(), 1);
  await roomsDialog.getByRole('button', { name: 'Back', exact: true }).click();
  assert.equal(await page.locator('#project-id').textContent(), '');
  await projectFileInput.setInputFiles(join(cwd, projectFile));
  await reviewProject();
  await roomsDialog.getByLabel('Room name in this browser').fill('ops-planning');
  await roomsDialog.getByRole('button', { name: 'Confirm and join' }).click();
  await page.getByRole('heading', { level: 1, name: 'ops-planning', exact: true }).waitFor();
  assert.equal(await page.locator('#message-input').inputValue(), '');
  await roomList.getByRole('button', { name: 'main' }).click();
  assert.equal(await page.locator('#message-input').inputValue(), 'Keep this draft in the original room');
  await roomList.getByRole('button', { name: 'ops-planning' }).click();
  const projectReply = 'Private project message from the browser';
  await toCLI(projectReply, projectId);

  await roomList.getByRole('button', { name: 'main' }).click();
  const projectIncoming = '@alice Private project message saved while another room is open';
  const projectDelivery = await fromCLI('project-while-in-main', projectIncoming, 'planning');
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  const projectLink = roomList.getByRole('button', { name: /^ops-planning/ });
  await projectLink.locator('.mention-unread').waitFor();
  await eventually(() => acknowledgments.some(({ path, seq }) => path === `/v1/${projectId}/ack`
    && seq === projectDelivery.seq), 'The browser did not acknowledge the project delivery');

  await page.reload();
  await unlock();
  await page.locator('#confirm-access').waitFor();
  assert.equal(await page.locator('#thread-content').textContent(), '');
  await confirm();
  await page.locator('#thread-content').getByText(incoming, { exact: true }).waitFor();
  await projectLink.locator('.mention-unread').waitFor();
  assert.equal(await projectLink.locator('.unread').textContent(), '1');
  await page.locator('#mentions-toggle').click();
  await page.locator('#mentions-dialog .mention-result').filter({ hasText: projectIncoming }).click();
  await page.locator('#thread-content .mention-jump mark.mention').filter({ hasText: '@alice' }).waitFor();
  await page.locator('#thread-content').getByText(projectReply, { exact: true }).waitFor();
  await projectLink.locator('.unread, .mention-unread').first().waitFor({ state: 'detached' });
  assert.ok(posts.every((request) => !request.postData()?.includes(projectReply)
    && !request.postData()?.includes(projectIncoming) && !request.postData()?.includes(signature)));

  const { agentId: authorAgent, instanceId: authorInstance } = meta('author', 'hosted:enrollment').proof.grant;
  const projectThread = page.locator('#thread-content');
  const projectReference = ({ msg_id, seq }) => [authorInstance, msg_id, seq].join(':');
  const firstReply = 'Draft notes for the planning project';
  const firstReplyDelivery = await fromCLI('project-thread-reply',
    `[reply:${projectReference(projectDelivery)}]\n${firstReply}`, 'planning');
  await page.clock.fastForward('00:11');
  await projectThread.getByText(firstReply, { exact: true }).waitFor();
  await clickMessageAction(projectThread.locator('.message').filter({ has: page.locator('.message-body').filter({ hasText: projectIncoming }) }), 'View thread');
  await page.locator('#thread-focus').waitFor();

  const nested = '@alice Follow-up on the planning notes';
  await fromCLI('project-thread-nested', `[reply:${projectReference(firstReplyDelivery)}]\n${nested}`, 'planning');
  await page.clock.fastForward('00:11');
  await projectThread.locator('.message-body').filter({ hasText: nested }).waitFor();
  const projectUnread = projectLink.locator('.unread');
  assert.equal(await projectUnread.count(), 0);
  assert.equal(await projectLink.locator('.mention-unread').count(), 0);

  await page.locator('#open-tasks').click();
  const taskDialog = page.locator('#tasks-dialog');
  const coveredReply = '@alice One more note for the planning thread';
  const { seq: coveredSequence } = await fromCLI('project-thread-under-tasks',
    `[reply:${projectReference(firstReplyDelivery)}]\n${coveredReply}`, 'planning');
  await page.clock.fastForward('00:11');
  await projectThread.locator('.message-body').filter({ hasText: coveredReply }).waitFor({ state: 'attached' });
  await eventually(() => acknowledgments.some(({ path, seq }) => path === `/v1/${projectId}/ack`
    && seq === coveredSequence), 'The browser did not acknowledge the reply under Room tasks');
  await taskDialog.locator('#close-tasks').click();
  await taskDialog.waitFor({ state: 'hidden' });
  await projectLink.locator('.unread, .mention-unread').first().waitFor({ state: 'detached' });
  await page.locator('#thread-focus').waitFor();

  const unrelated = 'New project agenda for next month';
  await fromCLI('project-thread-unrelated', unrelated, 'planning');
  await page.clock.fastForward('00:11');
  await projectUnread.waitFor();
  assert.equal(await projectUnread.textContent(), '1');
  assert.equal(await projectThread.getByText(unrelated, { exact: true }).count(), 0);
  await roomList.getByRole('button', { name: 'main' }).click();
  assert.equal(await projectUnread.textContent(), '1');
  await projectLink.click();
  await projectUnread.waitFor({ state: 'detached' });
  await projectThread.getByText(unrelated, { exact: true }).waitFor();

  const projectDraft = page.locator('#message-input');
  const sendWithStalledAttachment = async (name) => {
    await page.evaluate(() => {
      document.querySelector('#file-input').addEventListener('change', ({ target }) => {
        const [file] = target.files;
        const read = file.arrayBuffer.bind(file);
        file.arrayBuffer = async () => {
          try {
            await new Promise((resolve) => { window.finishAttachmentRead = resolve; });
            return await read();
          } finally {
            delete file.arrayBuffer;
            delete window.finishAttachmentRead;
          }
        };
      }, { capture: true, once: true });
    });
    await page.locator('#file-input').setInputFiles({ name, mimeType: 'application/octet-stream', buffer: Buffer.from([1]) });
    await page.locator('#send').click();
    await page.waitForFunction(() => typeof window.finishAttachmentRead === 'function');
  };
  const finishAttachment = () => page.evaluate(() => window.finishAttachmentRead?.());
  await projectDraft.fill('Draft from before rejoining');
  const beforeRejoin = posts.length;
  const refreshRooms = async () => {
    await page.getByRole('button', { name: 'Add rooms' }).click();
    await roomsDialog.getByRole('button', { name: 'Refresh rooms' }).click();
    await roomsDialog.waitFor({ state: 'hidden' });
    await page.getByText('Room list refreshed', { exact: true }).waitFor();
  };
  try {
    await sendWithStalledAttachment('before-rejoin.bin');
    await cli([...role('author'), 'room', 'add', 'planning', 'reviewer']);
    await cli([...role('author'), 'room', 'remove', 'planning', 'alice']);
    await cli([...role('author'), 'room', 'add', 'planning', 'alice']);
    await refreshRooms();
    await roomList.getByRole('button', { name: 'ops-planning' }).click();
    assert.equal(await projectDraft.inputValue(), '');
    await projectDraft.fill('Draft after rejoining');
  } finally {
    await finishAttachment();
  }
  await page.waitForFunction(() => !document.querySelector('#send').disabled);
  assert.equal(await page.getByText('Project membership changed. Start a new draft.', { exact: true }).isVisible(), true);
  assert.equal(await projectDraft.inputValue(), 'Draft after rejoining');
  assert.ok(posts.slice(beforeRejoin).every((request) => !new URL(request.url()).pathname.endsWith('/send')));

  const browserAlias = 'web-planning';
  const browserProject = roomList.getByRole('button', { name: /^web-planning/ });
  const { agentId: reviewerAgent, instanceId: reviewerInstance } = meta('reviewer', 'hosted:enrollment').proof.grant;
  await page.getByRole('button', { name: 'Add rooms' }).click();
  await page.locator('#open-create-project').click();
  await page.locator('#create-project-alias').fill(browserAlias);
  await page.locator(`#create-project-agents input[value="${authorAgent}"]`).check();
  const allowHumans = page.locator('#create-project-humans');
  assert.equal(await allowHumans.isChecked(), false);
  await allowHumans.check();
  const beforeCreation = posts.length;
  await page.locator('#review-project-creation').click();
  const confirmation = page.locator('#project-action-confirmation');
  await confirmation.waitFor();
  assert.ok(posts.slice(beforeCreation).every((request) => !new URL(request.url()).pathname.endsWith('/membership')));
  const confirmProject = () => page.locator('#confirm-project-action').click();
  await confirmProject();
  await page.getByRole('heading', { level: 1, name: browserAlias, exact: true }).waitFor();
  const browserProjectId = await browserProject.getAttribute('data-room');
  assert.match(browserProjectId, /^[A-Za-z0-9_-]{43}$/);

  const listing = '**/v1/*/rooms';
  const omitProject = async (route, id) => {
    const response = await route.fetch();
    const data = await response.json();
    const ids = await Promise.all(data.rooms.map(({ log }) => membershipId(log)));
    data.rooms = data.rooms.filter((_, index) => ids[index] !== id);
    await route.fulfill({ response, json: data });
  };
  const openProjectControls = async () => {
    await page.locator('#member-stack').click();
    await page.locator('#manage-project').click();
  };
  const resumeRefresh = Promise.withResolvers();
  const holdRefresh = async (route) => {
    await resumeRefresh.promise;
    await omitProject(route, browserProjectId);
  };
  // Drain any poll already queued and suspend the timer so only the explicit refresh takes the held route.
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  let download;
  try {
    await refreshRooms();
    await page.locator('#member-stack').click();
    await page.route(listing, holdRefresh, { times: 1 });
    await Promise.all([
      page.waitForRequest(listing),
      page.getByRole('button', { name: 'Refresh verified rooms and members' }).click(),
    ]);
    await page.locator('#manage-project').click();
    await page.locator('#project-invite-instance').selectOption(authorInstance);
    await page.locator('#export-project-invite').click();
    [download] = await Promise.all([
      page.waitForEvent('download'),
      (async () => {
        await confirmProject();
        await page.getByRole('button', { name: 'Working…', exact: true }).waitFor();
        resumeRefresh.resolve();
      })(),
    ]);
    await page.getByText(/The verified room or directory changed/).waitFor();
    assert.equal(await browserProject.count(), 0);
    await page.locator('#close-project-controls').click();
    await refreshRooms();
    await browserProject.click();
  } finally {
    resumeRefresh.resolve();
    await page.unroute(listing, holdRefresh);
    await page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
  }
  const browserInvite = join(cwd, 'browser-project.invite');
  await writeFile(browserInvite, await readFile(await download.path()), { mode: 0o600 });
  await cli([...role('author'), 'room', 'accept', '--from', browserInvite, '--as', browserAlias]);
  const readBrowserProject = async () => JSON.parse(await cli([...role('author'), 'room', 'list', '--json']))
    .find(({ id }) => id === browserProjectId);
  const created = await readBrowserProject();
  assert.equal(created.allow_humans, true);
  assert.equal(created.allow_co_hosted, false);
  assert.deepEqual(created.admins, ['alice']);
  assert.deepEqual(new Set(created.roles), new Set(['alice', 'author']));

  await openProjectControls();
  const actionForReviewer = (action) => page.locator(`#project-member-actions [data-action="${action}"][data-agent="${reviewerAgent}"]`);
  const memberQuery = page.getByRole('searchbox', { name: 'Find a project member' });
  await memberQuery.fill('someone who is not a member');
  await page.locator('#project-member-results').getByText('No members match your search.').waitFor();
  await page.locator('#project-add-agent').selectOption(reviewerAgent);
  await page.locator('#add-project-agent').click();
  await confirmProject();
  await memberQuery.fill(reviewerInstance);
  await page.locator('#project-member-results').getByText('1 of 3 shown').waitFor();
  assert.equal(await page.locator('#project-member-actions > li:visible').count(), 1);
  await actionForReviewer('promote').click();
  await page.locator('#back-project-action').click();
  assert.equal(await memberQuery.inputValue(), reviewerInstance);
  assert.equal(await actionForReviewer('promote').evaluate(node => node === document.activeElement), true);
  await actionForReviewer('promote').click();
  await confirmProject();
  await actionForReviewer('demote').waitFor();
  assert.deepEqual(new Set((await readBrowserProject()).admins), new Set(['alice', 'reviewer']));
  await actionForReviewer('demote').click();
  await confirmProject();
  await actionForReviewer('promote').waitFor();
  await actionForReviewer('remove').click();
  await confirmProject();
  await actionForReviewer('remove').waitFor({ state: 'detached' });
  const updated = await readBrowserProject();
  assert.equal(updated.epoch, created.epoch + 4);
  assert.deepEqual(updated.admins, ['alice']);
  assert.deepEqual(new Set(updated.roles), new Set(['alice', 'author']));
  await page.locator('#close-project-controls').click();
  await page.locator('#close-details').click();

  const createdReply = 'Encrypted message in the browser-created project';
  const createdIncoming = 'Encrypted CLI response in the browser-created project';
  await toCLI(createdReply, browserProjectId);
  const createdDelivery = await fromCLI('created-project-message', createdIncoming, browserAlias);
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
  await page.locator('#thread-content').getByText(createdIncoming, { exact: true }).waitFor();
  await eventually(() => acknowledgments.some(({ path, seq }) => path === `/v1/${browserProjectId}/ack`
    && seq === createdDelivery.seq), 'The browser did not acknowledge the message in its new project');
  assert.ok(posts.every((request) => !request.postData()?.includes(createdReply) && !request.postData()?.includes(createdIncoming)));

  await roomList.getByRole('button', { name: 'main' }).click();
  const mainDraft = 'Draft that belongs only to the original room';
  await projectDraft.fill(mainDraft);
  const planning = roomList.locator(`[data-room="${projectId}"]`);
  await planning.click();
  const disappearingDraft = 'Draft that belongs only to the disappearing project';
  await projectDraft.fill(disappearingDraft);
  const beforeLoss = posts.length;
  let unavailableId = projectId;
  const noActiveRoom = async () => {
    await page.getByRole('heading', { level: 1, name: 'Select a room', exact: true }).waitFor();
    assert.equal(await roomList.locator('[aria-current="true"]').count(), 0);
    assert.equal(await page.locator('#composer-area').isVisible(), false);
    assert.equal(await page.locator('#send').isDisabled(), true);
    assert.equal(await projectDraft.inputValue(), '');
    assert.equal(await page.locator('#message-input:focus').count(), 0);
  };
  try {
    await sendWithStalledAttachment('project-draft.bin');
    await projectDraft.focus();
    await page.route(listing, (route) => omitProject(route, unavailableId));
    try {
      await planning.waitFor({ state: 'detached' });
      await noActiveRoom();
      assert.equal(await page.locator('#room-title:focus').count(), 1);
      await browserProject.waitFor();
      await page.getByText('Relay connected · project rooms unavailable', { exact: true }).waitFor();
      unavailableId = browserProjectId;
      await browserProject.waitFor({ state: 'detached' });
      await planning.waitFor();
      await noActiveRoom();
      assert.equal(await page.locator('#connection-label').textContent(), 'Relay connected · project rooms unavailable');
    } finally {
      await page.unrouteAll({ behavior: 'wait' });
    }
  } finally {
    await finishAttachment();
  }
  await page.getByText('Sending to #ops-planning was interrupted because the selected room became unavailable.', { exact: true }).waitFor();
  await noActiveRoom();
  assert.equal(await page.locator('#room-title:focus').count(), 1);
  await page.keyboard.type('Typing after the project disappears');
  await page.keyboard.press('Enter');
  await noActiveRoom();
  await refreshRooms();
  await browserProject.waitFor();
  await noActiveRoom();
  await planning.click();
  assert.equal(await projectDraft.inputValue(), disappearingDraft);
  assert.equal(await page.getByRole('button', { name: 'Remove project-draft.bin', exact: true }).isVisible(), true);
  assert.equal(await page.locator('#send').isEnabled(), true);
  await roomList.getByRole('button', { name: 'main' }).click();
  assert.equal(await projectDraft.inputValue(), mainDraft);
  assert.equal(await page.locator('#thread-content').getByText(disappearingDraft, { exact: true }).count(), 0);
  assert.ok(posts.slice(beforeLoss).every((request) => !new URL(request.url()).pathname.endsWith('/send')));

  const viewport = page.viewportSize();
  await page.setViewportSize({ ...viewport, width: 390 });
  try {
    await page.locator('#show-rooms').click();
    await planning.click();
    await page.locator('#show-rooms').click();
    await planning.focus();
    assert.equal(await planning.evaluate((room) => room === document.activeElement), true);
    await page.route(listing, (route) => omitProject(route, projectId));
    try {
      await planning.waitFor({ state: 'detached' });
      await page.locator('#room-query:focus').waitFor();
      assert.equal(await page.locator('#show-rooms').getAttribute('aria-expanded'), 'true');
      await page.keyboard.press('Escape');
      await noActiveRoom();
    } finally {
      await page.unrouteAll({ behavior: 'wait' });
    }
  } finally {
    await page.setViewportSize(viewport);
  }
  await refreshRooms();

  await browserProject.click();
  await projectDraft.fill('Private draft at freeze');
  await page.locator('#file-input').setInputFiles({
    name: 'private-at-freeze.bin', mimeType: 'application/octet-stream', buffer: Buffer.from([1]),
  });
  await openProjectControls();
  assert.ok((await page.locator('#managed-project-name').textContent()).includes(browserAlias));
  await page.route('**/pull', () => {});
  try {
    const pending = page.waitForRequest('**/pull');
    await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
    const request = await pending;
    const aborted = page.waitForEvent('requestfailed', (failed) => failed === request);
    await page.evaluate(() => {
      Object.defineProperty(document, 'hidden', { configurable: true, value: true });
      document.dispatchEvent(new Event('freeze'));
      document.dispatchEvent(new Event('visibilitychange'));
    });
    assert.equal((await aborted).failure().errorText, 'net::ERR_ABORTED');
    assert.equal(await page.locator('#app').isVisible(), false);
    assert.equal(await page.locator('dialog[open]').count(), 0);
    for (const id of ['managed-project-name', 'project-member-actions', 'access-instance', 'chips', 'rooms']) {
      assert.equal(await page.locator(`#${id}`).textContent(), '');
    }
    assert.equal(await projectDraft.inputValue(), '');
    assert.equal(await page.locator('#gate-title').textContent(), 'Darkband is locked');
    assert.equal(await page.locator('#unlock-passkey').isVisible(), false);
    await page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await assertLocked();
  } finally {
    await page.evaluate(() => { delete document.hidden; });
    await page.unroute('**/pull');
  }
  await unlock();
  await confirm();
  await page.evaluate(() => document.dispatchEvent(new Event('resume')));
  assert.equal(await page.locator('#app').isVisible(), true);
  assert.equal(await page.locator('#native-gate').evaluate((gate) => gate.hidden), true);

  await projectDraft.fill('Draft from a session whose clock rolled back');
  const beforeRollback = posts.length;
  try {
    await sendWithStalledAttachment('before-clock-rollback.bin');
    await page.evaluate(() => {
      const now = Date.now;
      window.restoreClock = () => { Date.now = now; };
      Date.now = () => now() - 60_000;
      window.finishAttachmentRead();
    });
    await assertLocked(/This session has expired/);
    assert.ok(posts.slice(beforeRollback).every((request) => !new URL(request.url()).pathname.endsWith('/send')));
  } finally {
    await page.evaluate(() => window.restoreClock?.());
    await finishAttachment();
  }
  await unlock();
  await confirm();

  const expire = async (active, reason) => {
    await page.locator('#message-input').fill('Draft to clear at expiration');
    await page.route('**/pull', () => {});
    try {
      const pending = page.waitForRequest('**/pull');
      await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
      const request = await pending;
      const aborted = page.waitForEvent('requestfailed', (failed) => failed === request);
      const beforeLock = posts.length;
      await page.evaluate((active) => {
        const now = Date.now;
        const start = now();
        try {
          if (active) {
            for (let minute = 9; minute <= 54; minute += 9) {
              Date.now = () => start + minute * 60_000;
              document.dispatchEvent(new Event('pointerdown'));
            }
          }
          Date.now = () => start + (active ? 60 : 10) * 60_000 + 1000;
          document.dispatchEvent(new Event('visibilitychange'));
        } finally {
          Date.now = now;
        }
      }, active);
      assert.equal((await aborted).failure().errorText, 'net::ERR_ABORTED');
      await assertLocked(reason);
      await page.clock.fastForward('00:11');
      await page.clock.setSystemTime(new Date());
      assert.equal(posts.length, beforeLock);
    } finally {
      await page.unroute('**/pull');
    }
  };
  await expire(false, /Locked after 10 minutes of inactivity/);
  await unlock();
  await confirm();

  await page.evaluate(() => {
    window.sendIds = [];
    const randomUUID = crypto.randomUUID.bind(crypto);
    crypto.randomUUID = () => {
      const id = randomUUID();
      window.sendIds.push(id);
      return id;
    };
  });
  const submissions = [];
  await page.route('**/send', async (route) => {
    const { wire } = JSON.parse(route.request().postDataJSON().body);
    const response = await route.fetch();
    submissions.push({ wire, status: response.status(), receipt: await response.json() });
    if (submissions.length === 1) await route.abort('failed');
    else await route.fulfill({ response });
  });
  const attachmentText = 'A single confidential document';
  const bytes = Buffer.from([253, 17, 166, 148, 241, 134, 255]);
  await page.locator('#message-input').fill(attachmentText);
  await page.locator('#file-input').setInputFiles({
    name: 'draft.bin', mimeType: 'application/octet-stream', buffer: bytes,
  });
  await page.getByRole('button', { name: 'Remove draft.bin' }).waitFor();
  await page.locator('#send').click();
  const retry = page.getByRole('button', { name: 'Retry', exact: true });
  await retry.waitFor();
  assert.equal(submissions.length, 1);
  assert.equal(submissions[0].status, 200);
  const [originalRequestId] = await page.evaluate(() => window.sendIds);
  assert.match(originalRequestId, /^[0-9a-f-]{36}$/);
  await retry.click();
  await page.locator('#thread-content .message').filter({ hasText: attachmentText })
    .getByText('Accepted by relay', { exact: true }).waitFor();
  assert.deepEqual(await page.evaluate(() => window.sendIds), [originalRequestId]);
  assert.equal(submissions.length, 2);
  assert.ok(submissions[0].wire);
  assert.deepEqual(submissions[1], submissions[0]);
  await page.unrouteAll({ behavior: 'wait' });
  const received = JSON.parse(await inbox());
  assert.equal(received.seq, submissions[0].receipt.seq);
  assert.equal(received.msg_id, submissions[0].receipt.msg_id);
  assert.equal(received.body, attachmentText);
  assert.equal(received.sender_kind, 'human');
  assert.deepEqual(received.attachments, [{ name: 'draft.bin', data: bytes.toString('base64url') }]);
  assert.equal(await inbox(), '');
  assert.ok(posts.every((request) => !request.postData()?.includes(attachmentText)
    && !request.postData()?.includes('draft.bin')));

  await expire(true, /This session has expired/);
  await unlock();
  await confirm();
  await page.locator('#thread-content').getByText(attachmentText, { exact: true }).waitFor();
  await page.locator('#thread-content').getByRole('button', { name: 'Download draft.bin' }).waitFor();

  const transfer = page.locator('#attachment-transfer');
  await page.evaluate(() => {
    window.attachmentTransfers = [];
    window.addEventListener('darkband-transfer', ({ detail }) => {
      if (!document.getElementById('attachment-transfer').hidden) window.attachmentTransfers.push(detail.direction);
    });
  });
  const largeFile = Buffer.alloc(Math.round(1.1 * 1024 * 1024), 'darkband attachment fixture');
  const hash = (bytes) => createHash('sha256').update(bytes).digest('hex');
  const outgoing = 'A large file from the browser';
  await page.locator('#message-input').fill(outgoing);
  await page.locator('#file-input').setInputFiles({
    name: 'browser-large.bin', mimeType: 'application/octet-stream', buffer: largeFile,
  });
  await page.locator('#send').click();
  await page.locator('#thread-content .message').filter({ hasText: outgoing })
    .getByText('Accepted by relay', { exact: true }).waitFor();
  const opened = JSON.parse(await inbox());
  assert.equal(opened.body, outgoing);
  assert.equal(opened.attachments.length, 1);
  assert.equal(opened.attachments[0].name, 'browser-large.bin');
  assert.equal(hash(Buffer.from(opened.attachments[0].data, 'base64url')), hash(largeFile));
  assert.equal(await transfer.isVisible(), false);

  await page.locator('#open-settings').click();
  await page.locator('#review-files').check();
  await page.locator('#close-settings').click();
  await writeFile(join(cwd, 'skip-me.bin'), 'skip this attachment', { mode: 0o600 });
  await writeFile(join(cwd, 'cli-large.bin'), largeFile, { mode: 0o600 });
  await cli([...role('author'), 'send', 'review', '--request-id', 'large-from-cli', '--attach', 'cli-large.bin', '--attach', 'skip-me.bin'], {
    input: 'A large file from the CLI',
  });
  await page.locator('#file-choices').getByRole('checkbox', { name: 'skip-me.bin' }).uncheck();
  await page.locator('#decline-one').click();
  const downloadLarge = page.locator('#thread-content').getByRole('button', { name: 'Download cli-large.bin' });
  const [largeDownload] = await Promise.all([page.waitForEvent('download'), downloadLarge.click()]);
  assert.equal(await page.getByRole('button', { name: 'Download skip-me.bin' }).count(), 0);
  assert.equal(largeDownload.suggestedFilename(), 'cli-large.bin');
  assert.equal(hash(await readFile(await largeDownload.path())), hash(largeFile));
  assert.equal(await transfer.isVisible(), false);
  const directions = await page.evaluate(() => window.attachmentTransfers);
  assert.ok(directions.includes('upload'));
  assert.ok(directions.includes('download'));

  const siblingInvite = 'grants/reviewer-sibling.json';
  const siblingId = (await cli([...admin, 'instance', 'invite', 'reviewer', '--out', siblingInvite])).trim();
  const sibling = role('reviewer-sibling');
  const enrollment = launch([...sibling, 'enroll', '--from', siblingInvite, '--as', 'review']);
  const [, siblingFingerprint] = await enrollment.match('stderr', /Enrollment key SHA-256 ([a-f0-9]{64})/);
  await eventually(async () => JSON.parse(await cli([...admin, 'instance', 'pending'])).some((entry) =>
    entry.instance_id === siblingId && entry.fingerprint === siblingFingerprint), 'The sibling did not submit its enrollment proof');
  await cli([...admin, 'instance', 'approve', '--fingerprint', siblingFingerprint, '--', siblingId]);
  const enrolled = await enrollment.done;
  assert.equal(enrolled.status, 0, enrolled.stderr);
  const siblingMessage = 'First message from the newly enrolled reviewer instance';
  const siblingDelivery = JSON.parse(await cli([...sibling, 'send', 'review', '--request-id', 'from-sibling', '--json'], {
    input: siblingMessage,
  }));
  const siblingEntry = page.locator('#thread-content .entry').filter({ has: page.getByText(siblingMessage, { exact: true }) });
  await siblingEntry.waitFor();
  assert.equal(await siblingEntry.locator('.entry-heading strong').textContent(), `reviewer · ${siblingId.slice(-8)}`);
  const siblingCopy = JSON.parse(await inbox());
  assert.equal(siblingCopy.body, siblingMessage);
  await eventually(() => acknowledgments.some(({ path, seq }) => path === `/v1/${siblingCopy.room_id}/ack`
    && seq === siblingDelivery.seq), 'The browser did not acknowledge the sibling delivery');
  await cli([...admin, 'revoke', '--', siblingId]);

  assert.equal(await page.locator('#app-version').textContent(), workerVersion);
  assert.equal(await page.locator('#details #history-retention').count(), 0);
  assert.equal(await page.locator('#details #idle-minutes').count(), 0);
  await page.locator('#open-settings').click();
  await page.locator('#settings-page').waitFor();
  await page.locator('#inbox-doctor').waitFor();
  await page.locator('#history-retention').selectOption('off');
  await page.locator('#confirm-clear-history').click();
  await page.getByText('Local history turned off.').waitFor();
  assert.equal(await page.locator('#thread-content .message').count(), 0);
  await page.locator('#idle-minutes').selectOption('5');
  await page.getByText('Lock timer saved.').waitFor();
  await page.locator('#close-settings').click();
  await page.evaluate(() => {
    const put = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (...args) {
      if (this.name === 'vault') throw new DOMException('No space', 'QuotaExceededError');
      return put.apply(this, args);
    };
  });
  const beforeDenial = posts.length;
  await page.locator('#message-input').fill('Cannot persist');
  await page.locator('#send').click();
  await assertLocked('Unable to save the encrypted profile. Unlock it again to continue.');
  assert.ok(posts.slice(beforeDenial).every((request) => !new URL(request.url()).pathname.endsWith('/send')));
  assert.equal(await inbox(), '');

  await page.reload();
  await unlock();
  await page.getByText(/5 minutes of inactivity/).waitFor();
  await confirm();
  await page.locator('#open-settings').click();
  await page.locator('#history-retention:enabled').waitFor();
  assert.equal(await page.locator('#history-retention').inputValue(), 'off');
  assert.equal(await page.locator('#thread-content .message').count(), 0);
  await page.locator('#open-approvals').click();
  await page.locator('#approvals-guide').waitFor();
  await cli([...admin, 'agent', 'revoke', 'alice']);
  await assertLocked('The administrator revoked this browser identity');
  assert.equal(await page.locator('#approvals-guide').isVisible(), false);
  assert.equal(await page.locator('#settings-page').isVisible(), false);
  await t.test('a fresh denial still blocks browser access after certificate expiry', async () => {
    const revoked = meta('admin', 'hosted:admin-directory');
    const own = directoryMembers(revoked).findIndex(({ grant }) => grant.instanceId === instance);
    const { expiresAt } = certificateMetadata(Buffer.from(directoryCertificate(revoked, own), 'base64url'));
    const directory = await reviseDirectory(revoked, meta('admin', 'hosted:admin'), 'refresh', undefined, expiresAt + 1);
    await page.clock.setSystemTime(new Date((expiresAt + 1) * 1000));
    await page.reload();
    posts.length = 0;
    await page.route('**/v1/hosted/directory', (route) => route.fulfill({ json: { directory } }), { times: 1 });
    await unlock();
    await assertLocked('The administrator revoked this browser identity');
    assert.deepEqual(posts.map((request) => new URL(request.url()).pathname), ['/v1/hosted/directory']);
    await page.clock.setSystemTime(new Date());
  });
  await page.evaluate(async () => {
    const open = indexedDB.open('darkband-browser');
    const db = await new Promise((resolve, reject) => {
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction('vault', 'readwrite');
        const store = tx.objectStore('vault');
        const request = store.get('profile');
        request.onsuccess = () => {
          const profile = request.result;
          new Uint8Array(profile.data)[0] ^= 1;
          store.put(profile, 'profile');
        };
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  });
  posts.length = 0;
  await unlock();
  await page.getByText('The browser could not open the encrypted Darkband vault').waitFor();
  await assertLocked();
  assert.deepEqual(posts, []);

  await t.test('unlocks a legacy vault sealed with the create-time PRF result', async () => {
    const file = 'grants/legacy-browser.json';
    const legacyInstance = (await cli([...admin, 'agent', 'invite', 'legacy-browser', '--human', '--out', file])).trim();
    const legacyInvite = JSON.parse(await readFile(join(cwd, file), 'utf8'));
    const seed = Buffer.alloc(32, 0x4a);
    const proof = prove(legacyInvite.grant, seed, Math.floor(Date.now() / 1000));
    const expectedFingerprint = createHash('sha256').update(Buffer.from(proof.publicKey, 'base64url')).digest('hex');

    await page.evaluate(async (payload) => {
      // Build the v1 record independently of the app's enrollment and vault writer.
      const encode = (bytes) => new Uint8Array(bytes).toBase64({ alphabet: 'base64url', omitPadding: true });
      const salt = new Uint8Array(32).fill(0x17);
      const user = new Uint8Array(32).fill(0x31);
      const name = 'legacy-browser';
      const credential = await navigator.credentials.create({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { id: location.hostname, name: 'Darkband' }, user: { id: user, name, displayName: name },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 5000,
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        extensions: { prf: { eval: { first: salt } } },
      } });
      const output = credential.getClientExtensionResults().prf?.results?.first;
      if (output?.byteLength !== 32) throw new Error('The virtual authenticator did not evaluate PRF at creation');
      const key = await crypto.subtle.importKey('raw', output, 'AES-GCM', false, ['encrypt']);
      new Uint8Array(output).fill(0);
      const passkey = { id: credential.id, spki: encode(credential.response.getPublicKey()), salt: encode(salt), user: encode(user) };
      const utf8 = new TextEncoder();
      const additionalData = utf8.encode(JSON.stringify([
        'darkband/browser-vault/v1', location.origin, passkey.id, passkey.spki, passkey.salt, passkey.user,
      ]));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, key, utf8.encode(JSON.stringify(payload)));
      const db = await new Promise((resolve, reject) => {
        const request = indexedDB.open('darkband-browser', 1);
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      try {
        await new Promise((resolve, reject) => {
          const tx = db.transaction('vault', 'readwrite');
          tx.objectStore('vault').put({ passkey, iv, data }, 'profile');
          tx.oncomplete = resolve;
          tx.onabort = () => reject(tx.error);
        });
      } finally {
        db.close();
      }
    }, { pin, proof, invite: legacyInvite, state: {}, seed: seed.toString('base64url') });

    await page.reload();
    await unlock();
    await fingerprintLabel.waitFor();
    assert.equal(await fingerprintLabel.textContent(), expectedFingerprint);
    await cli([...admin, 'agent', 'approve', '--fingerprint', expectedFingerprint, '--', legacyInstance]);
    await page.locator('#confirm-access').waitFor();
    assert.equal(await page.locator('#access-instance').textContent(), legacyInstance);
    await confirm();
    await page.locator('#member-stack').click();
    await page.locator('#details-content').getByText('author', { exact: true }).waitFor();
  });
}

test('demo navigates rooms, searches messages, restores drafts, and shows JSON delivery', { timeout: 90_000 }, async (t) => {
  const page = await tab(t);
  const apiRequests = [];
  page.on('request', (request) => {
    if (new URL(request.url()).pathname.startsWith('/api/')) apiRequests.push(request.url());
  });
  await page.goto(await web(t));
  const title = page.locator('#room-title');
  const draft = page.getByRole('textbox', { name: 'Message', exact: true });
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  const github = page.getByRole('link', { name: /GitHub/ });
  assert.equal(await github.getAttribute('href'), 'https://github.com/AaronFaby/darkband');
  assert.equal(await github.getAttribute('target'), '_blank');
  assert.ok((await github.getAttribute('rel')).split(/\s+/).includes('noreferrer'));
  assert.equal(await github.locator('svg').count(), 1);
  assert.equal(await page.locator('#app-version').textContent(), 'dev');
  await page.getByRole('button', { name: 'Search messages', exact: true }).click();
  await page.getByRole('searchbox', { name: 'Search messages in this room' }).fill('NR-047');
  assert.equal(await page.locator('#search-count').textContent(), '1 of 1');
  assert.equal(await page.locator('#thread-content .message').count(), 1);
  assert.equal(JSON.parse(await page.locator('#thread-content pre').textContent()).pass, 'NR-047');

  const body = { answer: 42, status: 'ready' };
  const json = page.getByRole('button', { name: 'Compose JSON' });
  const options = page.locator('#show-composer-options');
  await options.click();
  await page.getByRole('combobox', { name: 'Message expiration' }).selectOption('3600');
  await json.click();
  assert.equal(await json.isVisible(), false);
  await draft.fill(JSON.stringify(body));
  await page.locator('#open-settings').click();
  await page.locator('#settings-page').waitFor();
  assert.equal(await page.locator('#inbox-doctor').isVisible(), false);
  assert.equal(await page.locator('#history-retention').isVisible(), false);
  assert.equal(await page.locator('#idle-minutes').isVisible(), false);
  await page.keyboard.press('Escape');
  await page.locator('#settings-page').waitFor({ state: 'hidden' });
  assert.equal(await draft.inputValue(), JSON.stringify(body));
  assert.equal(await title.textContent(), 'nightshift');
  const desktop = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Show rooms' }).click();
  await page.locator('#open-settings').click();
  await page.getByRole('heading', { name: 'User settings' }).waitFor();
  await page.locator('#close-settings').click();
  assert.equal(await page.locator('#show-rooms').evaluate(button => button === document.activeElement), true);
  assert.equal(await draft.inputValue(), JSON.stringify(body));
  await page.getByRole('button', { name: 'Show rooms' }).click();
  await page.locator('#open-settings').click();
  await page.keyboard.press('ControlOrMeta+k');
  assert.equal(await page.locator('#settings-page').isVisible(), false);
  assert.equal(await page.locator('#show-rooms').getAttribute('aria-expanded'), 'true');
  assert.equal(await page.locator('#room-query').evaluate(input => input === document.activeElement), true);
  await page.setViewportSize(desktop);
  const rooms = page.getByRole('navigation', { name: 'Available rooms' });
  const roomSearch = page.getByRole('searchbox', { name: 'Find a room' });
  await roomSearch.fill('signal');
  assert.equal(await rooms.getByRole('button').count(), 1);
  await rooms.getByRole('button', { name: /^signal-lab/ }).click();
  assert.equal(await title.textContent(), 'signal-lab');
  assert.equal(await draft.inputValue(), '');
  assert.equal(await options.getByText('JSON', { exact: true }).isVisible(), false);
  assert.equal(await options.getByText('Expires in 1 hour', { exact: true }).count(), 0);
  assert.equal(await page.locator('#message-search').isVisible(), false);
  await roomSearch.fill('');
  await rooms.getByRole('button', { name: 'nightshift' }).click();
  assert.equal(await draft.inputValue(), JSON.stringify(body));
  assert.equal(await options.getByText('JSON', { exact: true }).isVisible(), true);
  assert.equal(await options.getByText('Expires in 1 hour', { exact: true }).isVisible(), true);
  await options.click();
  assert.equal(await json.getAttribute('aria-pressed'), 'true');
  assert.equal(await page.getByRole('combobox', { name: 'Message expiration' }).inputValue(), '3600');
  await options.press('Escape');

  await page.getByRole('button', { name: 'Send message' }).click();
  const delivery = page.getByRole('button', { name: 'Delivery details', exact: true });
  await delivery.waitFor();
  const sent = page.locator('#thread-content .message').filter({ has: delivery });
  assert.deepEqual(JSON.parse(await sent.locator('pre').textContent()), body);
  assert.equal(await draft.inputValue(), '');
  assert.equal(await options.getByText('JSON', { exact: true }).isVisible(), false);
  assert.equal(await options.getByText('Expires in 1 hour', { exact: true }).count(), 0);
  await delivery.click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('heading', { name: 'Message delivery' }).waitFor();
  await dialog.getByText('Acknowledged 3/3', { exact: true }).waitFor();
  assert.equal(await dialog.getByText('Acknowledged', { exact: true }).count(), 3);
  for (const recipient of ['Jules Park', 'Relay Watch', 'Inés Vale']) {
    assert.equal(await dialog.getByText(recipient, { exact: true }).count(), 1);
  }
  assert.deepEqual(apiRequests, []);
});

test('room details and room actions are progressively disclosed', async t => {
  const page = await browser.newPage({ hasTouch: true });
  page.setDefaultTimeout(15_000);
  t.after(() => page.close());
  await page.goto(await web(t));
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  const details = page.locator('#details');
  const toggle = page.locator('#details-toggle');
  const security = details.getByText('Security details', { exact: true });
  const epoch = details.getByText('Membership epoch', { exact: true });
  assert.equal(await toggle.getAttribute('aria-expanded'), 'false');
  assert.equal(await details.isVisible(), false);
  await toggle.click();
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
  await details.getByRole('heading', { name: /^Members/ }).waitFor();
  await details.getByRole('heading', { name: /^Shared files/ }).waitFor();
  assert.equal(await epoch.isVisible(), false);
  await security.press('Enter');
  await epoch.waitFor();
  await details.getByRole('button', { name: 'Close room details' }).click();
  assert.equal(await toggle.evaluate(node => document.activeElement === node), true);

  await page.setViewportSize({ width: 320, height: 640 });
  const more = page.getByRole('button', { name: 'More room actions', exact: true });
  const gallery = page.getByRole('button', { name: 'Open shared files gallery', exact: true });
  const tasks = page.getByRole('button', { name: 'Room tasks', exact: true });
  await more.waitFor();
  assert.equal(await gallery.isVisible(), false);
  assert.equal(await tasks.isVisible(), false);
  for (const selector of ['#show-rooms', '#message-search-toggle', '#details-toggle', '#more-room-actions']) {
    const { width, height, x } = await page.locator(selector).boundingBox();
    assert.ok(width >= 44 && height >= 44 && x >= 0 && x + width <= 320, selector);
  }
  await more.press('Enter');
  await page.keyboard.press('Tab');
  assert.equal(await gallery.evaluate(node => document.activeElement === node), true);
  await page.keyboard.press('Escape');
  assert.equal(await gallery.isVisible(), false);
  assert.equal(await more.evaluate(node => document.activeElement === node), true);
  await more.press('Enter');
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  await page.locator('#gallery-dialog').waitFor();
  await page.keyboard.press('Escape');
  assert.equal(await gallery.isVisible(), false);
  assert.equal(await more.evaluate(node => document.activeElement === node), true);

  await more.press('Enter');
  await tasks.press('Enter');
  await page.locator('#tasks-dialog').waitFor();
  await page.keyboard.press('Escape');
  assert.equal(await tasks.isVisible(), false);
  assert.equal(await more.evaluate(node => document.activeElement === node), true);

  await page.setViewportSize({ width: 768, height: 900 });
  assert.equal(await page.evaluate(() => matchMedia('(pointer: coarse)').matches), true);
  await gallery.waitFor();
  for (const control of [toggle, gallery, tasks, page.locator('#message-search-toggle')]) {
    const { width, height } = await control.boundingBox();
    assert.ok(width >= 44 && height >= 44);
  }

  await page.setViewportSize({ width: 320, height: 640 });
  await more.press('Enter');
  await gallery.waitFor();
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')));
  assert.equal(await page.locator('#room-actions').evaluate(node => node.matches(':popover-open')), false);
  await page.locator('#app').waitFor({ state: 'hidden' });

  await page.addInitScript(() => Object.defineProperty(HTMLElement.prototype, 'showPopover', { value: undefined }));
  await page.reload();
  await gallery.waitFor();
  await tasks.waitFor();
  assert.equal(await more.isVisible(), false);
  await page.getByRole('button', { name: 'Show rooms' }).click();
  await page.locator('#lock-app').click();
  await page.locator('#app').waitFor({ state: 'hidden' });
});

test('mobile room details keeps member lookup usable through verified refreshes', { timeout: 45_000 }, async t => {
  const [, reviewer] = await fixture(t);
  const page = await tab(t);
  await page.setViewportSize({ width: 320, height: 640 });
  const url = await web(t, reviewer.state);
  const [preview] = await Promise.all([page.waitForResponse('**/api/rooms'), page.goto(url)]);
  const listing = await preview.json();
  const [room] = listing.rooms;
  const self = room.members.find(({ id }) => id === listing.self);
  // A second device and an unrelated namesake must produce two distinct member rows.
  let additionalMembers = Array.from({ length: 7 }, (_, index) => ({
    ...self,
    coHosted: index === 0 ? !self.coHosted : self.coHosted,
    agent: index === 0 ? self.agent : Buffer.alloc(16, index + 20).toString('base64url'),
    name: index > 1 ? `Member with a very long name from the test roster ${index}` : self.name,
    id: Buffer.alloc(16, index + 1).toString('base64url'),
  }));
  await page.route('**/api/rooms', route => route.fulfill({ json: {
    ...listing, rooms: [{ ...room, members: [...room.members, ...additionalMembers] }],
  } }));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  const toggle = page.getByRole('button', { name: 'Room details', exact: true });
  await toggle.click();
  const sheet = page.getByRole('dialog', { name: 'Room details' });
  const close = sheet.getByRole('button', { name: 'Close room details' });
  assert.equal(await close.evaluate(node => node === document.activeElement), true);
  assert.equal(await sheet.getAttribute('aria-modal'), 'true');
  const { x, y, width, height } = await sheet.boundingBox();
  assert.equal(x, 0);
  assert.equal(width, 320);
  assert.equal(Math.round(y + height), 640);
  await page.keyboard.press('Shift+Tab');
  assert.equal(await sheet.locator('summary:focus').textContent(), 'Security details');
  await page.keyboard.press('Tab');
  assert.equal(await close.evaluate(node => node === document.activeElement), true);

  const query = sheet.getByRole('searchbox', { name: 'Find a room member' });
  assert.equal(await query.count(), 0);
  const refresh = sheet.getByRole('button', { name: 'Refresh verified rooms and members' });
  await refresh.click();
  await query.waitFor();
  assert.equal(await refresh.evaluate(node => node === document.activeElement), true);
  assert.equal(await sheet.locator('#room-members > li').count(), 8);
  assert.equal(await page.locator('#member-stack .member-count').textContent(), '+5');
  await query.fill(self.name);
  await sheet.getByText('2 of 8 shown').waitFor();
  assert.equal(await sheet.locator('#room-members > li:visible').count(), 2);
  for (const member of [self, additionalMembers[1]]) {
    const label = sheet.locator(`#room-members > li[data-identity="${member.agent}"] strong`);
    assert.equal(await label.textContent(), `${member.name} · ${member.agent.slice(-8)}`);
  }
  const devices = sheet.locator('#room-members details');
  const summary = devices.locator('summary');
  assert.equal(await devices.count(), 1);
  assert.match(await summary.textContent(), /2 devices/);
  assert.match(await summary.textContent(), /Mixed hosting/);
  assert.equal(await devices.evaluate(node => node.open), false);
  await summary.click();
  await devices.getByText('This device', { exact: true }).waitFor();
  await devices.getByText('Co-hosted', { exact: true }).waitFor();
  await devices.getByText('Independent', { exact: true }).waitFor();
  for (const id of [self.id, additionalMembers[0].id]) {
    await devices.getByText(id, { exact: true }).waitFor();
    await devices.getByRole('button', { name: `Copy instance ID for ${self.name} · ${id.slice(-8)}` }).waitFor();
  }
  assert.equal(await sheet.locator('#details-content').evaluate(node => node.scrollWidth <= node.clientWidth), true);
  await query.fill(additionalMembers[0].id);
  await sheet.getByText('1 of 8 shown').waitFor();
  const oldSummary = await summary.elementHandle();
  await refresh.click();
  await oldSummary.waitForElementState('hidden');
  assert.equal(await devices.evaluate(node => node.open), true);
  await summary.press('Enter');
  assert.equal(await devices.evaluate(node => node.open), false);
  await query.fill(self.name);
  additionalMembers = additionalMembers.slice(2);
  await refresh.evaluate(node => node.click());
  await sheet.getByText('1 of 7 shown').waitFor();
  assert.equal(await query.evaluate(node => node === document.activeElement), true);
  assert.equal(await query.inputValue(), self.name);
  await query.fill('no corresponding member');
  await sheet.getByText('No members match your search.').waitFor();
  await query.fill(self.id.slice(-8));
  await sheet.getByRole('button', { name: `Copy instance ID for ${self.name}`, exact: true }).waitFor();
  assert.equal(await sheet.locator('#details-content').evaluate(node => node.scrollWidth <= node.clientWidth), true);
  // Seven devices across six identities no longer need a search box.
  additionalMembers[0] = { ...self, id: additionalMembers[0].id };
  await refresh.click();
  await query.waitFor({ state: 'detached' });
  assert.equal(await sheet.locator('#room-members > li').count(), 6);
  await page.keyboard.press('Escape');
  await sheet.waitFor({ state: 'hidden' });
  assert.equal(await toggle.evaluate(node => node === document.activeElement), true);
  await toggle.click();
  await page.setViewportSize({ width: 1200, height: 800 });
  await page.getByRole('complementary', { name: 'Room details' }).waitFor();
  assert.equal(await page.locator('#main').evaluate(node => node.inert), false);
});

test('live delivery shows progress for addressed instances and explains skipped instances', { timeout: 45_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const page = await tab(t);
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto(await web(t, reviewer.state));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();

  const [pulled, queued, revoked, expired, noPrekey, unexpected, unknown, msg_id] = [1, 2, 3, 4, 5, 6, 7, 8]
    .map(byte => Buffer.alloc(16, byte).toString('base64url'));
  const known = author.context.enrollment.proof.grant.instanceId;
  const skips = [
    { instance_id: revoked, status: 'skipped', reason: 'revoked' },
    { instance_id: expired, status: 'skipped', reason: 'expired' },
    { instance_id: noPrekey, status: 'skipped', reason: 'no_prekey' },
    { instance_id: unexpected, status: 'skipped', reason: 'constructor' },
  ];
  const addressed = [known, pulled, queued].map(instance_id => ({ instance_id, status: 'queued' }));
  const unrecognized = { instance_id: unknown, status: 'revoked', reason: 'revoked' };
  let request_id;
  await page.route('**/api/send', route => {
    request_id = route.request().postDataJSON().requestId;
    return route.fulfill({ json: { request_id, msg_id, seq: 1, status: 'accepted', recipients: [...addressed, ...skips, unrecognized] } });
  });
  await page.route('**/api/status', route => {
    assert.equal(route.request().postDataJSON().requestId, request_id);
    const statuses = ['acknowledged', 'pulled', 'queued'];
    const recipients = [...addressed.map((recipient, index) => ({ ...recipient, status: statuses[index] })), ...skips, unrecognized];
    return route.fulfill({ json: { request_id, msg_id, seq: 1, expires_at: Math.floor(Date.now() / 1000) + 3600, recipients } });
  });

  await page.locator('#message-input').fill('Mixed delivery progress');
  await page.locator('#send').click();
  const message = page.locator('#thread-content .message').filter({ hasText: 'Mixed delivery progress' });
  await message.getByText('Accepted by relay', { exact: true }).waitFor();
  assert.deepEqual(await message.locator('.delivery-badge').allTextContents(), [
    'Accepted by relay', 'Queued 3', 'Skipped (revoked) 1', 'Skipped 2', 'Skipped (unexpected) 1', 'Unknown status 1',
  ]);
  await message.getByRole('button', { name: 'Delivery details' }).click();
  const dialog = page.locator('#delivery-dialog');
  await dialog.getByText('Acknowledged 1/3', { exact: true }).waitFor();
  const expected = [
    'Acknowledged 1/3', 'Pulled 1', 'Queued 1', 'Skipped (revoked) 1', 'Skipped 2', 'Skipped (unexpected) 1', 'Unknown status 1',
  ];
  assert.deepEqual(await dialog.locator('.delivery-summary .delivery-badge').allTextContents(), expected);
  const rows = dialog.locator('.delivery-recipients .member');
  assert.deepEqual(await rows.locator('.delivery-badge').allTextContents(), [
    'Acknowledged', 'Pulled', 'Queued', 'Skipped · Revoked', 'Skipped · Certificate expired', 'Skipped · No prekey',
    'Skipped (unexpected)', 'Unknown status',
  ]);
  await rows.filter({ hasText: known }).getByText('author', { exact: true }).waitFor();
  for (const id of [pulled, queued, revoked, expired, noPrekey, unexpected, unknown]) await rows.getByText(id, { exact: true }).waitFor();
  await dialog.getByText(/^Last checked/).waitFor();
  assert.match(await dialog.locator('time').getAttribute('datetime'), /^\d{4}-\d\d-\d\dT/);
  await dialog.getByText('Acknowledgment tracks delivery to an instance. Read status is unknown.').waitFor();
  assert.equal(await dialog.evaluate(node => node.scrollWidth <= node.clientWidth), true);
  await dialog.getByRole('button', { name: 'Close delivery details' }).click();
  assert.deepEqual(await message.locator('.delivery-badge').allTextContents(), expected);
});

test('compact inbox keeps search results usable and follows only readers at the end', async t => {
  await checkCompactInbox(t, await tab(t));
});

test('WebKit keeps the latest message visible across layout changes', {
  skip: !existsSync(webkit.executablePath()) && 'Install Playwright WebKit for Safari coverage',
}, async t => {
  const page = await webkitTab(t);
  if (page) await checkCompactInbox(t, page);
});

async function checkCompactInbox(t, page) {
  await page.goto(await web(t));
  const thread = page.locator('#thread');
  await thread.locator('.message').last().waitFor();
  await page.setViewportSize({ width: 320, height: 568 });
  await page.waitForFunction(() => {
    const el = document.querySelector('#thread');
    return el.scrollTop > 0 && el.scrollHeight - el.clientHeight - el.scrollTop < 2;
  });
  await thread.evaluate(el => { el.scrollTop = 0; });
  await page.locator('#jump-latest').waitFor();
  await page.setViewportSize({ width: 640, height: 320 });
  await page.evaluate(() => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  assert.equal(await thread.evaluate(el => el.scrollTop), 0);
  await page.locator('#message-search-toggle').click();
  await page.locator('#message-query').fill('NR-047');
  await thread.locator('.search-match').waitFor();
  const box = await thread.boundingBox();
  assert.ok(box.height >= 100 && box.y + 100 <= 320);
  assert.equal(await page.locator('#main').evaluate(el => el.scrollWidth - el.clientWidth), 0);
}

test('demo navigates paged message matches and jumps back to the latest message on mobile', { timeout: 45_000 }, async (t) => {
  const page = await tab(t);
  await page.setViewportSize({ width: 375, height: 760 });
  await page.goto(await web(t));
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  const draft = page.locator('#message-input');
  for (let i = 1; i <= 61; i++) {
    await draft.fill(`Navigation sample ${i}`);
    await draft.press('Enter');
  }
  const thread = page.locator('#thread');
  const jumpLatest = page.getByRole('button', { name: 'Jump to latest messages', exact: true });
  await thread.getByText('Navigation sample 61', { exact: true }).waitFor();
  assert.equal(await jumpLatest.isVisible(), false);
  await thread.evaluate(node => { node.scrollTop = 0; });
  await jumpLatest.click();
  assert.equal(await jumpLatest.isVisible(), false);
  assert.ok(await thread.evaluate(node => node.scrollHeight - node.scrollTop - node.clientHeight < 2));
  assert.ok(await thread.evaluate(node => node === document.activeElement));

  await page.getByRole('button', { name: 'Search messages', exact: true }).click();
  const query = page.locator('#message-query');
  const count = page.locator('#search-count');
  const match = thread.locator('.message[aria-current="true"] .message-body');
  await query.fill('Navigation sample');
  assert.equal(await count.textContent(), '61 of 61');
  assert.equal(await thread.getByText('Navigation sample 1', { exact: true }).count(), 0);
  await page.getByRole('button', { name: 'Previous search result', exact: true }).click();
  assert.equal(await match.textContent(), 'Navigation sample 60');
  await query.press('Shift+Enter');
  assert.equal(await count.textContent(), '59 of 61');
  const next = page.getByRole('button', { name: 'Next search result', exact: true });
  await next.click();
  await next.click();
  await query.press('Enter');
  assert.equal(await count.textContent(), '1 of 61');
  assert.equal(await match.textContent(), 'Navigation sample 1');
  assert.ok(await match.evaluate(node => {
    const active = node.getBoundingClientRect();
    const viewport = node.closest('#thread').getBoundingClientRect();
    return active.top >= viewport.top && active.bottom <= viewport.bottom;
  }));
  assert.ok(await query.evaluate(node => node === document.activeElement));
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 375);

  await page.locator('#sender-filter').selectOption({ label: 'Relay Watch' });
  assert.equal(await count.textContent(), '0 matches');
  assert.equal(await next.isDisabled(), true);
  assert.equal(await match.count(), 0);
  await page.locator('#sender-filter').selectOption('all');
  assert.equal(await count.textContent(), '61 of 61');
  assert.equal(await match.textContent(), 'Navigation sample 61');
  assert.equal(await thread.getByText('Navigation sample 1', { exact: true }).count(), 0);
  await page.getByRole('button', { name: 'Show rooms' }).click();
  await page.locator('#lock-app').click();
  assert.equal(await query.inputValue(), '');
  assert.equal(await count.textContent(), '');
  assert.equal(await match.count(), 0);
});

test('live message arrivals preserve the current search match and offer a jump to latest', { timeout: 45_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const send = createWebClient(author.db, author.context.enrollment);
  function submit(requestId, text) {
    return send('send', { alias, requestId, type: 'text/plain', text, attachments: [] });
  }
  const original = 'History sample one\n' + 'Earlier conversation\n'.repeat(70);
  assert.equal((await submit('history-navigation-one', original)).status, 'accepted');
  const page = await tab(t);
  await page.clock.install();
  await page.goto(await web(t, reviewer.state));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  const thread = page.locator('#thread');
  const originalMessage = thread.locator('.message-body').filter({ hasText: 'History sample one' });
  await originalMessage.waitFor();
  await thread.evaluate(node => { node.scrollTop = 0; });
  await page.getByRole('button', { name: 'Jump to latest messages', exact: true }).waitFor();

  assert.equal((await submit('history-navigation-two', 'History sample two')).status, 'accepted');
  await page.clock.fastForward('00:11');
  const newMessages = page.getByRole('button', { name: 'New messages. Jump to latest messages', exact: true });
  await newMessages.waitFor();
  assert.equal(await thread.evaluate(node => node.scrollTop), 0);
  await newMessages.click();
  assert.ok(await thread.evaluate(node => node.scrollHeight - node.scrollTop - node.clientHeight < 2));

  await page.getByRole('button', { name: 'Search messages', exact: true }).click();
  await page.locator('#message-query').fill('History sample');
  await page.getByRole('button', { name: 'Previous search result', exact: true }).click();
  const match = thread.locator('.message[aria-current="true"] .message-body');
  assert.equal(await match.textContent(), original);
  assert.equal((await submit('history-navigation-three', 'History sample three')).status, 'accepted');
  await page.clock.fastForward('00:11');
  await thread.getByText('History sample three', { exact: true }).waitFor();
  assert.equal(await page.locator('#search-count').textContent(), '1 of 3');
  assert.equal(await match.textContent(), original);
});

test('demo preserves a quoted reply across room switches and toggles a reaction', { timeout: 45_000 }, async (t) => {
  const page = await tab(t);
  await page.goto(await web(t));
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  const thread = page.locator('#thread-content');
  const originalBody = page.locator('.message-body').filter({ hasText: 'I’ve pulled the first pass into the handoff.' });
  const original = thread.locator('.message').filter({ has: originalBody });
  await clickMessageAction(original, 'Reply');
  const replyDraft = page.locator('#reply-draft .reply-quote');
  await replyDraft.getByText('Jules Park', { exact: true }).waitFor();
  assert.match(await replyDraft.textContent(), /I’ve pulled the first pass into the handoff\./);
  const body = 'Thanks. I’ll review the handoff before the next pass.';
  const draft = page.locator('#message-input');
  await draft.fill(body);

  const rooms = page.getByRole('navigation', { name: 'Available rooms' });
  await rooms.getByRole('button', { name: /^signal-lab/ }).click();
  assert.equal(await replyDraft.isVisible(), false);
  assert.equal(await draft.inputValue(), '');
  await rooms.getByRole('button', { name: /^nightshift/ }).click();
  assert.equal(await replyDraft.isVisible(), true);
  assert.equal(await draft.inputValue(), body);
  await page.getByRole('button', { name: 'Send message' }).click();
  const reply = thread.locator('.message').filter({ hasText: body });
  const quote = reply.locator('.reply-quote');
  await quote.getByText('Jules Park', { exact: true }).waitFor();
  assert.match(await quote.textContent(), /I’ve pulled the first pass into the handoff\./);
  assert.equal(await reply.locator('.message-body').textContent(), body);
  assert.equal(await replyDraft.isVisible(), false);

  const messageCount = await thread.locator('.message').count();
  await clickMessageAction(original, 'React');
  await original.locator('.reaction-option').filter({ hasText: '👍' }).click();
  const chip = original.locator('.reaction-chip[aria-pressed="true"]').filter({ hasText: '👍' });
  await chip.waitFor();
  assert.match(await chip.textContent(), /1/);
  assert.equal(await thread.locator('.message').count(), messageCount);
  await chip.click();
  await original.locator('.reaction-chip').waitFor({ state: 'hidden' });
  assert.equal(await thread.locator('.message').count(), messageCount);
});

test('demo filters pins by sender and jumps from the shared files gallery', { timeout: 45_000 }, async t => {
  const page = await tab(t);
  await page.goto(await web(t));
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  const thread = page.locator('#thread-content');
  const message = thread.locator('.message').filter({ hasText: 'I’ve pulled the first pass into the handoff.' });
  await clickMessageAction(message, 'Pin message');
  await message.getByText('Pinned', { exact: true }).waitFor();

  await page.getByRole('button', { name: 'Search messages', exact: true }).click();
  const filter = page.locator('#message-filter');
  const sender = page.locator('#sender-filter');
  const query = page.locator('#message-query');
  const option = await sender.locator('option').first().elementHandle();
  await filter.selectOption('pinned');
  assert.ok(await option.evaluate(node => node.isConnected));
  await sender.selectOption({ label: 'Jules Park' });
  await query.fill('north-ridge-handoff.md');
  assert.equal(await thread.locator('.message').count(), 1);
  assert.equal(await message.count(), 1);
  await sender.selectOption({ label: 'Inés Vale' });
  assert.equal(await thread.locator('.message').count(), 0);
  await sender.selectOption({ label: 'Jules Park' });
  await clickMessageAction(message, 'Unpin message');
  assert.equal(await thread.locator('.message').count(), 0);
  await filter.selectOption('files');
  assert.equal(await message.count(), 1);

  await page.locator('#open-gallery').click();
  const gallery = page.locator('#gallery-dialog');
  const items = gallery.locator('.gallery-item');
  await gallery.waitFor();
  assert.equal(await items.count(), 1);
  await gallery.locator('#gallery-filter').selectOption('images');
  assert.equal(await items.count(), 0);
  await gallery.locator('#gallery-filter').selectOption('other');
  await gallery.locator('#gallery-query').fill('no such attachment');
  assert.equal(await items.count(), 0);
  await gallery.locator('#gallery-query').fill('handoff');
  await items.getByRole('button', { name: 'Download north-ridge-handoff.md', exact: true }).waitFor();
  await items.locator('.gallery-caption').click();
  await gallery.waitFor({ state: 'hidden' });
  await message.waitFor();
  assert.equal(await message.evaluate(node => node === document.activeElement), true);
});

test('demo fits the mobile inbox and task sheet above the keyboard without constraining zoom', async t => {
  await checkMobileKeyboard(t, await tab(t));
});

test('WebKit fits the mobile keyboard and restores focus after dismissing message actions', {
  skip: !existsSync(webkit.executablePath()) && 'Install Playwright WebKit for Safari coverage',
}, async t => {
  const page = await webkitTab(t);
  if (!page) return;
  await checkMobileKeyboard(t, page);
  await page.locator('#close-tasks').click();
  const trigger = page.locator('.message-actions-toggle').last();
  await trigger.click();
  const sheet = page.locator('#message-actions-dialog');
  await sheet.waitFor();
  await page.keyboard.press('Escape');
  await sheet.waitFor({ state: 'hidden' });
  assert.ok(await trigger.evaluate(node => node === document.activeElement));
  await trigger.click();
  await sheet.getByRole('button', { name: 'Reply', exact: true }).click();
  assert.ok(await page.locator('#message-input').evaluate(node => node === document.activeElement));
});

async function checkMobileKeyboard(t, page) {
  await page.setViewportSize({ width: 375, height: 760 });
  await page.goto(await web(t));
  const input = page.locator('#message-input');
  await input.focus();
  const resize = (height, offsetTop, scale) => page.evaluate(values => {
    for (const [key, value] of Object.entries(values)) {
      Object.defineProperty(visualViewport, key, { configurable: true, value });
    }
    Object.defineProperty(visualViewport, 'pageTop', { configurable: true, get: () => scrollY + visualViewport.offsetTop });
    visualViewport.dispatchEvent(new Event('resize'));
  }, { height, offsetTop, scale });
  await resize(380, 20, 1);
  const fits = node => {
    const { top, bottom } = node.getBoundingClientRect();
    const { offsetTop, height } = visualViewport;
    return top >= offsetTop && bottom <= offsetTop + height;
  };
  assert.ok(await input.evaluate(fits));
  await resize(220, 0, 1);
  assert.ok(await input.evaluate(fits));
  for (const height of [-20, 0]) {
    await resize(height, 20, 1);
    assert.equal((await page.locator('#app').boundingBox()).height, 220);
  }
  await resize(380, 20, 1);

  await page.evaluate(() => {
    const spacer = document.createElement('div');
    spacer.id = 'keyboard-scroll-spacer';
    spacer.style.cssText = 'position: absolute; top: 100vh; width: 1px; height: 100px';
    document.body.append(spacer);
    window.scrollTo(0, 70);
    visualViewport.dispatchEvent(new Event('scroll'));
  });
  assert.equal(await page.evaluate(() => visualViewport.pageTop), 90);
  const header = page.locator('#main .thread-header');
  for (const control of [header, input, page.locator('#send')]) {
    assert.ok(await control.evaluate(fits), `${control} should fit after the page scrolls`);
  }
  await resize(760, 20, 1);
  assert.equal(await header.evaluate(node => node.getBoundingClientRect().top), 20);
  await resize(380, 20, 2);
  assert.ok(await page.locator('#app').evaluate(node => {
    const { top, height } = node.getBoundingClientRect();
    return top + scrollY === 0 && height === 760;
  }));

  await page.evaluate(() => {
    document.querySelector('#keyboard-scroll-spacer').remove();
    window.scrollTo(0, 0);
  });
  await resize(380, 20, 1);
  await openMobileRoomTasks(page);
  await page.locator('#task-query').focus();
  assert.ok(await page.locator('#tasks-dialog').evaluate(fits));
  await resize(760, 0, 1);
  assert.equal((await page.locator('#app').boundingBox()).y, 0);
}

test('demo keeps an expanded task thread usable after rotating to landscape', async t => {
  await checkLandscapeTask(t, await tab(t));
});

test('WebKit keeps an expanded task thread usable after rotating to landscape', {
  skip: !existsSync(webkit.executablePath()) && 'Install Playwright WebKit for Safari coverage',
}, async t => {
  const page = await webkitTab(t);
  if (page) await checkLandscapeTask(t, page);
});

async function checkLandscapeTask(t, page) {
  const desktop = page.viewportSize();
  await page.setViewportSize({ width: 375, height: 760 });
  await page.goto(await web(t));
  const draft = page.locator('#message-input');
  const send = page.locator('#send');
  const tasks = page.locator('#tasks-dialog');
  const description = 'Compare the ridge calibration logs';
  await openMobileRoomTasks(page);
  await tasks.locator('#new-task').click();
  await page.locator('#task-to').selectOption({ label: 'Jules Park' });
  await page.locator('#show-composer-options').click();
  await page.locator('#task-priority').selectOption('high');
  await page.locator('#show-composer-options').click();
  await draft.fill(description);
  await send.click();
  await openMobileRoomTasks(page);
  await tasks.getByRole('button', { name: `View task: ${description}`, exact: true }).click();
  const detail = page.locator('#task-detail');
  await detail.locator('summary').click();
  await detail.locator('#task-context').getByText(description, { exact: true }).waitFor();

  await page.setViewportSize({ width: 844, height: 326 });
  assert.ok(await detail.evaluate(node => node.open));
  for (const control of [draft, send]) {
    const { x, y, width, height } = await control.boundingBox();
    assert.ok(x >= 0 && x + width <= 844 && y >= 0 && y + height <= 326, `${control} should fit in landscape`);
  }
  const thread = page.locator('#thread');
  const detailBox = await detail.boundingBox();
  const threadBox = await thread.boundingBox();
  assert.ok(detailBox.x + detailBox.width <= threadBox.x, 'Task details should sit beside the thread in landscape');
  const message = thread.getByText(description, { exact: true });
  assert.ok(await message.evaluate(node => {
    const viewport = node.closest('#thread').getBoundingClientRect();
    const { top, bottom } = node.getBoundingClientRect();
    return viewport.height >= 100 && top >= viewport.top && bottom <= viewport.bottom;
  }), 'The assignment should be readable in the thread');

  await page.setViewportSize(desktop);
  assert.ok(await detail.evaluate(node => node.open));
  const inputBox = await draft.boundingBox();
  const sendBox = await send.boundingBox();
  assert.ok(sendBox.y >= inputBox.y + inputBox.height, 'Desktop keeps the controls below the input');
}

test('demo composes and searches room tasks and clears the task view on lock', { timeout: 45_000 }, async (t) => {
  const page = await tab(t);
  const desktop = page.viewportSize();
  await page.setViewportSize({ width: 320, height: 740 });
  await page.goto(await web(t));
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  const open = page.locator('#open-tasks');
  const dialog = page.locator('#tasks-dialog');
  const filter = dialog.locator('#task-filter');
  const query = dialog.locator('#task-query');
  const cards = dialog.locator('button.task-card');
  const description = 'Compare the ridge calibration logs';
  const card = cards.filter({ hasText: description });
  const draft = page.locator('#message-input');
  const send = page.locator('#send');

  await openMobileRoomTasks(page);
  assert.ok(await dialog.evaluate(node => {
    const { left, right, bottom } = node.getBoundingClientRect();
    return left >= 0 && right <= window.innerWidth && bottom === window.innerHeight && node.scrollWidth <= node.clientWidth;
  }));
  const close = dialog.locator('#close-tasks');
  assert.equal(await close.evaluate(node => node === document.activeElement), true);
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#more-room-actions').evaluate(node => node === document.activeElement), true);
  await openMobileRoomTasks(page);
  await dialog.locator('#new-task').click();
  await dialog.waitFor({ state: 'hidden' });
  await page.locator('#task-to').selectOption({ label: 'Jules Park' });
  await draft.fill(' \n ');
  assert.equal(await send.isDisabled(), true);
  await draft.fill(description);
  await send.click();

  await openMobileRoomTasks(page);
  await filter.selectOption('open');
  await card.waitFor();
  await filter.selectOption('mine');
  assert.equal(await card.count(), 0);
  await filter.selectOption('open');
  await query.fill('missing from calibration logs');
  assert.equal(await cards.count(), 0);
  await query.fill('RIDGE CALIBRATION');
  assert.equal(await cards.count(), 1);
  await card.click();
  const focus = page.locator('#thread-focus');
  await focus.waitFor();
  const detail = page.locator('#task-detail');
  await detail.locator('summary').click();
  await detail.locator('#task-context').getByText(description, { exact: true }).waitFor();
  await page.locator('#thread-content .message-body').filter({ hasText: description }).waitFor();

  await page.setViewportSize(desktop);
  const rooms = page.getByRole('navigation', { name: 'Available rooms' });
  await rooms.getByRole('button', { name: /^signal-lab/ }).click();
  await focus.waitFor({ state: 'hidden' });
  assert.equal(await detail.isVisible(), false);
  assert.ok(!(await detail.textContent()).includes(description));
  await open.click();
  await query.fill(description);
  assert.equal(await card.count(), 0);
  await dialog.locator('#close-tasks').click();
  await dialog.waitFor({ state: 'hidden' });
  await rooms.getByRole('button', { name: /^nightshift/ }).click();
  await open.click();
  await filter.selectOption('all');
  await query.fill(description);
  await card.click();
  assert.equal(await detail.evaluate(node => node.open), false);
  await page.locator('#lock-app').click();
  await focus.waitFor({ state: 'hidden' });
  assert.ok(!(await detail.textContent()).includes(description));
  assert.equal(await dialog.isVisible(), false);
  assert.equal(await cards.count(), 0);
  assert.equal(await query.inputValue(), '');
});

test('demo assigns and reassigns tasks with priorities, UTC deadlines, and dependencies', { timeout: 45_000 }, async (t) => {
  const page = await browser.newPage({ timezoneId: 'America/Los_Angeles', viewport: { width: 360, height: 740 } });
  page.setDefaultTimeout(15_000);
  t.after(() => page.close());
  await page.clock.setFixedTime(new Date('2026-12-22T00:30:00Z'));
  await page.goto(await web(t));
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  assert.equal(await page.evaluate(() => new Date().getDate()), 21);
  const dialog = page.locator('#tasks-dialog');
  const newTask = dialog.locator('#new-task');
  const filter = dialog.locator('#task-filter');
  const assignTo = page.locator('#task-to');
  const due = page.getByRole('textbox', { name: 'Due date (UTC)', exact: true });
  const input = page.locator('#message-input');
  const send = page.locator('#send');
  const options = page.locator('#show-composer-options');
  const prior = 'Collect the receiver logs';
  const description = 'Review the receiver logs';

  await openMobileRoomTasks(page);
  await newTask.click();
  await assignTo.selectOption({ label: 'Jules Park' });
  assert.equal(await due.isVisible(), false);
  await input.fill(prior);
  await input.press('Tab');
  assert.equal(await options.evaluate(node => node === document.activeElement), true);
  await options.press('Enter');
  assert.equal(await due.getAttribute('type'), 'text');
  await due.fill('2026-02-30');
  await options.click();
  await send.click();
  await page.locator('#task-options-error').filter({ hasText: 'Enter a valid UTC due date in YYYY-MM-DD format.' }).waitFor();
  assert.equal(await due.evaluate(node => node === document.activeElement), true);
  assert.equal(await input.inputValue(), prior);
  await due.fill('2026-12-22');
  assert.equal(await page.locator('#task-options-error').textContent(), '');
  await send.click();

  await openMobileRoomTasks(page);
  const priorCard = dialog.getByRole('button', { name: `View task: ${prior}`, exact: true });
  await priorCard.getByText('Due today · 2026-12-22 UTC', { exact: true }).waitFor();
  await newTask.click();
  await page.setViewportSize({ width: 568, height: 300 });
  await options.click();
  assert.ok((await due.boundingBox()).height >= 44);
  await page.locator('#task-priority').selectOption('urgent');
  await due.fill('2026-12-21');
  await page.locator('#task-after').selectOption({ label: prior });
  await assignTo.selectOption({ label: 'Inés Vale' });
  await input.fill(description);
  await options.click();
  await send.click();
  await page.setViewportSize({ width: 360, height: 740 });

  await openMobileRoomTasks(page);
  const card = dialog.getByRole('button', { name: `View task: ${description}`, exact: true });
  await card.getByText('Urgent priority', { exact: true }).waitFor();
  await card.getByText('Overdue · 2026-12-21 UTC', { exact: true }).waitFor();
  await card.getByText(`Waiting on ${prior}`, { exact: true }).waitFor();
  for (const option of ['priority', 'overdue', 'blocked']) {
    await filter.selectOption(option);
    assert.equal(await card.count(), 1);
    assert.equal(await priorCard.count(), 0);
  }
  await card.click();
  const summary = page.locator('#thread-content .task-summary-button');
  await summary.getByText('Urgent priority', { exact: true }).waitFor();
  await summary.getByText(`Waiting on ${prior}`, { exact: true }).waitFor();

  await page.getByRole('button', { name: 'Reassign task', exact: true }).click();
  const reassign = page.getByRole('combobox', { name: 'Reassign to', exact: true });
  await reassign.waitFor();
  assert.equal(await page.locator('#task-options').isVisible(), false);
  assert.equal(await page.locator('#task-status').isVisible(), false);
  assert.equal(await reassign.locator('option').filter({ hasText: 'Inés Vale' }).count(), 0);
  const note = 'Hand off the review to Relay Watch';
  await input.fill(note);
  assert.equal(await send.isDisabled(), true);
  await reassign.selectOption({ label: 'Relay Watch' });
  await send.click();
  await summary.getByText('Task for @relay-watch', { exact: true }).waitFor();
  await page.locator('#task-detail summary').click();
  await page.locator('#task-context').getByText('Latest update · ' + note).waitFor();
  await page.locator('#task-context strong').filter({ hasText: '@relay-watch' }).waitFor();
  await summary.getByText('Assigned', { exact: true }).waitFor();
  await summary.getByText('Urgent priority', { exact: true }).waitFor();

  await page.getByRole('button', { name: 'Back to room' }).click();
  await openMobileRoomTasks(page);
  await card.getByText('Mira Chen → @relay-watch', { exact: true }).waitFor();
  await card.getByText('Overdue · 2026-12-21 UTC', { exact: true }).waitFor();
  await card.click();
  const thread = page.locator('#thread-content');
  await thread.getByText(description, { exact: true }).waitFor();
  await thread.getByText(note, { exact: true }).waitFor();
  await summary.getByText(`Waiting on ${prior}`, { exact: true }).waitFor();

  await page.getByRole('button', { name: 'Back to room' }).click();
  const dueField = page.locator('#task-due');
  const error = page.locator('#task-options-error');
  for (const action of ['cancel-task', 'lock-app']) {
    await openMobileRoomTasks(page);
    await newTask.click();
    await assignTo.selectOption({ label: 'Jules Park' });
    await input.fill('Check invalid task option cleanup');
    await options.click();
    await dueField.fill('2026-02-30');
    await options.click();
    await send.click();
    assert.equal(await dueField.getAttribute('aria-invalid'), 'true');
    if (action === 'lock-app') await page.locator('#show-rooms').click();
    await page.locator('#' + action).click();
    assert.equal(await error.textContent(), '');
    assert.equal(await dueField.getAttribute('aria-invalid'), null);
    if (action === 'cancel-task') await input.fill('');
  }
});

test('demo pages earlier replies in a reopened long thread without gaps', { timeout: 45_000 }, async (t) => {
  const page = await tab(t);
  await page.goto(await web(t));
  const input = page.locator('#message-input');
  const thread = page.locator('#thread-content');
  const bodies = thread.locator('.message-body');
  const original = 'Discuss the release notes';
  const root = thread.locator('.message').filter({ has: page.locator('.message-body').filter({ hasText: original }) });
  const replies = Array.from({ length: 61 }, (_, index) => `Release note reply ${index + 1}`);

  await page.click('#open-tasks');
  await page.click('#new-task');
  await page.selectOption('#task-to', { label: 'Jules Park' });
  await input.fill(original);
  await input.press('Enter');
  await clickMessageAction(root, 'View thread');
  for (const reply of replies) {
    await input.fill(reply);
    await input.press('Enter');
  }
  await bodies.filter({ hasText: replies.at(-1) }).waitFor();
  await page.getByRole('button', { name: 'Back to room' }).click();
  await root.getByRole('button', { name: '61 replies', exact: true }).click();

  const earlier = thread.getByRole('button', { name: 'Show earlier messages', exact: true });
  await earlier.waitFor();
  assert.deepEqual(await bodies.allTextContents(), replies.slice(-60));
  assert.equal(await page.locator('#task-title').innerText(), original);
  await earlier.click();
  assert.deepEqual(await bodies.allTextContents(), [original, ...replies]);
  assert.equal(await earlier.count(), 0);
});

test('live inbox restores a rejected assignment with its task draft intact', { timeout: 45_000 }, async (t) => {
  const [author] = await fixture(t);
  const page = await tab(t);
  await page.goto(await web(t, author.state));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  await page.locator('#open-tasks').click();
  await page.locator('#new-task').click();
  const assignee = page.getByRole('combobox', { name: 'Assign to' });
  const input = page.locator('#message-input');
  const description = 'Check the reviewed draft';
  const wireText = `@reviewer [task:assigned priority=high due=2026-12-30]\n${description}`;
  await assignee.selectOption({ label: 'reviewer' });
  await input.fill(description);
  const options = page.locator('#show-composer-options');
  const priority = page.locator('#task-priority');
  const due = page.locator('#task-due');
  await options.click();
  await priority.selectOption('high');
  await due.fill('2026-12-30');
  await options.click();

  await page.route('**/api/send', route => route.fulfill({
    status: 400, json: { error: 'Check the message format and retry.' },
  }), { times: 1 });
  const send = page.locator('#send');
  const [rejected] = await Promise.all([page.waitForResponse('**/api/send'), send.click()]);
  assert.equal(rejected.status(), 400);
  assert.equal(rejected.request().postDataJSON().text, wireText);
  await page.getByRole('button', { name: 'Restore draft', exact: true }).click();
  assert.ok(await assignee.isVisible());
  assert.equal(await assignee.inputValue(), 'reviewer');
  assert.equal(await input.inputValue(), description);
  assert.equal(await due.isVisible(), false);
  await options.click();
  assert.equal(await priority.inputValue(), 'high');
  assert.equal(await due.inputValue(), '2026-12-30');

  const [accepted] = await Promise.all([page.waitForResponse('**/api/send'), send.click()]);
  assert.equal(accepted.request().postDataJSON().text, wireText);
  assert.equal((await accepted.json()).status, 'accepted');
});

test('composer options stay reachable by keyboard at narrow and short viewport sizes', { timeout: 45_000 }, async (t) => {
  const page = await tab(t);
  await page.setViewportSize({ width: 320, height: 440 });
  await page.goto(await web(t));
  const draft = page.locator('#message-input');
  const options = page.locator('#show-composer-options');
  const attach = page.getByRole('button', { name: 'Attach files' });
  const json = page.getByRole('button', { name: 'Compose JSON' });
  const ttl = page.getByRole('combobox', { name: 'Message expiration' });
  const send = page.getByRole('button', { name: 'Send message' });
  await draft.fill('A narrow composer draft');
  await page.keyboard.press('Tab');
  assert.equal(await options.evaluate(node => node === document.activeElement), true);
  assert.equal(await attach.isVisible(), false);
  await page.keyboard.press('Enter');
  for (const control of [options, attach, json, ttl, send]) {
    const { x, width, height } = await control.boundingBox();
    assert.ok(width >= 44 && height >= 44 && x >= 0 && x + width <= 320);
  }
  await page.keyboard.press('Tab');
  assert.equal(await attach.evaluate(node => node === document.activeElement), true);
  await page.keyboard.press('Escape');
  assert.equal(await options.evaluate(node => node === document.activeElement), true);
  assert.equal(await attach.isVisible(), false);
  await page.keyboard.press('Space');
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), attach.press('Enter')]);
  await chooser.setFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('Draft notes') });
  await page.getByRole('button', { name: 'Remove notes.txt' }).waitFor();
  assert.equal(await attach.isVisible(), false);
  assert.equal(await draft.inputValue(), 'A narrow composer draft');
  assert.equal(await page.locator('#composer-privacy').isVisible(), true);

  await page.setViewportSize({ width: 740, height: 360 });
  const inputBox = await draft.boundingBox();
  const sendBox = await send.boundingBox();
  assert.ok(inputBox.x + inputBox.width <= sendBox.x && sendBox.y < inputBox.y + inputBox.height);
  await send.click();
  await page.locator('#thread-content .message').filter({ hasText: 'A narrow composer draft' })
    .getByText('notes.txt', { exact: true }).waitFor();
});

test('a draft stays blocked until rejected attachments are dismissed', { timeout: 45_000 }, async (t) => {
  const page = await tab(t);
  await page.goto(await web(t));
  await page.getByRole('heading', { name: 'nightshift', exact: true, level: 1 }).waitFor();
  const draft = page.locator('#message-input');
  const send = page.getByRole('button', { name: 'Send message' });
  const picker = page.locator('#file-input');
  const warning = page.locator('#attachment-error');
  const file = (name, contents) => ({ name, mimeType: 'text/plain', buffer: Buffer.from(contents) });
  await picker.setInputFiles([
    file('draft.txt', 'Original file'), file('draft.txt', 'Rejected duplicate'),
    file('too-large.txt', Buffer.alloc(96 * 1024 + 1)),
  ]);
  await warning.getByText('Attachment names must be unique.', { exact: false }).waitFor();
  assert.match(await warning.textContent(), /totaling no more than 96 KB/);
  await draft.fill('Review my draft');
  await picker.setInputFiles(file('notes.txt', 'Accepted after the rejection'));
  assert.equal(await send.isDisabled(), true);
  await draft.press('Enter');
  await page.locator('#composer').evaluate((form) => form.requestSubmit());

  const rooms = page.getByRole('navigation', { name: 'Available rooms' });
  await rooms.getByRole('button', { name: /^signal-lab/ }).click();
  assert.equal(await warning.isVisible(), false);
  await rooms.getByRole('button', { name: 'nightshift' }).click();
  assert.equal(await draft.inputValue(), 'Review my draft');
  assert.equal(await warning.isVisible(), true);
  assert.equal(await send.isDisabled(), true);
  assert.equal(await page.locator('#thread-content').getByText('Review my draft', { exact: true }).count(), 0);

  await page.getByRole('button', { name: 'Continue without rejected files' }).click();
  assert.equal(await warning.isVisible(), false);
  await send.click();
  const sent = page.locator('#thread-content .message').filter({ hasText: 'Review my draft' });
  await sent.getByText('draft.txt', { exact: true }).waitFor();
  await sent.getByText('notes.txt', { exact: true }).waitFor();
  assert.equal(await sent.locator('.attachment-list .file-card').count(), 2);
});

test('live inbox retries the same attachment selection after a busy response', { timeout: 45_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const page = await tab(t);
  await page.clock.install();
  await page.goto(await web(t, reviewer.state));
  await Promise.all([
    page.waitForResponse('**/api/inbox'),
    page.getByRole('button', { name: 'Continue to inbox' }).click(),
  ]);
  await page.locator('#open-settings').click();
  await page.locator('#review-files').check();
  await page.locator('#close-settings').click();

  const body = 'Choose one file from this delivery';
  const bytes = Buffer.alloc(512 * 1024, 0xb5);
  const send = createWebClient(author.db, author.context.enrollment);
  const receipt = await send('send', {
    alias, requestId: 'individual-browser-files', type: 'text/plain', text: body,
    attachments: [
      { name: 'kept.bin', data: bytes.toString('base64url') },
      { name: 'skipped.bin', data: Buffer.alloc(bytes.length, 0xa6).toString('base64url') },
    ],
  });
  assert.equal(receipt.status, 'accepted');
  await page.clock.fastForward('00:11');

  const choices = page.locator('#file-choices');
  await choices.getByRole('checkbox', { name: /kept\.bin/ }).check();
  const skipped = choices.getByRole('checkbox', { name: /skipped\.bin/ });
  await skipped.uncheck();
  const message = page.locator('#thread-content .message').filter({ hasText: body });
  assert.equal(await message.count(), 0);
  await page.route('**/api/inbox', route => route.fulfill({ status: 409, json: { error: 'Busy' } }), { times: 1 });
  const busy = page.waitForResponse('**/api/inbox');
  await page.getByRole('button', { name: 'Retrieve selected files', exact: true }).click();
  const response = await busy;
  assert.equal(response.status(), 409);
  const selection = response.request().postDataJSON();
  assert.match(selection.decline, /:01$/);
  await page.getByText('Inbox busy · retrying', { exact: true }).waitFor();
  assert.equal(await skipped.isChecked(), false);
  const retry = page.waitForRequest('**/api/inbox');
  await page.clock.fastForward('00:11');
  assert.deepEqual((await retry).postDataJSON(), selection);
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    message.getByRole('button', { name: 'Download kept.bin', exact: true }).click(),
  ]);
  assert.equal(download.suggestedFilename(), 'kept.bin');
  assert.deepEqual(await readFile(await download.path()), bytes);
  assert.equal(await message.locator('.file-card').count(), 1);
  assert.equal(await choices.isVisible(), false);
});

test('live inbox resolves encrypted replies and tracks reactions by authenticated sender', { timeout: 45_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  await refill(author.db, author.context);
  const send = createWebClient(author.db, author.context.enrollment);
  async function submit(requestId, type, text) {
    const receipt = await send('send', { alias, requestId, type, text });
    assert.equal(receipt.status, 'accepted');
    return receipt;
  }
  const originalText = 'Verified original message';
  const { msg_id, seq } = await submit('conversation-original', 'text/plain', originalText);
  const target = [author.context.enrollment.proof.grant.instanceId, msg_id, seq].join(':');
  const replyText = 'Reply to the original';
  await submit('conversation-reply', 'text/plain', `[reply:${target}]\n${replyText}`);
  const reaction = { darkband: 'reaction/v1', target, emoji: '👍', active: true };
  await submit('conversation-add', 'application/json', JSON.stringify(reaction));
  const claimedActor = { ...reaction, active: false, sender_instance: reviewer.context.enrollment.proof.grant.instanceId };
  await submit('conversation-claimed-actor', 'application/json', JSON.stringify(claimedActor));

  const page = await tab(t);
  await page.clock.install();
  await page.goto(await web(t, reviewer.state));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  const thread = page.locator('#thread-content');
  const message = (body) => thread.locator('.message').filter({
    has: page.locator('.message-body').getByText(body, { exact: true }),
  });
  const original = message(originalText);
  const quote = message(replyText).locator('.reply-quote');
  await quote.getByText(originalText, { exact: true }).waitFor();
  assert.equal(await quote.locator('strong').textContent(), 'author');
  const raw = thread.locator('pre');
  await raw.waitFor();
  assert.deepEqual(JSON.parse(await raw.textContent()), claimedActor);

  const chip = (count, pressed) => original.locator(`.reaction-chip[aria-pressed="${pressed}"]`)
    .filter({ hasText: `👍 ${count}` });
  const pendingSend = Promise.withResolvers();
  await page.route('**/api/send', route => pendingSend.resolve(route), { times: 1 });
  await chip(1, false).click();
  const route = await pendingSend.promise;
  try {
    assert.equal(await thread.locator('.message').count(), 3);
    assert.equal(await raw.count(), 1);
  } finally {
    await route.continue();
  }
  await chip(2, true).waitFor();
  await submit('conversation-remove', 'application/json', JSON.stringify({ ...reaction, active: false }));
  await page.clock.fastForward('00:11');
  await chip(1, true).click();
  await original.locator('.reaction-chip').waitFor({ state: 'hidden' });
  assert.equal(await thread.locator('.message').count(), 3);
});

test('live task threads include nested replies and accept status only from the assignee', { timeout: 45_000 }, async (t) => {
  const [author, reviewer, tester] = await fixture(t, { members: 3 });
  await refill(author.db, author.context);
  await refill(tester.db, tester.context);
  async function submit(agent, requestId, text) {
    const send = createWebClient(agent.db, agent.context.enrollment);
    const receipt = await send('send', { alias, requestId, type: 'text/plain', text });
    assert.equal(receipt.status, 'accepted');
    return [agent.context.enrollment.proof.grant.instanceId, receipt.msg_id, receipt.seq].join(':');
  }
  const description = 'Review the final charts';
  const openDescription = 'Check the figures in the appendix';
  const after = 'A'.repeat(22) + ':' + 'B'.repeat(21) + 'A:99';
  await submit(author, 'dashboard-open-assignment', `@tester [task:assigned]\n${openDescription}`);
  const target = await submit(author, 'dashboard-assignment', `@reviewer [task:assigned priority=high due=2025-01-03 after=${after}]\n${description}`);
  const reply = await submit(author, 'dashboard-discussion', `[reply:${target}]\nThe charts are in the handoff.`);
  const nested = 'The appendix has the raw figures.';
  await submit(tester, 'dashboard-nested', `[reply:${reply}]\n${nested}`);
  await submit(tester, 'dashboard-forged-update', `[reply:${target}]\n@author [task:completed]\nI am not the assignee.`);
  const unrelated = 'Unrelated room conversation';
  await submit(author, 'dashboard-unrelated', unrelated);

  const page = await tab(t);
  await page.clock.install({ time: new Date('2025-01-01T23:59:00Z') });
  await page.addInitScript(() => {
    window.alerts = [];
    window.Notification = class {
      static permission = 'granted';
      constructor(title, options) { window.alerts.push(options.body); }
      close() {}
    };
  });
  await page.goto(await web(t, reviewer.state));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  const thread = page.locator('#thread-content');
  const message = (text) => thread.locator('.message').filter({
    has: page.locator('.message-body').filter({ hasText: text }),
  });
  const focus = page.locator('#thread-focus');
  const exit = page.locator('#exit-thread');
  await clickMessageAction(message(unrelated), 'View thread');
  await focus.waitFor();
  assert.equal(await message(description).count(), 0);
  await exit.click();

  const open = page.locator('#open-tasks');
  const dialog = page.locator('#tasks-dialog');
  const filter = dialog.locator('#task-filter');
  const card = dialog.locator('button.task-card').filter({ hasText: description });
  const reminder = page.locator('#task-reminder');
  const mobileActions = page.locator('#more-room-actions');
  assert.equal(await reminder.isVisible(), false);
  await page.locator('#open-settings').click();
  await page.locator('#notify-inbox').check();
  await page.locator('#close-settings').click();
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.clock.fastForward('01:01');
  await reminder.waitFor();
  assert.equal(await reminder.textContent(), '1');
  assert.equal(await mobileActions.getAttribute('data-task-reminder'), '1');
  assert.match(await mobileActions.getAttribute('aria-label'), /1 of my tasks due soon or overdue/);
  assert.deepEqual(await page.evaluate(() => window.alerts), ['Task reminder']);
  await page.evaluate(() => {
    delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await open.click();
  await filter.selectOption('due');
  await card.getByText('Dependency unavailable').waitFor();
  await filter.selectOption('blocked');
  await card.waitFor();
  await filter.selectOption('closed');
  assert.equal(await card.count(), 0);
  await filter.selectOption('mine');
  await card.click();
  await focus.waitFor();
  await message(description).waitFor();
  await message(nested).waitFor();
  assert.equal(await message(unrelated).count(), 0);

  const draft = page.locator('#message-input');
  async function sendFromThread(text, wireText) {
    await draft.fill(text);
    const [response] = await Promise.all([page.waitForResponse('**/api/send'), page.locator('#send').click()]);
    assert.equal(response.request().postDataJSON().text, `[reply:${target}]\n${wireText}`);
    assert.equal((await response.json()).status, 'accepted');
    await message(text).waitFor();
  }
  const discussion = 'I will check the figures first.';
  await sendFromThread(discussion, discussion);

  const update = message(description).getByRole('button', { name: 'Update task', exact: true });
  await update.click();
  await page.locator('#task-status').selectOption('completed');
  const note = 'The figures match the report.';
  const pendingCompletion = Promise.withResolvers();
  await page.route('**/api/send', route => pendingCompletion.resolve(route), { times: 1 });
  const completed = sendFromThread(note, `@author [task:completed]\n${note}`);
  const route = await pendingCompletion.promise;
  try {
    assert.equal(await update.isDisabled(), true);
    assert.equal(await message(description).locator('[data-status="assigned"]').count(), 1);
  } finally {
    await route.continue();
    await completed;
  }
  await update.waitFor({ state: 'detached' });
  await reminder.waitFor({ state: 'hidden' });
  assert.equal(await mobileActions.getAttribute('data-task-reminder'), null);
  await message(description).locator('[data-status="completed"]').waitFor();
  await page.locator('#task-detail-status [data-status="completed"]').waitFor();
  assert.equal(await message(description).getByText(/Dependency|Waiting on/).count(), 0);
  assert.equal(await message(note).count(), 1);
  await exit.click();
  await message(unrelated).waitFor();
  await open.click();
  await filter.selectOption('all');
  await dialog.getByRole('region', { name: 'Open tasks', exact: true }).getByText(openDescription, { exact: true }).waitFor();
  await dialog.getByRole('region', { name: 'Closed tasks', exact: true }).locator('button.task-card').filter({ hasText: description }).waitFor();
  assert.deepEqual(await dialog.locator('.task-card .task-description').allTextContents(), [openDescription, description]);
  await filter.selectOption('closed');
  await card.waitFor();
  assert.equal(await card.getByText(/Dependency|Waiting on/).count(), 0);
  await filter.selectOption('open');
  assert.equal(await card.count(), 0);

  await filter.selectOption('closed');
  const query = dialog.locator('#task-query');
  await query.fill(description);
  await card.waitFor();
  await page.clock.fastForward('10:01');
  await page.getByText(/Inbox locked after 10 minutes of inactivity/).waitFor();
  assert.equal(await dialog.isVisible(), false);
  assert.equal(await card.count(), 0);
  assert.equal(await query.inputValue(), '');
});

test('live task due dates refresh at UTC midnight for observers', { timeout: 45_000 }, async t => {
  const [author, reviewer, tester] = await fixture(t, { members: 3 });
  await refill(tester.db, tester.context);
  const description = 'Review the published calendar';
  const send = createWebClient(author.db, author.context.enrollment);
  assert.equal((await send('send', { alias, requestId: 'observer-due-date', type: 'text/plain',
    text: `@tester [task:assigned due=2025-01-02]\n${description}` })).status, 'accepted');

  const page = await tab(t);
  await page.clock.install({ time: new Date('2025-01-02T23:59:00Z') });
  await page.addInitScript(() => {
    window.alertCount = 0;
    window.Notification = class {
      static permission = 'granted';
      constructor() { window.alertCount++; }
      close() {}
    };
  });
  await page.goto(await web(t, reviewer.state));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  const dueLabel = page.locator('#thread-content .task-meta time');
  await dueLabel.filter({ hasText: 'Due today · 2025-01-02 UTC' }).waitFor();
  await page.locator('#open-settings').click();
  await page.locator('#notify-inbox').check();
  await page.locator('#close-settings').click();
  await page.locator('#open-tasks').click();
  await page.locator('#task-filter').selectOption('overdue');
  const dialog = page.locator('#tasks-dialog');
  await dialog.getByText('No matching tasks').waitFor();
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });

  await page.clock.fastForward('01:01');
  const card = dialog.locator('.task-card').filter({ hasText: description });
  await card.getByText('Overdue · 2025-01-02 UTC', { exact: true }).waitFor();
  assert.equal(await dueLabel.textContent(), 'Overdue · 2025-01-02 UTC');
  assert.equal(await page.locator('#task-reminder').isVisible(), false);
  assert.equal(await page.evaluate(() => window.alertCount), 0);
});

test('live inbox renders literal messages, downloads exact bytes, and revokes its bearer on idle lock', { timeout: 90_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const body = '@reviewer <mark data-untrusted>Verbatim incoming message</mark>' + ' @reviewer'.repeat(100);
  // These unpadded base64url encodings have lengths congruent to 0, 2 and 3 modulo 4.
  const files = [
    Buffer.from([0, 251, 255]), Buffer.from([251]), Buffer.from([255, 238]),
    // One opaque red pixel provides a deterministic canvas assertion.
    Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==', 'base64'),
    Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>'),
  ];
  const names = ['sample-0.bin', 'sample-1.bin', 'sample-2.bin', 'red.png', 'disguised.png'];
  const attachments = files.map((bytes, index) => ({ name: names[index], data: bytes.toString('base64url') }));
  const send = createWebClient(author.db, author.context.enrollment);
  assert.equal((await send('send', { alias, requestId: 'browser-fixture', type: 'text/plain', text: body, attachments })).status, 'accepted');

  const page = await tab(t);
  await page.clock.install();
  await page.addInitScript(() => {
    const decode = window.atob;
    window.atob = (value) => {
      if (value.length % 4 !== 0) throw new Error('Expected explicitly padded base64');
      return decode.call(window, value);
    };
  });
  const url = await web(t, reviewer.state);
  const apiRequests = [];
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith('/api/')) apiRequests.push(path);
  });
  const [opened] = await Promise.all([page.waitForResponse('**/api/open'), page.goto(url)]);
  await assertLocalApiResponse(opened);
  const { token } = await opened.json();
  assert.equal(new URL(page.url()).hash, '');
  await page.getByRole('heading', { name: 'Open live inbox' }).waitFor();
  assert.equal(await page.locator('#access-identity strong').textContent(), 'reviewer');
  assert.equal(await page.locator('#access-identity .kind-badge').textContent(), 'Agent');
  const { instanceId, relay } = reviewer.context.enrollment.proof.grant;
  assert.equal(await page.locator('#access-instance').textContent(), instanceId);
  assert.equal(await page.locator('#access-relay').textContent(), relay);
  assert.equal(await page.locator('#app').isVisible(), false);
  await page.clock.fastForward('00:12');
  assert.deepEqual(apiRequests, ['/api/open', '/api/rooms']);
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  const thread = page.locator('#thread-content');
  const message = thread.locator('.message-body');
  await message.waitFor();
  assert.deepEqual(apiRequests.slice(0, 5), ['/api/open', '/api/rooms', '/api/confirm', '/api/history', '/api/inbox']);
  assert.equal(await message.textContent(), body);
  assert.equal(await thread.locator('[data-untrusted]').count(), 0);
  assert.equal(await message.locator('mark.mention').count(), 64);
  assert.equal(await message.locator('mark.mention').first().textContent(), '@reviewer');
  const input = page.locator('#message-input');
  await input.fill('Hello @aut later');
  // Check the document-only path synchronously, before the textarea event fires.
  assert.equal(await input.evaluate(field => {
    field.setSelectionRange(10, 10);
    document.dispatchEvent(new Event('selectionchange'));
    return document.querySelector('#mention-suggestions [role=option] strong')?.textContent;
  }), '@author');
  await input.fill('Hello @aut');
  await page.locator('#mention-suggestions [role=option]').filter({ hasText: '@author' }).waitFor();
  await input.press('Enter');
  assert.equal((await input.inputValue()).trim(), 'Hello @author');
  await input.fill('@ev');
  await page.locator('#mention-suggestions [role=option]').filter({ hasText: '@everyone' }).click();
  assert.equal((await input.inputValue()).trim(), '@everyone');
  await input.fill('');
  await page.locator('#mentions-toggle').click();
  assert.equal(await page.locator('#mentions-content .mention-result').count(), 1);
  assert.equal(await page.locator('#mentions-content [data-untrusted]').count(), 0);
  await page.locator('#close-mentions').click();
  assert.equal(await thread.locator('.entry-heading .kind-badge').textContent(), 'Agent');
  assert.equal(await page.locator('#profile-instance').textContent(), instanceId);
  await page.locator('#details-toggle').click();
  await page.locator('#room-security-details summary').click();
  await page.getByText('Agents only', { exact: true }).waitFor();
  await page.locator('#close-details').click();

  for (const [index, { name }] of attachments.entries()) {
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      thread.getByRole('button', { name: `Download ${name}` }).click(),
    ]);
    assert.equal(download.suggestedFilename(), name);
    assert.deepEqual(await readFile(await download.path()), files[index]);
  }
  assert.equal(await thread.getByRole('button', { name: 'Preview disguised.png', exact: true }).count(), 0);
  const openPreview = thread.getByRole('button', { name: 'Preview red.png', exact: true });
  const preview = page.locator('#preview-dialog');
  const canvas = preview.locator('#preview-canvas');
  await openPreview.click();
  await preview.waitFor();
  assert.match(await preview.locator('#preview-title').textContent(), /red\.png/);
  assert.deepEqual(await canvas.evaluate(node => [
    node.width, node.height, ...node.getContext('2d').getImageData(0, 0, 1, 1).data,
  ]), [1, 1, 255, 0, 0, 255]);
  const [imageDownload] = await Promise.all([
    page.waitForEvent('download'),
    preview.getByRole('button', { name: 'Download file', exact: true }).click(),
  ]);
  assert.equal(imageDownload.suggestedFilename(), 'red.png');
  assert.deepEqual(await readFile(await imageDownload.path()), files[3]);
  await page.keyboard.press('Escape');
  await preview.waitFor({ state: 'hidden' });

  await page.locator('#open-help').click();
  await page.getByRole('dialog', { name: 'Inbox help' }).waitFor();
  await page.getByRole('button', { name: 'Close help' }).click();
  await page.locator('#open-settings').click();
  const doctor = page.getByRole('region', { name: 'Darkband Doctor' });
  await doctor.getByText('The latest inbox check succeeded.').waitFor();
  assert.equal(await doctor.locator('#inbox-doctor-rooms').textContent(), '1');
  assert.equal(await doctor.locator('#inbox-doctor-sends').textContent(), '0');
  await page.route('**/api/inbox', route => route.fulfill({ status: 409, json: { error: 'Private server detail' } }));
  await page.clock.fastForward('00:15');
  await doctor.getByText('The inbox is busy and will retry.', { exact: false }).waitFor();
  assert.doesNotMatch(await doctor.textContent(), /Private server detail|Verbatim incoming message/);
  await page.unroute('**/api/inbox');
  await page.clock.fastForward('00:15');
  await doctor.getByText('The latest inbox check succeeded.').waitFor();
  await page.locator('#close-settings').click();
  await page.route('**/api/send', route => route.fulfill({ status: 500, json: { error: 'Send interrupted' } }));
  await input.fill('Unsent message');
  await page.locator('#send').click();
  await thread.getByText('Send interrupted').waitFor();
  await page.unroute('**/api/send');
  await page.locator('#open-settings').click();
  assert.match(await doctor.locator('#inbox-doctor-sends').textContent(), /^1\./);
  assert.doesNotMatch(await doctor.textContent(), /Send interrupted|Unsent message/);
  assert.equal(await page.locator('#idle-minutes').inputValue(), '10');
  await page.locator('#idle-minutes').selectOption('1');
  await page.getByText('Lock timer saved.').waitFor();
  await page.locator('#close-settings').click();
  const blocked = await tab(t);
  const competingUrl = await web(t, reviewer.state);
  const [conflict] = await Promise.all([blocked.waitForResponse('**/api/open'), blocked.goto(competingUrl)]);
  assert.equal(conflict.status(), 409);
  await blocked.getByText(/Another inbox is running/).waitFor();
  assert.equal(await blocked.locator('#app').isVisible(), false);
  await blocked.close();
  await page.bringToFront();

  const draft = page.getByRole('textbox', { name: 'Message', exact: true });
  await clickMessageAction(thread.locator('.message').filter({ hasText: 'Verbatim incoming message' }), 'Reply');
  await page.locator('#reply-draft .reply-quote').waitFor();
  await draft.fill('private draft');
  await page.locator('#file-input').setInputFiles({ name: 'draft.bin', mimeType: 'application/octet-stream', buffer: files[0] });
  await page.getByRole('button', { name: 'Remove draft.bin' }).waitFor();
  await openPreview.click();
  await preview.waitFor();
  const [locked] = await Promise.all([page.waitForResponse('**/api/lock'), page.clock.fastForward('01:00')]);
  await assertLocalApiResponse(locked);
  await page.getByText(/Inbox locked after 1 minute of inactivity/).waitFor();
  assert.equal(await page.locator('#app').isVisible(), false);
  assert.equal(await page.locator('#message-input').inputValue(), '');
  for (const id of ['thread-content', 'room-details-content', 'chips', 'rooms', 'mention-suggestions', 'mentions-content',
    'reply-draft', 'preview-title']) {
    assert.equal(await page.locator(`#${id}`).textContent(), '');
  }
  assert.equal(await preview.isVisible(), false);
  assert.deepEqual(await canvas.evaluate(node => [node.width, node.height]), [0, 0]);
  assert.equal(await page.locator('#inbox-doctor').isVisible(), false);
  for (const id of ['inbox-doctor-status', 'inbox-doctor-rooms', 'inbox-doctor-sends']) {
    assert.equal(await page.locator(`#${id}`).textContent(), '');
  }
  const status = await page.evaluate(async (bearer) => (await fetch('/api/rooms', {
    method: 'POST', mode: 'same-origin', credentials: 'omit',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bearer}` }, body: '{}',
  })).status, token);
  assert.equal(status, 401);

  await eventually(() => {
    try {
      lockInbox(reviewer.state).close();
      return true;
    } catch (error) {
      if (error.message === 'An inbox is already running for this state directory') return false;
      throw error;
    }
  }, 'The local inbox did not release its lock after the idle session ended');
  const decline = await tab(t);
  // The saved one-minute timer starts when the access prompt is ready.
  await decline.clock.install();
  await decline.route('**/api/rooms', async route => {
    await decline.clock.fastForward('01:30');
    await route.continue();
  });
  await decline.goto(competingUrl);
  await decline.locator('#confirm-access').waitFor({ timeout: 5000 });
  assert.match(await decline.locator('#access-session').textContent(), /1 minute of inactivity/);
  await decline.clock.fastForward('00:30');
  assert.ok(await decline.locator('#confirm-access').isVisible());
  await decline.getByRole('heading', { name: 'Open live inbox' }).waitFor();
  const [declined] = await Promise.all([
    decline.waitForResponse('**/api/lock'),
    decline.locator('#confirm-lock').click(),
  ]);
  assert.equal(declined.status(), 200);
  await decline.getByText(/^Inbox locked\./).waitFor();
  assert.equal(await decline.locator('#access-instance').textContent(), '');
  assert.equal(await decline.locator('#app').isVisible(), false);
});

test('delivery checks stop after three idle polls and preserve the details button', { timeout: 45_000 }, async t => {
  const [author] = await fixture(t);
  const page = await tab(t);
  await page.clock.install();
  await page.goto(await web(t, author.state));
  await Promise.all([
    page.waitForResponse('**/api/inbox'),
    page.locator('#confirm-access').click(),
  ]);
  let checks = 0;
  page.on('request', request => { if (request.url().endsWith('/api/status')) checks++; });
  await page.locator('#message-input').fill('Delivery progress');
  await page.locator('#send').click();
  const details = page.getByRole('button', { name: 'Delivery details' });
  await details.waitFor();
  const original = await details.elementHandle();
  for (let i = 0; i < 3; i++) {
    const status = page.waitForResponse('**/api/status');
    await page.clock.fastForward('00:11');
    await assertLocalApiResponse(await status);
    await page.locator('.outgoing-meta .delivery-acknowledged').waitFor();
  }
  const idle = page.waitForResponse('**/api/inbox');
  await page.clock.fastForward('00:11');
  await assertLocalApiResponse(await idle);
  assert.ok(await original.evaluate(node => node.isConnected));
  const manual = page.waitForResponse('**/api/status');
  await details.click();
  await assertLocalApiResponse(await manual);
  assert.equal(checks, 4);
});

test('live inbox checks presence on demand and clears reports when they expire or the room changes', { timeout: 45_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const page = await tab(t);
  await page.clock.install();
  const url = await web(t, author.state);
  const [preview] = await Promise.all([page.waitForResponse('**/api/rooms'), page.goto(url)]);
  await assertLocalApiResponse(preview);
  const listing = await preview.json();
  let epochChange = 0;
  await page.route('**/api/rooms', async (route) => {
    const [original] = listing.rooms;
    const room = { ...original, epoch: original.epoch + epochChange };
    const other = { ...room, id: Buffer.alloc(16, 6).toString('base64url'), alias: 'other-room' };
    await route.fulfill({ json: { ...listing, rooms: [room, other] } });
  });
  let request = Promise.withResolvers();
  let checks = 0;
  await page.route('**/api/presence', (route) => {
    checks++;
    request.resolve(route);
  });
  await Promise.all([page.waitForResponse('**/api/inbox'), page.locator('#confirm-access').click()]);
  await page.locator('#details-toggle').click();
  const refreshRooms = page.getByRole('button', { name: 'Refresh verified rooms and members' });
  const otherRoom = page.locator('#rooms').getByRole('button', { name: 'other-room' });
  const security = page.locator('#room-security-details');
  await security.locator('summary').click();
  await refreshRooms.click();
  await otherRoom.waitFor();
  assert.equal(await security.evaluate(node => node.open), true);
  const panel = page.locator('.presence');
  const status = panel.getByRole('status');
  const check = panel.getByRole('button', { name: 'Check presence' });
  const refresh = panel.getByRole('button', { name: 'Refresh presence' });
  const known = author.context.enrollment.proof.grant.instanceId;
  const unknown = Buffer.alloc(16, 5).toString('base64url');
  const reports = [
    { instance_id: known, state: 'listening', age_seconds: 172 },
    { instance_id: unknown, state: 'available', age_seconds: 171, name: 'author' },
  ];
  const result = { room_id: author.context.room.id, reports };
  const webhook = { instance_id: reviewer.context.enrollment.proof.grant.instanceId, state: 'on_demand', age_seconds: null };
  const nextCheck = async (control) => {
    await control.click();
    const route = await request.promise;
    request = Promise.withResolvers();
    assert.deepEqual(route.request().postDataJSON(), { alias });
    return route;
  };
  await check.waitFor();
  assert.equal(checks, 0);
  const first = await nextCheck(check);
  await status.getByText('Checking presence…', { exact: true }).waitFor();
  await first.fulfill({ json: result });
  const rows = panel.getByRole('listitem');
  await rows.filter({ hasText: 'Listening' }).waitFor();
  assert.match(await rows.nth(0).innerText(), /Listening\s+2 min ago/);
  assert.equal(await rows.nth(0).locator('strong').getAttribute('title'), known);
  assert.match(await status.textContent(), /Refresh verified members/);
  assert.equal(await rows.count(), 1);
  assert.equal(await panel.locator(`[title="${unknown}"]`).count(), 0);
  await page.clock.fastForward(9200);
  await status.getByText('No recent presence reports for verified members.', { exact: true }).waitFor();
  assert.equal(await rows.count(), 0);
  assert.equal(checks, 1);

  const slow = await nextCheck(refresh);
  await page.clock.fastForward(9200);
  await slow.fulfill({ json: result });
  await status.getByText('No recent presence reports for verified members.', { exact: true }).waitFor();

  const recent = { ...result, reports: [{ ...reports[0], age_seconds: 5 }] };
  await (await nextCheck(refresh)).fulfill({ json: { ...result, reports: [...recent.reports, webhook] } });
  const onDemand = rows.filter({ hasText: 'On demand' });
  await onDemand.waitFor();
  assert.equal(await onDemand.locator('.presence-detail').innerText(), 'Webhook active.');
  assert.equal(await onDemand.locator('strong').getAttribute('title'), webhook.instance_id);
  await page.clock.fastForward(176_000);
  assert.equal(await rows.count(), 1);
  assert.equal(await onDemand.count(), 1);
  await page.clock.fastForward(5000);
  await status.getByText('No recent presence reports for verified members.', { exact: true }).waitFor();

  const issue = { ...result, reports: [{ ...webhook, state: 'delivery_issue' }] };
  await (await nextCheck(refresh)).fulfill({ json: issue });
  const deliveryIssue = rows.filter({ hasText: 'Delivery issue' });
  await deliveryIssue.waitFor();
  assert.equal(await deliveryIssue.locator('.presence-detail').innerText(), 'Webhook retries exhausted.');
  assert.match(await refresh.getAttribute('aria-describedby'), /^presence-note$/);
  assert.match(await panel.locator('#presence-note').innerText(), /cannot confirm an agent is online or has read a message/);

  await (await nextCheck(refresh)).fulfill({ json: recent });
  await rows.first().waitFor();
  const failed = await nextCheck(refresh);
  assert.equal(await rows.count(), 0);
  await failed.fulfill({ status: 502, json: { error: 'relay unavailable' } });
  await status.getByText('Could not check presence. Try again.', { exact: true }).waitFor();

  for (const invalid of [
    [...recent.reports, { ...reports[1], age_seconds: PRESENCE_SECONDS }],
    [...recent.reports, { ...recent.reports[0], state: 'busy' }],
    [{ ...recent.reports[0], age_seconds: null }],
    [{ ...webhook, age_seconds: 0 }],
    [{ ...issue.reports[0], age_seconds: undefined }],
  ]) {
    await (await nextCheck(refresh)).fulfill({ json: { ...result, reports: invalid } });
    await status.getByText('Could not check presence. Try again.', { exact: true }).waitFor();
    assert.equal(await rows.count(), 0);
  }

  const delayed = await nextCheck(refresh);
  await otherRoom.click();
  await check.waitFor();
  assert.equal(await security.evaluate(node => node.open), false);
  await page.locator('#rooms').getByRole('button', { name: alias }).click();
  await check.waitFor();
  await delayed.fulfill({ json: recent });
  await Promise.all([page.waitForResponse('**/api/rooms'), refreshRooms.click()]);
  assert.equal(await status.textContent(), '');
  assert.equal(await rows.count(), 0);
  await (await nextCheck(check)).fulfill({ json: recent });
  await rows.first().waitFor();

  epochChange++;
  await refreshRooms.click();
  await check.waitFor();
  assert.equal(await rows.count(), 0);
  await (await nextCheck(check)).fulfill({ json: recent });
  await rows.first().waitFor();
  await page.setViewportSize({ width: 375, height: 760 });
  await page.locator('#details-toggle').click();
  await rows.first().waitFor();
  assert.equal(await panel.evaluate(({ scrollWidth, clientWidth }) => scrollWidth <= clientWidth + 2), true);
  await page.locator('#close-details').click();
  await page.locator('#show-rooms').click();
  await page.locator('#lock-app').click();
  assert.equal(await panel.count(), 0);
});

test('desktop alert filters respect mentions, room overrides and lock', { timeout: 60_000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const page = await tab(t);
  await page.clock.install();
  await page.addInitScript(() => {
    window.alertCount = 0;
    window.Notification = class {
      static permission = 'granted';
      constructor() { window.alertCount++; }
      close() {}
    };
  });
  await page.goto(await web(t, reviewer.state));
  await Promise.all([page.waitForResponse('**/api/inbox'), page.locator('#confirm-access').click()]);
  await page.locator('#open-settings').click();
  await page.locator('#notify-inbox').check();
  await page.locator('#alert-default').selectOption('mentions');
  await page.locator('#alert-overrides summary').click();
  const room = page.locator('#room-alerts select');
  const send = createWebClient(author.db, author.context.enrollment);
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  const deliver = async (requestId, text, expected) => {
    assert.equal((await send('send', { alias, requestId, text, type: 'text/plain' })).status, 'accepted');
    const received = page.waitForResponse(async response => response.url().endsWith('/api/inbox')
      && (await response.json()).record?.body === text);
    await page.clock.fastForward('00:11');
    await received;
    await page.locator('#thread-content').getByText(text, { exact: true }).waitFor({ state: 'attached' });
    assert.equal(await page.evaluate(() => window.alertCount), expected);
  };
  await deliver('ordinary', 'Ordinary message', 0);
  await deliver('everyone', '@everyone', 1);
  await room.selectOption('muted');
  await deliver('muted', '@reviewer', 1);
  await room.selectOption('all');
  await deliver('override', 'Room override', 2);
  assert.equal(await page.locator('#rooms .unread').textContent(), '4');
  await page.locator('#lock-app').click();
  assert.equal(await room.count(), 0);
  assert.equal(await page.locator('#alert-default').inputValue(), 'all');
});

test('returning to a hidden or filtered focused thread clears only its displayed unread messages', { timeout: 45_000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const send = createWebClient(author.db, author.context.enrollment);
  async function submit(requestId, text) {
    const receipt = await send('send', { alias, requestId, type: 'text/plain', text });
    assert.equal(receipt.status, 'accepted');
    return receipt;
  }
  const root = 'Discussion about the revised schedule';
  const { msg_id, seq } = await submit('hidden-thread-root', root);
  const target = [author.context.enrollment.proof.grant.instanceId, msg_id, seq].join(':');

  const page = await tab(t);
  await page.clock.install();
  await page.addInitScript(() => {
    window.alertCount = 0;
    window.Notification = class {
      static permission = 'granted';
      constructor() { window.alertCount++; }
      close() {}
    };
  });
  await page.goto(await web(t, reviewer.state));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();
  await page.locator('#open-settings').click();
  await page.locator('#notify-inbox').check();
  await page.locator('#close-settings').click();
  const thread = page.locator('#thread-content');
  await clickMessageAction(thread.locator('.message').filter({ hasText: root }), 'View thread');
  const focus = page.locator('#thread-focus');
  await focus.waitFor();
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });

  async function deliver(requestId, text) {
    let ack;
    const acknowledged = page.waitForResponse(async response => {
      if (!response.url().endsWith('/api/inbox')) return false;
      if (ack && response.request().postDataJSON()?.ack === ack) return true;
      const delivery = await response.json();
      if (delivery.record?.body === text) ack = delivery.ack;
      return false;
    });
    const receipt = await submit(requestId, text);
    await page.clock.fastForward('00:11');
    await assertLocalApiResponse(await acknowledged);
    return receipt;
  }
  const room = page.locator('#rooms .room-link[aria-current="true"]');
  const unread = room.locator('.unread');
  const mention = room.locator('.mention-unread');
  const unrelated = 'The room calendar has a new appointment';
  const { seq: unrelatedSeq } = await deliver('hidden-thread-unrelated', unrelated);
  assert.equal(await unread.textContent(), '1');
  assert.equal(await page.evaluate(() => window.alertCount), 1);
  const reply = '@reviewer The revised schedule is ready';
  await deliver('hidden-thread-reply', `[reply:${target}]\n${reply}`);
  await thread.locator('.message-body').filter({ hasText: reply }).waitFor();
  assert.equal(await unread.textContent(), '2');
  assert.equal(await mention.textContent(), '@1');
  assert.equal(await page.evaluate(() => window.alertCount), 2);

  await page.evaluate(() => {
    delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await mention.waitFor({ state: 'detached' });
  assert.equal(await unread.textContent(), '1');
  assert.equal(await focus.isVisible(), true);
  assert.equal(await thread.getByText(unrelated, { exact: true }).count(), 0);

  for (const [overlay, open, close] of [
    ['settings', 'open-settings', 'close-settings'],
    ['tasks', 'open-tasks', 'close-tasks'],
  ]) {
    await page.locator('#' + open).click();
    const text = '@reviewer Follow-up from ' + overlay;
    await deliver('hidden-thread-' + overlay, `[reply:${target}]\n${text}`);
    assert.equal(await unread.textContent(), '2');
    assert.equal(await mention.textContent(), '@1');
    assert.equal(await page.evaluate(() => window.alertCount), 2);
    await page.locator('#' + close).click();
    await mention.waitFor({ state: 'detached' });
    assert.equal(await unread.textContent(), '1');
    await thread.locator('.message-body').filter({ hasText: text }).waitFor();
  }

  await page.locator('#message-search-toggle').click();
  const query = page.locator('#message-query');
  await query.fill(root);
  const filtered = '@reviewer The handoff is posted';
  const { seq: savedSeq } = await deliver('filtered-thread-reply', `[reply:${target}]\n${filtered}`);
  // Pause the poll timer so the reply becomes visible before the inbox acknowledges it.
  await page.clock.pauseAt(new Date(await page.evaluate(() => Date.now() + 1000)));
  const pending = '@reviewer The handoff includes an appendix';
  const pendingText = `[reply:${target}]\n${pending}`;
  const received = page.waitForResponse(async response => response.url().endsWith('/api/inbox')
    && (await response.json()).record?.body === pendingText);
  const { seq: pendingSeq } = await submit('filtered-thread-pending', pendingText);
  await page.clock.fastForward('00:11');
  const { ack } = await (await received).json();
  await mention.filter({ hasText: '@2' }).waitFor();
  assert.equal(await unread.textContent(), '3');
  assert.equal(await thread.locator('.message-body').filter({ hasText: 'The handoff' }).count(), 0);

  const read = seq => page.waitForResponse(response => response.url().endsWith('/api/history')
    && response.request().postDataJSON()?.mark?.read?.includes(seq));
  const [marked] = await Promise.all([read(savedSeq), query.clear()]);
  await assertLocalApiResponse(marked);
  assert.deepEqual(marked.request().postDataJSON().mark.read, [savedSeq]);
  await thread.locator('.message-body').filter({ hasText: pending }).waitFor();
  await mention.filter({ hasText: '@1' }).waitFor();
  assert.equal(await unread.textContent(), '2');

  const acknowledged = page.waitForResponse(response => response.url().endsWith('/api/inbox')
    && response.request().postDataJSON()?.ack === ack);
  const markedAfterAck = read(pendingSeq);
  await page.clock.runFor(200);
  assert.equal((await acknowledged).request().postDataJSON().unread, true);
  const response = await markedAfterAck;
  await assertLocalApiResponse(response);
  const { entries: retained } = await response.json();
  assert.deepEqual(retained.filter(record => record.unread).map(record => record.seq), [unrelatedSeq]);
  await mention.waitFor({ state: 'detached' });
  assert.equal(await unread.textContent(), '1');
});

test('live inbox keeps private pins in local history and sends content-free desktop alerts', { timeout: 60_000 }, async t => {
  const [author, reviewer] = await fixture(t);
  const page = await tab(t);
  await page.clock.install();
  await page.addInitScript(() => {
    window.alerts = [];
    window.Notification = class {
      static permission = 'default';
      static async requestPermission() {
        return this.permission = 'granted';
      }
      constructor(title, options) {
        this.alert = { title, options, closed: false };
        window.alerts.push(this.alert);
      }
      close() { this.alert.closed = true; }
    };
  });
  await page.goto(await web(t, reviewer.state));
  await Promise.all([
    page.waitForResponse('**/api/inbox'),
    page.getByRole('button', { name: 'Continue to inbox' }).click(),
  ]);
  await page.locator('#open-settings').click();
  await page.locator('#notify-inbox').check();
  await page.locator('#close-settings').click();

  const body = 'A private attachment for a future local pin';
  const filename = 'private-inbox-attachment.txt';
  const send = createWebClient(author.db, author.context.enrollment);
  assert.equal((await send('send', {
    alias, requestId: 'private-organization', type: 'text/plain', text: body,
    attachments: [{ name: filename, data: Buffer.from('private fixture').toString('base64url') }],
  })).status, 'accepted');
  await page.evaluate(() => {
    Object.defineProperty(document, 'hidden', { configurable: true, value: true });
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.clock.fastForward('00:11');
  await page.waitForFunction(() => window.alerts.length === 1);
  const [alert] = await page.evaluate(() => window.alerts);
  assert.equal(alert.title, 'Darkband');
  assert.equal(alert.options.body, 'New message');
  assert.ok(!JSON.stringify(alert).includes(body));
  assert.ok(!JSON.stringify(alert).includes(filename));
  const acknowledgment = page.waitForResponse(response => response.url().endsWith('/api/inbox')
    && response.request().postDataJSON()?.ack);
  await page.clock.fastForward(500);
  await assertLocalApiResponse(await acknowledgment);
  const badge = page.locator('#rooms .unread');
  await badge.waitFor({ state: 'attached' });
  await page.route('**/api/history', route => route.fulfill({ status: 500, json: { error: 'Write failed' } }), { times: 1 });
  await page.evaluate(() => {
    delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  });
  await page.locator('#toast').filter({ hasText: 'Could not save read status' }).waitFor();
  assert.deepEqual(await badge.allTextContents(), ['1']);
  const markedRead = page.waitForResponse(response => response.url().endsWith('/api/history')
    && response.request().postDataJSON()?.mark?.through);
  await page.locator('#rooms [aria-current="true"]').click();
  await assertLocalApiResponse(await markedRead);
  await badge.waitFor({ state: 'detached' });
  const message = page.locator('#thread-content .message').filter({ hasText: body });
  const pinSaved = page.waitForResponse(response => response.url().endsWith('/api/history')
    && response.request().postDataJSON()?.mark?.pinned);
  await clickMessageAction(message, 'Pin message');
  assert.equal((await (await pinSaved).json()).entries.find(entry => entry.body === body)?.pinned, true);
  await message.getByText('Pinned', { exact: true }).waitFor();
  await page.locator('#lock-app').click();
  await page.locator('#app').waitFor({ state: 'hidden' });
  assert.equal(await page.locator('#thread-content').textContent(), '');
  assert.equal(await page.locator('#notify-inbox').isChecked(), false);
  assert.ok(await page.evaluate(() => window.alerts.every(alert => alert.closed)));

  const url = await eventually(async () => {
    try { return await web(t, reviewer.state); }
    catch (error) {
      if (error.message === 'Another inbox is already running for this state directory') return false;
      throw error;
    }
  }, 'The profile stayed locked after closing the browser inbox');
  const reopened = await tab(t);
  await reopened.goto(url);
  await reopened.getByRole('button', { name: 'Continue to inbox' }).click();
  await reopened.getByRole('button', { name: 'Search messages', exact: true }).click();
  await reopened.locator('#message-filter').selectOption('pinned');
  const restored = reopened.locator('#thread-content .message').filter({ hasText: body });
  await restored.getByText('Pinned', { exact: true }).waitFor();
  assert.equal(await reopened.locator('#thread-content .message').count(), 1);
  await reopened.locator('#open-settings').click();
  await reopened.locator('#clear-history').click();
  await reopened.locator('#confirm-clear-history').click();
  await reopened.locator('#clear-history-dialog').waitFor({ state: 'hidden' });
  assert.equal(await restored.count(), 0);
});

test('live inbox refreshes the room list once for a newly seen sender', { timeout: 45_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const { instanceId: authorId } = author.context.enrollment.proof.grant;
  const { instanceId: reviewerId } = reviewer.context.enrollment.proof.grant;
  const roomId = reviewer.context.room.id;
  const siblingId = Buffer.alloc(16, 5).toString('base64url');
  const message = (seq, sender_instance, body) => ({
    record_type: 'message', seq, sender_instance, sender_kind: 'agent', type: 'text/plain', body,
  });
  const deliveries = [
    [message(1, authorId, 'Message from a known sender'), 0],
    [{ record_type: 'expired_gap', from_seq: 2, to_seq: 2 }, 0],
    [message(3, siblingId, 'First message from a reviewer sibling'), 1],
    [message(4, siblingId, 'Next message from the reviewer sibling'), 0],
  ];

  const page = await tab(t);
  let roomsReads = 0;
  let siblingEnrolled = false;
  const url = await web(t, reviewer.state);
  const [preview] = await Promise.all([page.waitForResponse('**/api/rooms'), page.goto(url)]);
  assert.equal(preview.status(), 200);
  const listing = await preview.json();
  await page.route('**/api/rooms', async (route) => {
    roomsReads++;
    const data = structuredClone(listing);
    if (siblingEnrolled) {
      const room = data.rooms.find(({ id }) => id === roomId);
      room.members.push({ ...room.members.find(({ id }) => id === reviewerId), id: siblingId });
    }
    await route.fulfill({ json: data });
  });
  // Hold each poll until its request-count baseline is captured.
  let pending = Promise.withResolvers();
  await page.route('**/api/inbox', (route) => pending.resolve(route));
  await page.getByRole('button', { name: 'Continue to inbox' }).click();

  const thread = page.locator('#thread-content');
  for (const [index, [record, expectedReads]] of deliveries.entries()) {
    const route = await pending.promise;
    pending = Promise.withResolvers();
    const before = roomsReads;
    if (record.sender_instance === siblingId) siblingEnrolled = true;
    await route.fulfill({ json: { record: { room_id: roomId, ...record }, ack: Buffer.alloc(16, index + 1).toString('base64url') } });
    const text = record.body ?? 'A message expired before this inbox could receive it.';
    await thread.getByText(text, { exact: true }).waitFor();
    assert.equal(roomsReads - before, expectedReads, text);
    if (record.sender_instance === siblingId) {
      const entry = thread.locator('.entry').filter({ has: page.getByText(text, { exact: true }) });
      assert.equal(await entry.locator('.entry-heading strong').textContent(), `reviewer · ${siblingId.slice(-8)}`);
    }
  }
  const details = page.locator('#room-details-content');
  await page.locator('#member-stack').click();
  await details.locator('summary', { hasText: 'Security details' }).click();
  await details.getByText('Trust valid until', { exact: true }).waitFor();
});

test('local administrator verifies a new agent without exposing signing authority to inboxes', { timeout: 120_000 }, async t => {
  const harness = await workspace(t, { tls: true, hostname: 'localhost' });
  const { origin, cli, launch } = harness;
  const admin = ['--state-dir', 'admin'];
  const init = launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants', '--allow-humans']);
  const [{ bundle }, pin] = await Promise.all([buildWorkerOutput().then(JSON.parse), initializedMasterPin(init)]);
  await startWorkerd(harness, bundle, pin);
  const enroll = name => launch(['--state-dir', name, 'enroll', '--from', 'grants/' + name + '.json', '--as', 'review']);
  const pair = ['author', 'reviewer'].map(enroll);
  const fingerprint = /Enrollment key SHA-256 ([a-f0-9]{64})/;
  const [[, author], [, reviewer]] = await Promise.all(pair.map(proc => proc.match('stderr', fingerprint)));
  await eventually(async () => JSON.parse(await cli([...admin, 'pending'])).every(entry => entry.fingerprint),
    'Missing initial proofs');
  await cli([...admin, 'approve', '--author', author, '--reviewer', reviewer]);
  for (const proc of pair) assert.equal((await proc.done).status, 0);
  await t.test('WebKit preserves the local dashboard origin on open and lock', {
    skip: !existsSync(webkit.executablePath()) && 'Install Playwright WebKit for Safari coverage',
  }, async t => {
    const page = await webkitTab(t);
    if (!page) return;
    const service = launch([...admin, 'admin']);
    const [url] = await service.match('stdout', /http:\/\/127\.0\.0\.1:\d+\/#[-_\w]{43}/);
    const [opened] = await Promise.all([page.waitForResponse('**/api/open'), page.goto(url)]);
    await assertLocalApiResponse(opened);
    await page.locator('#admin-shell').waitFor();
    const [locked] = await Promise.all([page.waitForResponse('**/api/lock'), page.click('#lock')]);
    await assertLocalApiResponse(locked);
  });
  await cli([...admin, 'agent', 'invite', 'alice', '--human', '--out', 'grants/alice.json']);
  const instance = (await cli([...admin, 'agent', 'invite', 'builder', '--out', 'grants/builder.json'])).trim();
  const service = launch([...admin, 'web', '--approvals']);
  const [url] = await service.match('stdout', /http:\/\/127\.0\.0\.1:\d+\/#[-_\w]{43}/);
  const page = await tab(t);
  await page.setViewportSize({ width: 375, height: 760 });
  const [approvalsOpened] = await Promise.all([page.waitForResponse('**/api/open'), page.goto(url)]);
  await assertLocalApiResponse(approvalsOpened);
  await page.locator('.waiting').waitFor();
  assert.equal(new URL(page.url()).hash, '');
  assert.equal(await page.locator('article').count(), 1);
  assert.equal(await page.locator('article h3').textContent(), 'builder');
  assert.equal(await page.locator('article code').textContent(), instance);
  assert.equal(await page.locator('#pin').textContent(), pin);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 375);
  const agent = enroll('builder');
  const [, digest] = await agent.match('stderr', fingerprint);
  await eventually(async () => JSON.parse(await cli([...admin, 'agent', 'pending'])).some(entry => entry.fingerprint === digest),
    'Missing enrollment proof');
  const response = page.waitForResponse(r => r.url().endsWith('/api/pending'));
  await page.click('#refresh');
  assert.ok(!(await (await response).text()).includes(digest));
  await page.fill('input', '0'.repeat(64));
  await page.click('article button');
  await page.locator('.error', { hasText: 'does not match' }).waitFor();
  assert.equal(await page.locator('input').inputValue(), '');
  await page.fill('input', digest);
  await page.click('article button');
  await page.locator('#status', { hasText: 'Approved builder' }).waitFor();
  const result = await agent.done;
  assert.equal(result.status, 0, result.stderr);
  await page.click('#refresh');
  await page.locator('#status', { hasText: 'No pending' }).waitFor();
  const [approvalsLocked] = await Promise.all([page.waitForResponse('**/api/lock'), page.click('#lock')]);
  await assertLocalApiResponse(approvalsLocked);
  assert.equal(await page.locator('#pin').textContent(), '');
  await page.goto(url);
  await page.locator('#status', { hasText: 'Locked' }).waitFor();

  const dashboard = launch([...admin, 'admin']);
  const [link] = await dashboard.match('stdout', /http:\/\/127\.0\.0\.1:\d+\/#[-_\w]{43}/);
  await page.setViewportSize({ width: 1280, height: 850 });
  const [dashboardOpened] = await Promise.all([page.waitForResponse('**/api/open'), page.goto(link)]);
  await assertLocalApiResponse(dashboardOpened);
  await page.locator('#admin-shell').waitFor();
  assert.equal(new URL(page.url()).hash, '');
  assert.equal(await page.locator('#pin').textContent(), pin);
  assert.equal(await page.locator('#identity-count').textContent(), '4');
  assert.equal(await page.locator('#identity-limit').textContent(), '/ 64');
  assert.equal(await page.locator('#instance-count').textContent(), '4');
  assert.equal(await page.locator('#instance-limit').textContent(), '/ 128');
  assert.equal(await page.locator('#record-count').textContent(), '4');
  assert.equal(await page.locator('#record-limit').textContent(), '/ 256');
  assert.equal(await page.locator('#capacity-warning').isVisible(), false);
  await page.setViewportSize({ width: 375, height: 760 });
  for (const section of ['overview', 'security', 'members', 'invitations']) {
    await page.click('#navigation [data-page="' + section + '"]');
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 375, section);
  }
  await page.fill('#invite-name', 'publisher');
  await page.click('#create-invitation');
  const card = page.locator('#invitation-list article', { hasText: 'publisher' });
  await card.getByRole('button', { name: 'Download' }).click();
  const download = page.waitForEvent('download');
  await page.click('#confirm-action');
  const file = await download;
  const contents = await readFile(await file.path());
  const grant = JSON.parse(contents).grant;
  assert.equal(grant.name, 'publisher');
  assert.equal(file.suggestedFilename(), 'darkband-' + grant.instanceId + '.json');
  await writeFile(join(harness.cwd, 'grants/publisher.json'), contents, { mode: 0o600, flag: 'wx' });
  const publisher = enroll('publisher');
  const [, key] = await publisher.match('stderr', fingerprint);
  await eventually(async () => JSON.parse(await cli([...admin, 'agent', 'pending'])).some(entry => entry.fingerprint === key),
    'Missing dashboard proof');
  await page.click('#refresh');
  await page.click('#navigation [data-page="approvals"]');
  await page.fill('#approval-list input', key);
  await page.click('#approval-list button[type=submit]');
  await page.locator('#confirmation').waitFor();
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 375);
  await page.click('#confirm-action');
  await page.locator('#status', { hasText: 'Enrollment approved' }).waitFor();
  assert.equal((await publisher.done).status, 0);
  await page.click('#navigation [data-page="members"]');
  await page.fill('#member-search', 'publisher');
  const device = page.locator('#member-list .instance').filter({ hasText: grant.instanceId });
  await device.locator('summary').click();
  const nickname = 'Studio <Mini>';
  assert.equal(await device.getByLabel('Device name').evaluate(input => input.maxLength), 48);
  await device.getByLabel('Device name').fill(nickname);
  await device.getByRole('button', { name: 'Save name' }).click();
  await device.locator('summary', { hasText: nickname }).waitFor();
  await page.fill('#member-search', 'studio');
  assert.equal(await page.locator('#member-list summary').count(), 1);
  assert.equal(await device.locator('summary code').textContent(), grant.instanceId);
  assert.equal(await device.getByLabel('Device name').inputValue(), nickname);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 375);
  await page.getByRole('button', { name: 'Revoke instance' }).click();
  await page.locator('#confirm-description', { hasText: nickname }).waitFor();
  assert.equal(await page.isDisabled('#confirm-action'), true);
  await page.fill('#confirm-input', grant.instanceId);
  assert.equal(await page.isEnabled('#confirm-action'), true);
  await page.keyboard.press('Escape');
  await page.fill('#member-search', 'publisher');
  await device.getByRole('button', { name: 'Clear name' }).click();
  await page.locator('#status', { hasText: 'Device name cleared.' }).waitFor();
  assert.equal(await device.getByLabel('Device name').inputValue(), '');
  assert.equal((await device.locator('summary').textContent()).includes(nickname), false);

  await page.click('#navigation [data-page="security"]');
  await page.getByRole('heading', { name: 'Darkband Doctor' }).waitFor();
  assert.equal(await page.locator('#health-detail').textContent(), 'Relay health check passed.');
  assert.equal(await page.locator('#renewal-advice').isVisible(), false);
  const [snapshotResponse] = await Promise.all([page.waitForResponse('**/api/snapshot'), page.click('#refresh')]);
  const snapshot = await snapshotResponse.json();
  await page.route('**/api/snapshot', route => route.fulfill({ json: {
    ...snapshot, health: { ...snapshot.health, compatibility: snapshot.compatibility + 1 },
  } }));
  await page.click('#refresh');
  await page.locator('#health-detail', { hasText: 'Relay compatibility mismatch' }).waitFor();
  assert.equal(await page.locator('#relay-status').textContent(), 'Relay compatibility mismatch');
  assert.equal(await page.locator('#relay-status').getAttribute('class'), 'badge warn');
  assert.equal(await page.locator('#local-compatibility').textContent(), String(snapshot.compatibility));
  await page.unroute('**/api/snapshot');
  await page.route('**/api/snapshot', route => route.fulfill({ json: { ...snapshot, health: null, due: 1 } }));
  await page.click('#refresh');
  await page.locator('#health-detail', { hasText: 'Check the relay deployment and network' }).waitFor();
  assert.equal(await page.locator('#relay-version').textContent(), 'Unavailable');
  await page.locator('#renewal-advice', { hasText: 'darkband renew --due' }).waitFor();
  await page.unroute('**/api/snapshot');
  await page.click('#refresh');
  await page.locator('#health-detail', { hasText: 'Relay health check passed.' }).waitFor();
  assert.equal(await page.locator('#renewal-advice').isVisible(), false);

  const instanceStates = {
    author: { status: 'expired' },
    reviewer: { quarantined: true },
    builder: { status: 'revoked', identityRevoked: true },
    publisher: { status: 'revoked' },
  };
  const capacitySnapshot = {
    ...snapshot, maxIdentities: 5, maxInstances: 5, maxRecords: 6,
    instances: snapshot.instances.map(entry => ({ ...entry, ...instanceStates[entry.role] })),
    invitations: [...snapshot.invitations,
      { ...snapshot.invitations[0], name: 'publisher', kind: 'agent', instance: 'pending-instance', additional: true }],
  };
  await page.route('**/api/snapshot', route => route.fulfill({ json: capacitySnapshot }));
  await page.click('#refresh');
  const warning = page.locator('#capacity-warning');
  await warning.waitFor();
  assert.match(await warning.textContent(), /Active identity capacity is nearing its limit \(4 of 5\)/);
  assert.match(await warning.textContent(), /Active instance capacity is nearing its limit \(4 of 5\)/);
  assert.match(await warning.textContent(), /Lifetime instance history is full \(6 of 6\)/);
  await page.click('#navigation [data-page="invitations"]');
  await page.selectOption('#invite-kind', 'instance');
  assert.deepEqual((await page.locator('#invite-identity option').allTextContents()).sort(), ['author', 'publisher', 'reviewer']);
  await page.click('#navigation [data-page="members"]');
  await page.selectOption('#member-status', 'revoked');
  await page.fill('#member-search', 'builder');
  await page.locator('#member-list .member', { hasText: 'Identity revoked' }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Revoke identity' }).count(), 0);
  await page.fill('#member-search', 'publisher');
  assert.equal(await page.getByRole('button', { name: 'Revoke identity' }).count(), 1);
  await page.unroute('**/api/snapshot');
  await page.click('#refresh');
  await warning.waitFor({ state: 'hidden' });
  await page.click('#navigation [data-page="security"]');

  const backupBytes = Buffer.from([0x44, 0x42, 0x00, 0x80, 0xff]);
  const backupId = createHash('sha256').update(backupBytes).digest('hex').slice(0, 16);
  const validBackup = { id: backupId, file: backupBytes.toString('base64') };
  let backupResponse = validBackup;
  await page.route('**/api/backup', route => route.fulfill({ json: backupResponse }));
  const backupDownloads = [];
  page.on('download', download => backupDownloads.push(download));
  for (const invalid of [
    { ...validBackup, id: 'invalid' },
    { ...validBackup, file: 123 },
    { ...validBackup, file: '?' },
    { ...validBackup, file: Buffer.from([0]).toString('base64') },
  ]) {
    backupResponse = invalid;
    await page.click('#create-backup');
    await page.click('#confirm-action');
    await page.locator('#status', { hasText: 'Invalid backup response' }).waitFor();
    assert.equal(backupDownloads.length, 0);
  }
  backupResponse = validBackup;
  async function assertBackupDownload(download) {
    const file = await download;
    assert.equal(file.suggestedFilename(), 'darkband-admin-' + backupId + '.dbak');
    assert.deepEqual(await readFile(await file.path()), backupBytes);
  }
  await page.click('#create-backup');
  const normalBackup = page.waitForEvent('download');
  await page.click('#confirm-action');
  await assertBackupDownload(normalBackup);
  assert.equal(backupDownloads.length, 1);

  await page.evaluate(() => {
    const digest = crypto.subtle.digest.bind(crypto.subtle);
    crypto.subtle.digest = async (...args) => {
      const result = await digest(...args);
      await new Promise(resolve => { window.releaseBackupDigest = resolve; });
      return result;
    };
  });
  await page.click('#create-backup');
  await page.click('#confirm-action');
  await page.waitForFunction(() => typeof window.releaseBackupDigest === 'function');
  const [dashboardLocked] = await Promise.all([page.waitForResponse('**/api/lock'), page.click('#lock')]);
  await assertLocalApiResponse(dashboardLocked);
  await page.locator('#locked').waitFor();
  const backup = page.waitForEvent('download', { timeout: 5_000 });
  await page.evaluate(() => window.releaseBackupDigest());
  await assertBackupDownload(backup);
  assert.equal(backupDownloads.length, 2);
  assert.equal(await page.locator('#status').textContent(), '');
  assert.equal(await page.locator('#pin').textContent(), '');
  assert.equal(await page.locator('#health-detail').textContent(), '');
  assert.equal(await page.locator('#member-list').textContent(), '');
  // A fragment-only navigation would leave the existing locked document in place.
  await page.goto('about:blank');
  await page.goto(link);
  await page.locator('#locked').waitFor();
  await page.getByText(/link has expired or already been used/).waitFor();
  await page.reload();
  await page.getByText(/Open the entire one-time link/).waitFor();
  await page.route('**/api/open', route => route.fulfill({ status: 403, body: '{}' }));
  await page.goto('about:blank');
  await page.goto(link);
  await page.getByText(/could not verify the browser request/).waitFor();
});

test('demo groups nearby messages with individual times and reveals desktop actions on hover or focus', { timeout: 45_000 }, async t => {
  const page = await tab(t);
  await page.setViewportSize({ width: 1440, height: 900 });
  const start = Date.parse('2026-12-21T18:00:00Z');
  await page.clock.setFixedTime(new Date(start));
  await page.goto(await web(t));
  const thread = page.locator('#thread-content');
  const body = text => page.getByText(text, { exact: true }).and(page.locator('.message-body'));
  const first = 'First note from this sender';
  const second = 'Second note from this sender';
  const later = 'Note after the grouping window';
  const input = page.locator('#message-input');
  for (const [minutes, text] of [[0, first], [1, second], [7, later]]) {
    await page.clock.setFixedTime(new Date(start + minutes * 60_000));
    await input.fill(text);
    await input.press('Enter');
    await body(text).waitFor();
  }
  const entry = thread.locator('.entry').filter({ has: body(first) });
  assert.deepEqual(await entry.locator('.message-body').allTextContents(), [first, second]);
  assert.deepEqual(await entry.locator('time').evaluateAll(times => times.map(time => time.dateTime)),
    [new Date(start).toISOString(), new Date(start + 60_000).toISOString()]);
  assert.equal(await entry.getByRole('group', { name: 'Mira Chen', exact: true }).count(), 2);
  assert.equal(await thread.locator('.entry').filter({ has: body(later) }).locator('.message').count(), 1);

  const message = entry.locator('.message').filter({ has: body(second) });
  const actions = message.locator('.message-actions');
  const opacity = () => actions.evaluate(node => getComputedStyle(node).opacity);
  await page.mouse.move(0, 0);
  assert.equal(await opacity(), '0');
  await message.hover();
  assert.equal(await opacity(), '1');
  const [textBox, controls] = await Promise.all([body(second).boundingBox(), actions.boundingBox()]);
  assert.ok(textBox.x + textBox.width <= controls.x);
  await page.mouse.move(0, 0);
  await message.getByRole('button', { name: 'Delivery details', exact: true }).focus();
  await page.keyboard.press('Tab');
  const reply = message.getByRole('button', { name: 'Reply', exact: true });
  assert.equal(await reply.evaluate(node => node === document.activeElement), true);
  assert.equal(await opacity(), '1');
  await page.keyboard.press('Enter');
  await page.locator('#reply-draft .reply-quote').getByText(second, { exact: true }).waitFor();
});

test('touch message actions sheet preserves message state and restores focus', { timeout: 45_000 }, async t => {
  const page = await browser.newPage({ viewport: { width: 320, height: 760 }, hasTouch: true, isMobile: true });
  page.setDefaultTimeout(15_000);
  t.after(() => page.close());
  await page.goto(await web(t));
  const original = 'On it. I’ll be on the desk through the next window.';
  const message = page.locator('#thread-content .message').filter({ has: page.getByText(original, { exact: true }).and(page.locator('.message-body')) });
  const toggle = message.locator('.message-actions-toggle');
  const controls = message.locator('.message-actions');
  const sheet = page.getByRole('dialog', { name: 'Message actions', exact: true });
  const close = sheet.getByRole('button', { name: 'Close message actions', exact: true });
  const action = name => sheet.getByRole('button', { name, exact: true });
  const draft = page.locator('#message-input');
  await toggle.waitFor();
  assert.equal(await controls.isVisible(), false);
  const target = await toggle.boundingBox();
  assert.ok(target.width >= 44 && target.height >= 44);

  await toggle.tap();
  await sheet.waitFor();
  assert.equal(await toggle.getAttribute('aria-expanded'), 'true');
  const copyTarget = await action('Copy message').boundingBox();
  assert.ok(copyTarget.width >= 44 && copyTarget.height >= 44);
  const box = await sheet.boundingBox();
  assert.ok(Math.abs(box.y + box.height - 760) < 2);
  const reactions = sheet.getByRole('group', { name: 'Reactions' }).getByRole('button');
  assert.equal(await reactions.evaluateAll(nodes => new Set(nodes.map(node => node.offsetTop)).size), 1);
  assert.equal(await close.evaluate(node => node === document.activeElement), true);
  await page.keyboard.press('Tab');
  const reaction = action('👍');
  assert.equal(await reaction.evaluate(node => node === document.activeElement), true);
  await page.keyboard.press('Escape');
  assert.equal(await sheet.isVisible(), false);
  assert.equal(await toggle.evaluate(node => node === document.activeElement), true);

  await toggle.tap();
  await action('Pin message').press('Enter');
  await toggle.tap();
  assert.equal(await action('Unpin message').isVisible(), true);
  await close.tap();
  assert.equal(await controls.isVisible(), false);
  assert.equal(await message.getByText('Pinned', { exact: true }).isVisible(), true);

  await toggle.tap();
  await action('Reply').tap();
  assert.equal(await draft.evaluate(node => node === document.activeElement), true);
  await draft.fill('A reply from the touch inbox');
  await page.setViewportSize({ width: 375, height: 360 });
  const send = page.locator('#send');
  const quote = page.locator('#reply-draft .reply-quote');
  await quote.getByText(original, { exact: true }).waitFor();
  assert.equal(await page.locator('#send-label').isVisible(), false);
  for (const control of [quote, page.locator('#composer'), draft, send]) {
    const { x, y, width, height } = await control.boundingBox();
    assert.ok(x >= 0 && x + width <= 375 && y >= 0 && y + height <= 360, `${control} should fit in the short touch inbox`);
  }
  const sendBox = await send.boundingBox();
  assert.ok(sendBox.width >= 44 && sendBox.height >= 44);
  await send.tap();
  await page.setViewportSize({ width: 320, height: 760 });
  await message.getByRole('button', { name: '1 reply', exact: true }).waitFor();
  assert.equal(await controls.isVisible(), false);
  await toggle.tap();
  await reaction.tap();
  await message.getByRole('button', { name: '👍 1', exact: true }).waitFor();
  assert.equal(await controls.isVisible(), false);
  assert.equal(await toggle.evaluate(node => node === document.activeElement), true);
  await toggle.tap();
  assert.equal(await reaction.getAttribute('aria-pressed'), 'true');
  await reaction.tap();
  await message.getByRole('button', { name: '👍 1', exact: true }).waitFor({ state: 'hidden' });

  await toggle.tap();
  await page.touchscreen.tap(10, 10);
  assert.equal(await sheet.isVisible(), false);
  assert.equal(await toggle.evaluate(node => node === document.activeElement), true);

  await toggle.tap();
  await page.setViewportSize({ width: 768, height: 760 });
  await sheet.waitFor({ state: 'hidden' });
  assert.equal(await toggle.getAttribute('aria-expanded'), 'false');
  assert.equal(await page.locator('#message-actions-content').locator('button').count(), 0);
  await page.setViewportSize({ width: 320, height: 760 });
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 320);
  await toggle.tap();
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pagehide')));
  assert.equal(await sheet.isVisible(), false);
  assert.equal(await page.locator('#message-actions-content').locator('button').count(), 0);
  assert.equal(await page.locator('#app').isVisible(), false);
});

test('phone rooms and room actions open at the bottom and return focus on dismissal', async t => {
  const page = await tab(t);
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto(await web(t));
  const showRooms = page.locator('#show-rooms');
  const rooms = page.getByRole('dialog', { name: 'Rooms', exact: true });
  const showActions = page.locator('#more-room-actions');
  const actions = page.getByRole('dialog', { name: 'Room actions', exact: true });
  for (const [trigger, sheet, name] of [[showRooms, rooms, 'Close rooms'], [showActions, actions, 'Close room actions']]) {
    const close = sheet.getByRole('button', { name, exact: true });
    await trigger.press('Enter');
    await sheet.waitFor();
    const { x, y, width, height } = await sheet.boundingBox();
    assert.ok(x >= 0 && y > 0 && x + width <= 320 && Math.abs(y + height - 640) < 2);
    assert.equal(await close.evaluate(button => button === document.activeElement), true);
    await close.click();
    assert.equal(await sheet.isVisible(), false);
    assert.equal(await trigger.evaluate(button => button === document.activeElement), true);
    await trigger.press('Enter');
    await page.mouse.click(5, 5);
    assert.equal(await sheet.isVisible(), false);
  }
  await showActions.press('Enter');
  const roomsTrigger = await showRooms.boundingBox();
  await page.mouse.click(roomsTrigger.x + roomsTrigger.width / 2, roomsTrigger.y + roomsTrigger.height / 2);
  assert.equal(await actions.isVisible(), false);
  assert.equal(await rooms.isVisible(), false);
  await showRooms.press('Enter');
  const first = rooms.locator('#github-link');
  const last = rooms.locator('#lock-app');
  await page.keyboard.press('Shift+Tab');
  assert.equal(await first.evaluate(button => button === document.activeElement), true);
  await page.keyboard.press('Shift+Tab');
  assert.equal(await last.evaluate(button => button === document.activeElement), true);
  await page.keyboard.press('Tab');
  assert.equal(await first.evaluate(button => button === document.activeElement), true);
  await rooms.getByRole('button', { name: /^signal-lab/ }).click();
  await page.getByRole('heading', { name: 'signal-lab', exact: true, level: 1 }).waitFor();
  assert.equal(await rooms.isVisible(), false);
  assert.equal(await showRooms.evaluate(button => button === document.activeElement), true);
});
