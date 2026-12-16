import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright-core';
import { createWebClient } from '../cli/web-client.ts';
import { startWeb } from '../cli/web.ts';
import { buildWorkerOutput } from '../scripts/worker-output.ts';
import { base64url, parseEnvelopes } from '../src/crypto/pairwise-wire.ts';
import { eventually, startWorkerd, workspace } from './fixtures/hosted-cli.mjs';
import { alias, fixture } from './fixtures/send.mjs';

let browser;
before(async () => { browser = await chromium.launch({ chromiumSandbox: process.platform === 'darwin' }); });
after(async () => { await browser?.close(); });

async function web(t, state) {
  const { server, url } = await startWeb(state);
  t.after(() => new Promise((resolve) => server.close(resolve)));
  return url;
}

async function tab(t) {
  const page = await browser.newPage();
  page.setDefaultTimeout(15_000);
  t.after(() => page.close());
  return page;
}

test('hosted browser resumes pending passkey enrollment and exchanges encrypted messages with the CLI', { timeout: 150_000 }, async (t) => {
  const harness = await workspace(t, { tls: true, hostname: 'localhost' });
  const { cwd, origin, cli, launch } = harness;
  const role = (name) => ['--state-dir', name];
  const admin = role('admin');
  const init = launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants', '--allow-humans']);
  const [{ bundle }, [, pin]] = await Promise.all([
    buildWorkerOutput().then(JSON.parse), init.match('stderr', /Organization master key SHA-256 ([a-f0-9]{64})/),
  ]);
  assert.equal((await init.done).status, 0);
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
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  t.after(() => context.close());
  const page = await context.newPage();
  page.setDefaultTimeout(20_000);
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const authenticator = (hasPrf) => cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf,
  } });
  const unsupported = await authenticator(false);
  const posts = [];
  page.on('request', (request) => { if (request.method() === 'POST') posts.push(request); });
  const invite = async (fingerprint) => {
    await page.locator('#invite-file').setInputFiles(join(cwd, invitation));
    await page.locator('#org-fingerprint').fill(fingerprint);
    await page.locator('#review-invitation').click();
  };
  const hasPull = () => posts.some((request) => new URL(request.url()).pathname.endsWith('/pull'));
  const fromCLI = async (id, input) => JSON.parse(await cli([
    ...role('author'), 'send', 'review', '--request-id', id, '--json',
  ], { input }));
  const toCLI = async (reply) => {
    await page.locator('#message-input').fill(reply);
    await page.locator('#send').click();
    await eventually(async () => {
      const message = await cli([...role('author'), 'inbox', '--json']);
      return message && JSON.parse(message).body === reply;
    }, 'The CLI did not decrypt the browser reply');
  };

  const document = await page.goto(`${origin}/web/`);
  assert.equal(document.status(), 200);
  assert.equal(await page.locator('meta[name=darkband-master]').getAttribute('content'), pin);
  const manifest = await context.request.get(`${origin}/web/manifest.json`);
  assert.equal(manifest.status(), 200);
  const { files, version } = await manifest.json();
  assert.equal(version, createHash('sha256').update(JSON.stringify(files)).digest('hex'));
  const assets = await Promise.all(['app', 'style'].map(async (name) => {
    const extension = name === 'app' ? 'js' : 'css';
    const path = Object.keys(files).find((file) => file.startsWith(`/web/${name}.`));
    assert.equal(path, `/web/${name}.${files[path]}.${extension}`);
    const asset = await context.request.get(origin + path);
    assert.equal(asset.status(), 200);
    const hash = createHash('sha256').update(await asset.body()).digest();
    assert.equal(hash.toString('hex'), files[path]);
    const tag = name === 'app' ? `script[src="${path}"]` : `link[href="${path}"]`;
    const digest = hash.toString('base64');
    assert.equal(await page.locator(tag).getAttribute('integrity'), 'sha256-' + digest);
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
  for (const path of ['/web', '/web/app.js', '/web/style.css', '/web/?extra=1', '/web/%6danifest.json']) {
    assert.equal((await context.request.get(origin + path)).status(), 404, path);
  }
  assert.equal((await context.request.post(`${origin}/web/`)).status(), 404);
  await invite(pin === 'f'.repeat(64) ? '0'.repeat(64) : 'f'.repeat(64));
  await page.getByText('The organization fingerprint does not match this relay').waitFor();
  await invite(pin);
  await page.locator('#create-passkey').click();
  await page.getByText('This passkey does not support WebAuthn PRF').waitFor();
  assert.deepEqual(posts, []);
  await cdp.send('WebAuthn.removeVirtualAuthenticator', unsupported);
  const { authenticatorId } = await authenticator(true);
  await page.reload();
  await invite(pin);
  await page.locator('#create-passkey').click();
  const fingerprintLabel = page.locator('#enrollment-fingerprint');
  await fingerprintLabel.waitFor();
  const fingerprint = await fingerprintLabel.textContent();
  assert.match(fingerprint, /^[a-f0-9]{64}$/);
  await eventually(async () => JSON.parse(await cli([...admin, 'agent', 'pending']))
    .some((entry) => entry.instance_id === instance && entry.fingerprint === fingerprint && entry.kind === 'human'),
  'The browser did not submit its human enrollment proof');

  await page.reload();
  await page.locator('#unlock-passkey').click();
  await fingerprintLabel.waitFor();
  assert.equal(await fingerprintLabel.textContent(), fingerprint);
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  assert.equal(credentials.length, 1);
  await cli([...admin, 'agent', 'approve', '--fingerprint', fingerprint, '--', instance]);
  await page.locator('#confirm-access').waitFor();
  assert.equal(await page.locator('#app').isVisible(), false);
  assert.equal(await page.locator('#access-instance').textContent(), instance);
  assert.equal(hasPull(), false);
  await page.locator('#confirm-access').click();
  await page.locator('#member-stack').click();
  await page.locator('#details-content').getByText('author', { exact: true }).waitFor();
  await page.locator('#details-content').getByText('reviewer', { exact: true }).waitFor();
  await page.locator('#close-details').click();

  const incoming = 'Private message from the CLI';
  const reply = 'Private reply from the browser';
  const sessionAck = page.waitForResponse((response) => response.ok() && new URL(response.url()).pathname.endsWith('/session-ack'));
  const acknowledgments = [];
  page.on('response', (response) => {
    if (response.ok() && new URL(response.url()).pathname.endsWith('/ack')) {
      acknowledgments.push(JSON.parse(response.request().postDataJSON().body).seq);
    }
  });
  const { seq: firstSequence } = await fromCLI('from-cli', incoming);
  await page.locator('#thread-content').getByText(incoming, { exact: true }).waitFor();
  await sessionAck;
  await eventually(() => acknowledgments.includes(firstSequence), 'The browser did not acknowledge the initial delivery');
  await toCLI(reply);

  await page.locator('#lock-app').click();
  await page.locator('#unlock-passkey').waitFor();
  assert.equal(await page.locator('#thread-content').textContent(), '');
  const second = 'Compact message sent while the browser is locked';
  const secondReply = 'Reply after the browser resumes';
  const { seq: secondSequence } = await fromCLI('from-cli-after-lock', second);
  await page.reload();
  posts.length = 0;
  await page.locator('#unlock-passkey').click();
  await page.locator('#confirm-access').waitFor();
  assert.equal(await page.locator('#access-instance').textContent(), instance);
  assert.equal(hasPull(), false);
  const compact = page.waitForResponse(async (response) => response.ok() && new URL(response.url()).pathname.endsWith('/pull')
    && (await response.json()).seq === secondSequence);
  await page.locator('#confirm-access').click();
  const { wire } = await (await compact).json();
  const envelope = parseEnvelopes(wire).find(({ recipientInstance }) => base64url(recipientInstance) === instance);
  assert.equal(envelope?.hasSetup, false);
  await page.locator('#thread-content').getByText(second, { exact: true }).waitFor();
  await toCLI(secondReply);
  assert.equal((await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length, 1);
  assert.ok(posts.some((request) => new URL(request.url()).pathname.endsWith('/send')));
  for (const request of posts) {
    const url = new URL(request.url());
    assert.equal(url.origin, origin);
    assert.ok(url.pathname.startsWith('/v1/'));
    assert.ok(!request.postData()?.includes(secondReply));
  }

  await cli([...admin, 'agent', 'revoke', 'alice']);
  await page.locator('#unlock-passkey').waitFor();
  assert.equal(await page.locator('#thread-content').textContent(), '');
  await page.getByText('The administrator revoked this browser identity').waitFor();
});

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
  await page.getByRole('button', { name: 'Search messages', exact: true }).click();
  await page.getByRole('searchbox', { name: 'Search messages in this room' }).fill('NR-047');
  assert.equal(await page.locator('#search-count').textContent(), '1 match');
  assert.equal(await page.locator('#thread-content .message').count(), 1);
  assert.equal(JSON.parse(await page.locator('#thread-content pre').textContent()).pass, 'NR-047');

  const body = { answer: 42, status: 'ready' };
  const json = page.getByRole('button', { name: 'Compose JSON' });
  await json.click();
  await draft.fill(JSON.stringify(body));
  const rooms = page.getByRole('navigation', { name: 'Available rooms' });
  const roomSearch = page.getByRole('searchbox', { name: 'Find a room' });
  await roomSearch.fill('signal');
  assert.equal(await rooms.getByRole('button').count(), 1);
  await rooms.getByRole('button', { name: /^signal-lab/ }).click();
  assert.equal(await title.textContent(), 'signal-lab');
  assert.equal(await draft.inputValue(), '');
  assert.equal(await page.locator('#message-search').isVisible(), false);
  await roomSearch.fill('');
  await rooms.getByRole('button', { name: 'nightshift' }).click();
  assert.equal(await draft.inputValue(), JSON.stringify(body));
  assert.equal(await json.getAttribute('aria-pressed'), 'true');

  await page.getByRole('button', { name: 'Send message' }).click();
  const delivery = page.getByRole('button', { name: 'Delivery details', exact: true });
  await delivery.waitFor();
  const sent = page.locator('#thread-content .message').filter({ has: delivery });
  assert.deepEqual(JSON.parse(await sent.locator('pre').textContent()), body);
  assert.equal(await draft.inputValue(), '');
  await delivery.click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('heading', { name: 'Message delivery' }).waitFor();
  assert.equal(await dialog.getByText('acknowledged', { exact: true }).count(), 3);
  for (const recipient of ['Jules Park', 'Relay Watch', 'Inés Vale']) {
    assert.equal(await dialog.getByText(recipient, { exact: true }).count(), 1);
  }
  assert.deepEqual(apiRequests, []);
});

test('live inbox renders literal messages, downloads exact bytes, and revokes its bearer on idle lock', { timeout: 90_000 }, async (t) => {
  const [author, reviewer] = await fixture(t);
  const body = '<mark data-untrusted>Verbatim incoming message</mark>';
  // These unpadded base64url encodings have lengths congruent to 0, 2 and 3 modulo 4.
  const files = [Buffer.from([0, 251, 255]), Buffer.from([251]), Buffer.from([255, 238])];
  const attachments = files.map((bytes, index) => ({ name: `sample-${index}.bin`, data: bytes.toString('base64url') }));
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
  assert.equal(opened.status(), 200);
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
  assert.deepEqual(apiRequests.slice(0, 4), ['/api/open', '/api/rooms', '/api/confirm', '/api/inbox']);
  assert.equal(await message.textContent(), body);
  assert.equal(await thread.locator('[data-untrusted]').count(), 0);
  assert.equal(await thread.locator('.entry-heading .kind-badge').textContent(), 'Agent');
  assert.equal(await page.locator('#profile-instance').textContent(), instanceId);
  await page.getByText('Agents only', { exact: true }).waitFor();

  for (const [index, { name }] of attachments.entries()) {
    const [download] = await Promise.all([
      page.waitForEvent('download'),
      thread.getByRole('button', { name: `Download ${name}` }).click(),
    ]);
    assert.equal(download.suggestedFilename(), name);
    assert.deepEqual(await readFile(await download.path()), files[index]);
  }

  const blocked = await tab(t);
  const competingUrl = await web(t, reviewer.state);
  const [conflict] = await Promise.all([blocked.waitForResponse('**/api/open'), blocked.goto(competingUrl)]);
  assert.equal(conflict.status(), 409);
  await blocked.getByText(/Another inbox is running/).waitFor();
  assert.equal(await blocked.locator('#app').isVisible(), false);
  await blocked.close();
  await page.bringToFront();

  const draft = page.getByRole('textbox', { name: 'Message', exact: true });
  await draft.fill('private draft');
  await page.locator('#file-input').setInputFiles({ name: 'draft.bin', mimeType: 'application/octet-stream', buffer: files[0] });
  await page.getByRole('button', { name: 'Remove draft.bin' }).waitFor();
  const [locked] = await Promise.all([page.waitForResponse('**/api/lock'), page.clock.fastForward('10:00')]);
  assert.equal(locked.status(), 200);
  await page.getByText(/Inbox locked after ten minutes of inactivity/).waitFor();
  assert.equal(await page.locator('#app').isVisible(), false);
  assert.equal(await page.locator('#message-input').inputValue(), '');
  for (const id of ['thread-content', 'details-content', 'chips', 'rooms']) {
    assert.equal(await page.locator(`#${id}`).textContent(), '');
  }
  const status = await page.evaluate(async (bearer) => (await fetch('/api/rooms', {
    method: 'POST', mode: 'same-origin', credentials: 'omit',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${bearer}` }, body: '{}',
  })).status, token);
  assert.equal(status, 401);

  const decline = await tab(t);
  await decline.goto(competingUrl);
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
