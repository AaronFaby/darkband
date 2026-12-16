import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { after, before, test } from 'node:test';
import { chromium } from 'playwright-core';
import { createWebClient } from '../cli/web-client.ts';
import { startWeb } from '../cli/web.ts';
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
