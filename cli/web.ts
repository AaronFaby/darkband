import { randomBytes, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { getAsset, isSea } from 'node:sea';
import type { DatabaseSync } from 'node:sqlite';
import { BackupDownload, backupBodyLimit } from './backup.ts';
import { dashboardClient } from './admin-dashboard.ts';
import { approveEnrollment, hostedDeployment, pendingEnrollments } from './hosted-admin.ts';
import { RelayResponseError } from './http.ts';
import { setupClient, setupIdentity } from './setup.ts';
import { version } from './version.ts';
import { requireEnrollment } from './provision.ts';
import { directory, lockSession, metadata, openExistingState, openState } from './state.ts';
import { createWebClient, WebClientError } from './web-client.ts';

const assets = new Map([
  ['/', { file: 'index.html', type: 'text/html; charset=utf-8' }],
  ['/favicon.svg', { file: 'favicon.svg', type: 'image/svg+xml; charset=utf-8' }],
  ['/style.css', { file: 'style.css', type: 'text/css; charset=utf-8' }],
  ['/task-format.js', { file: 'task-format.js', type: 'text/javascript; charset=utf-8' }],
  ['/app.js', { file: 'app.js', type: 'text/javascript; charset=utf-8' }],
]);
const approvalAssets = new Map([
  ['/', { file: 'approvals.html', type: 'text/html; charset=utf-8' }],
  ['/favicon.svg', assets.get('/favicon.svg')!],
  ['/app.js', { file: 'approvals.js', type: 'text/javascript; charset=utf-8' }],
  ['/style.css', assets.get('/style.css')!],
  ['/approvals.css', { file: 'approvals.css', type: 'text/css; charset=utf-8' }],
]);
const adminAssets = new Map([
  ['/', { file: 'admin.html', type: 'text/html; charset=utf-8' }],
  ['/favicon.svg', assets.get('/favicon.svg')!],
  ['/admin.js', { file: 'admin.js', type: 'text/javascript; charset=utf-8' }],
  ['/admin-view.js', { file: 'admin-view.js', type: 'text/javascript; charset=utf-8' }],
  ['/admin.css', { file: 'admin.css', type: 'text/css; charset=utf-8' }],
]);
const adminActions = new Set(['device-name', 'backup', 'open', 'lock', 'snapshot', 'invite', 'download', 'approve', 'deny',
  'quarantine', 'release', 'revoke', 'revoke-agent']);
const setupActions = new Set([...adminActions, 'restore-review', 'restore-cancel', 'restore', 'setup', 'initialize', 'deploy', 'verify',
  'owner-invite', 'replace', 'approve-owner', 'publish']);
const setupAssets = new Map(adminAssets);
setupAssets.set('/setup.js', { file: 'setup.js', type: 'text/javascript; charset=utf-8' });
setupAssets.set('/setup.css', { file: 'setup.css', type: 'text/css; charset=utf-8' });
const approvalActions = new Set(['open', 'lock', 'pending', 'approve']);
const actions = new Set(['open', 'confirm', 'lock', 'rooms', 'inbox', 'send', 'status', 'presence', 'history', 'idle']);
const launchLifetime = 5 * 60 * 1000;
const sessionLifetime = 60 * 60 * 1000;
const bodyLimit = 34 * 1024 * 1024;

function webEnrollment(db: DatabaseSync) {
  const role = metadata<string>(db, 'state:role');
  if ((role !== undefined && role !== 'agent-or-admin')
    || db.prepare("SELECT 1 FROM metadata WHERE name IN ('admin', 'hosted:admin') LIMIT 1").get()) {
    throw new Error('The web inbox requires enrolled instance state');
  }
  const enrollment = requireEnrollment(db);
  if (enrollment.hosted && !enrollment.installed) throw new Error('Complete hosted enrollment before opening the web inbox');
  if (!db.prepare('SELECT 1 FROM rooms LIMIT 1').get()) throw new Error('Accept a room before opening the web inbox');
  return enrollment;
}

function checkState(workspace: string) {
  const db = openExistingState(workspace, 'Enroll an instance and accept a room before opening the web inbox');
  try { webEnrollment(db); } finally { db.close(); }
}

function matches(header: string | undefined, token: string | undefined): boolean {
  if (header === undefined || token === undefined || !/^Bearer [A-Za-z0-9_-]{43}$/.test(header)) return false;
  return timingSafeEqual(Buffer.from(header.slice(7)), Buffer.from(token));
}

function reply(response: ServerResponse, status: number, payload: unknown) {
  const body = JSON.stringify(payload);
  response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  response.end(body);
}

function failure(response: ServerResponse, status: number, error: string) {
  response.shouldKeepAlive = false;
  reply(response, status, { error });
}

async function readBody(request: IncomingMessage, length: number): Promise<Record<string, unknown> | undefined> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) chunks.push(chunk as Buffer);
  const bytes = Buffer.concat(chunks);
  if (bytes.length !== length) return undefined;
  try {
    const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    // Invalid UTF-8 and invalid JSON use the same response.
  }
}

// Only fixed operator guidance crosses the HTTP boundary, never raw relay or database errors.
function approvalFailure(response: ServerResponse, error: unknown) {
  if (error instanceof RelayResponseError) {
    if (error.status === 403 && error.code === 'enrollment_denied') return failure(response, 403, 'The invitation was denied. Refresh the list.');
    if (error.status === 403 && error.code === 'enrollment_expired') return failure(response, 403, 'The invitation expired. Issue a new invitation.');
    if (error.status === 403 && error.code === 'agent_revoked') return failure(response, 403, 'The agent has been revoked.');
    if (error.status === 409 && error.code === 'missing_enrollment_proof') return failure(response, 409, 'The enrollment proof is missing. Refresh the list.');
  }
  if (error instanceof Error) {
    switch (error.message) {
      case 'Confirmed instance fingerprint does not match':
        return failure(response, 409, 'The enrollment fingerprint changed. Refresh the list and verify the key with the agent again.');
      case 'This instance has no pending enrollment proof':
        return failure(response, 409, 'The enrollment proof is missing. Refresh the list.');
      case 'This agent has been revoked':
        return failure(response, 403, 'The agent has been revoked.');
      case 'Approval session or pending agent enrollment is no longer active':
      case 'This enrollment invitation belongs to a retired administrator':
      case 'Unknown agent invitation':
        return failure(response, 403, 'This invitation is no longer eligible for agent approval. Refresh the list.');
    }
  }
  return failure(response, 503, 'Unable to confirm enrollment state. Refresh the list and check the relay before retrying.');
}

function approvalClient(db: DatabaseSync, organization: ReturnType<typeof hostedDeployment>, active: () => boolean) {
  // The operator supplies the fingerprint independently. Never offer the relay's value for copying.
  const reviewed = new Map<string, string>();
  return async (action: string, input: unknown) => {
    if (!input || typeof input !== 'object' || Array.isArray(input)) throw new WebClientError('Expected an object.');
    const fields = input as Record<string, unknown>;
    if (action === 'pending' && Object.keys(fields).length === 0) {
      reviewed.clear();
      const entries = await pendingEnrollments(db, true, true);
      return { ...organization, entries: entries.map(entry => {
        if (!('name' in entry)) throw new Error('Expected a new agent');
        if ('fingerprint' in entry) reviewed.set(entry.instance_id, entry.fingerprint);
        return { name: entry.name, instance: entry.instance_id, coHosted: entry.co_hosted, ready: 'fingerprint' in entry };
      }) };
    }
    const { instance, fingerprint } = fields;
    if (action !== 'approve' || Object.keys(fields).length !== 2 || typeof instance !== 'string'
      || typeof fingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(fingerprint)) {
      throw new WebClientError('Expected an instance ID and a lowercase SHA-256 fingerprint.');
    }
    if (reviewed.get(instance) !== fingerprint) {
      throw new WebClientError('The reported fingerprint does not match this pending enrollment. Verify both values again.', 409);
    }
    await approveEnrollment(db, instance, fingerprint, true, active);
    reviewed.delete(instance);
    return { ok: true };
  };
}

export async function startWeb(path?: string, approvals: boolean | 'admin' | 'setup' = false) {
  const lifetimeSignal = new AbortController();
  const setup = approvals === 'setup';
  const dashboard = approvals === 'admin' || setup;
  const lockedMessage = dashboard ? 'The administration dashboard is locked.' : 'The web inbox is locked.';
  if (approvals && !path) throw new Error('Approvals require a hosted administrator directory');
  const target = approvals && path && !setup ? hostedDeployment(path, dashboard) : undefined;
  if (!approvals && path !== undefined) checkState(path);
  const workspace = path === undefined ? undefined : directory(path, setup, true);
  const setupId = setup && workspace ? setupIdentity(workspace) : undefined;
  const routes = setup ? setupActions : dashboard ? adminActions : approvals ? approvalActions : actions;
  const files = new Map([...(setup ? setupAssets : dashboard ? adminAssets : approvals ? approvalAssets : assets)].map(([route, { file, type }]) => {
    const body = isSea() ? getAsset(`web/${file}`, 'utf8') : readFileSync(new URL(`../web/${file}`, import.meta.url), 'utf8');
    return [route, { type, body: route === '/' ? body.replace('<code id="app-version">dev</code>', `<code id="app-version">${version}</code>`) : body }];
  }));
  let launchToken = workspace === undefined ? undefined : randomBytes(32).toString('base64url');
  let sessionToken: string | undefined;
  let expiresAt = 0;
  let wallDeadline = 0;
  let expiry: NodeJS.Timeout | undefined;
  let sessionLock: DatabaseSync | undefined;
  let db: DatabaseSync | undefined;
  let client: ReturnType<typeof createWebClient> | undefined;
  let busy = false;
  let previewed = false;
  let confirmed = false;
  let origin: string;

  function closeState() {
    client = undefined;
    try { db?.close(); }
    finally {
      db = undefined;
      sessionLock?.close();
      sessionLock = undefined;
    }
  }

  function lock() {
    lifetimeSignal.abort();
    launchToken = undefined;
    sessionToken = undefined;
    previewed = false;
    confirmed = false;
    clearTimeout(expiry);
    if (!busy) closeState();
  }

  function startExpiry(lifetime: number) {
    clearTimeout(expiry);
    expiresAt = performance.now() + lifetime;
    wallDeadline = Date.now() + lifetime;
    expiry = setTimeout(lock, lifetime).unref();
  }

  // The monotonic clock can pause while a laptop sleeps.
  function active() {
    return performance.now() < expiresAt && Date.now() < wallDeadline;
  }

  function authorized(header: string | undefined, opening = false) {
    if ((launchToken || sessionToken) && !active()) lock();
    return matches(header, opening ? launchToken : sessionToken);
  }

  async function handle(request: IncomingMessage, response: ServerResponse) {
    for (const [name, value] of Object.entries({
      'Cache-Control': 'no-store',
      'Content-Security-Policy': `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src ${workspace === undefined ? "'none'" : origin}; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'; worker-src 'none'`,
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
    })) response.setHeader(name, value);

    const headers = request.headers;
    const site = headers['sec-fetch-site'];
    if (request.headersDistinct.host?.length !== 1 || `http://${headers.host}` !== origin
      || (headers.origin !== undefined && headers.origin !== origin)
      || (site !== undefined && site !== 'none' && site !== 'same-origin')) {
      return failure(response, 403, 'Forbidden request.');
    }
    const file = files.get(request.url ?? '');
    if (file) {
      if (request.method !== 'GET') return failure(response, 405, 'Method not allowed.');
      if (headers['transfer-encoding'] !== undefined || (headers['content-length'] ?? '0') !== '0') {
        return failure(response, 400, 'Unexpected request body.');
      }
      response.writeHead(200, { 'Content-Type': file.type });
      response.end(file.body);
      return;
    }

    const action = request.url?.startsWith('/api/') ? request.url.slice(5) : '';
    if (workspace === undefined || !routes.has(action)) return failure(response, 404, 'Not found.');
    if (request.method !== 'POST') return failure(response, 405, 'Method not allowed.');
    if (headers.origin !== origin || site !== 'same-origin' || headers['sec-fetch-mode'] !== 'same-origin'
      || headers['sec-fetch-dest'] !== 'empty' || headers.cookie !== undefined) {
      return failure(response, 403, 'Forbidden request.');
    }
    const authorization = headers.authorization;
    if (request.headersDistinct.authorization?.length !== 1 || !authorized(authorization, action === 'open')) {
      return failure(response, 401, lockedMessage);
    }
    if (headers['content-type'] !== 'application/json' || headers['content-encoding'] !== undefined
      || headers['transfer-encoding'] !== undefined) {
      return failure(response, 415, 'Expected an application/json request.');
    }
    const length = Number(headers['content-length']);
    if (!Number.isSafeInteger(length) || length < 2 || length > (action === 'send' ? bodyLimit : action === 'restore-review' ? backupBodyLimit : 4096)) {
      return failure(response, 413, 'Invalid request length.');
    }

    if (action === 'open' || action === 'confirm' || action === 'lock') {
      const input = await readBody(request, length);
      if (!input || Object.keys(input).length !== 0) return failure(response, 400, 'Expected an empty JSON object.');
      if (!authorized(authorization, action === 'open')) {
        return failure(response, 401, lockedMessage);
      }
      if (action === 'lock') {
        lock();
        return reply(response, 200, { ok: true });
      }
      if (action === 'confirm') {
        if (!previewed) return failure(response, 409, 'Verify the inbox identity before continuing.');
        confirmed = true;
        return reply(response, 200, { ok: true });
      }
      if (setup) {
        try {
          db = openState(workspace);
          if (metadata(db, 'setup:id') !== setupId) {
            lock();
            return failure(response, 409, 'Setup directory changed. Start a new session.');
          }
          client = setupClient(db, workspace, () => !!sessionToken && active(), lifetimeSignal.signal);
        } catch (error) {
          lock();
          throw error;
        }
      } else if (approvals) {
        const organization = hostedDeployment(workspace, dashboard);
        if (target?.masterHash !== organization.masterHash || target.relay !== organization.relay) {
          lock();
          return failure(response, 409, 'Administrator state changed. Start a new session.');
        }
        try {
          db = openState(workspace);
          client = (dashboard ? dashboardClient : approvalClient)(db, organization, () => !!sessionToken && active());
        } catch (error) {
          closeState();
          throw error;
        }
      } else {
        checkState(workspace);
        try {
          sessionLock = lockSession(workspace, 'inbox');
        } catch (error) {
          if (error instanceof Error && error.message === 'An inbox is already running for this state directory') {
            return failure(response, 409, 'Another inbox is running for this state directory.');
          }
          throw error;
        }
        try {
          db = openState(workspace);
          client = createWebClient(db, webEnrollment(db));
        } catch (error) {
          closeState();
          throw error;
        }
      }
      launchToken = undefined;
      sessionToken = randomBytes(32).toString('base64url');
      previewed = false;
      confirmed = false;
      const lifetime = approvals ? launchLifetime : sessionLifetime;
      startExpiry(lifetime);
      return reply(response, 200, { token: sessionToken, expiresAt: wallDeadline, ...(setup && { setup: true }) });
    }

    if (!approvals && action !== 'rooms' && !confirmed) return failure(response, 403, 'Confirm access before opening the inbox.');
    if (busy) return failure(response, 409, 'The web inbox is busy. Try again.');
    busy = true;
    try {
      const input = await readBody(request, length);
      if (!input) return failure(response, 400, 'Expected a JSON object.');
      if (!authorized(authorization) || !client) return failure(response, 401, lockedMessage);
      const result = await client(action, input);
      using backup = result instanceof BackupDownload ? result : undefined;
      if (!authorized(authorization)) return failure(response, 401, lockedMessage);
      if (action === 'rooms') previewed = true;
      reply(response, 200, result);
      // Expiry after committing the encrypted response must not strand it without its key.
      if (backup) await backup.disclose();
    } catch (error) {
      if (response.headersSent || response.destroyed) throw error;
      if (!authorized(authorization)) return failure(response, 401, lockedMessage);
      if (error instanceof WebClientError) return failure(response, error.status, error.message);
      if (dashboard && action !== 'approve' && action !== 'deny') return failure(response, 503, 'Could not confirm the operation. Check the relay and refresh before retrying.');
      if (approvals) return approvalFailure(response, error);
      throw error;
    } finally {
      busy = false;
      if (!sessionToken) closeState();
    }
  }

  const server = createServer({ headersTimeout: 5_000, requestTimeout: 10_000, connectionsCheckingInterval: 1_000 }, (request, response) => {
    void handle(request, response).catch(() => {
      if (response.headersSent) response.destroy();
      else failure(response, 500, 'The web inbox could not complete the request.');
    });
  });
  server.maxConnections = 16;
  server.on('checkContinue', (_request, response) => failure(response, 417, 'Unsupported request expectation.'));
  server.on('close', lock);
  if (setup && workspace) sessionLock = lockSession(workspace, 'setup');
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve();
    });
  }).catch(error => {
    lock();
    throw error;
  });
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Unable to bind the local web inbox');
  origin = `http://127.0.0.1:${address.port}`;
  if (launchToken) startExpiry(launchLifetime);
  return { server, url: `${origin}/#${launchToken ?? 'demo'}` };
}
