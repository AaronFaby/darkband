import { createView } from './admin-view.js';

const launch = location.hash.slice(1);
history.replaceState(null, '', '/');
let token;
let clearSetup;
let expiresAt;
let timer;
let data;
let closed = false;
let busy = false;
const downloads = new Set();

function post(action, body, credential) {
  return fetch('/api/' + action, {
    method: 'POST', mode: 'same-origin', referrerPolicy: 'same-origin', credentials: 'omit', redirect: 'error', cache: 'no-store',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + credential },
    body: JSON.stringify(body), keepalive: action === 'lock',
  });
}

function lock() {
  if (closed) return;
  closed = true;
  clearInterval(timer);
  if (token) void post('lock', {}, token).catch(() => {});
  token = data = undefined;
  for (const url of downloads) URL.revokeObjectURL(url);
  downloads.clear();
  clearSetup?.();
  view.clear();
}

function tick() {
  if (!token) return;
  if (Date.now() >= expiresAt) lock();
  else view.countdown((expiresAt - Date.now()) / 1000);
}

class RequestError extends Error {}

async function request(action, body = {}) {
  tick();
  if (!token) throw Error();
  const response = await post(action, body, token);
  if (response.status === 401) lock();
  const result = await response.json();
  tick();
  // Only a confirmed encrypted download can finish after lock. Setup also uses "backup".
  if (!token && !(action === 'backup' && 'revision' in body && response.ok)) throw Error();
  if (!response.ok) throw new RequestError(result.error);
  return result;
}

async function refresh() {
  const next = await request('snapshot');
  data = next;
  view.render(data);
}

function saveDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  downloads.add(url);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => {
    downloads.delete(url);
    URL.revokeObjectURL(url);
  }, 10000);
}

function download(invite) {
  saveDownload(new Blob([JSON.stringify(invite) + '\n'], { type: 'application/json' }),
    'darkband-' + invite.grant.instanceId + '.json');
}

async function run(action, body, message, confirmation) {
  if (!token || busy) return;
  const isDownload = action === 'download' || action === 'backup';
  busy = true;
  view.busy(true);
  view.message('');
  try {
    if (confirmation && !await view.confirm(confirmation)) return;
    if (!token) return;
    if (action !== 'snapshot') {
      const result = await request(action, { ...body, revision: data.revision });
      if (action === 'download') download(result.invite);
      if (action === 'backup') {
        const invalid = new RequestError('Invalid backup response. Create a new backup.');
        if (typeof result?.id !== 'string' || !/^[a-f0-9]{16}$/.test(result.id) || typeof result.file !== 'string') throw invalid;
        let bytes;
        try { bytes = Uint8Array.from(atob(result.file), char => char.charCodeAt(0)); }
        catch { throw invalid; }
        if (!bytes.length) throw invalid;
        const digest = await crypto.subtle.digest('SHA-256', bytes);
        const id = Array.from(new Uint8Array(digest, 0, 8), byte => byte.toString(16).padStart(2, '0')).join('');
        if (id !== result.id) throw invalid;
        tick();
        const filename = 'darkband-admin-' + result.id + '.dbak';
        saveDownload(new Blob([bytes], { type: 'application/octet-stream' }), filename);
        message = 'Download requested. Save the recovery key for ' + result.id + ' from the administrator terminal and keep it separate from the backup.';
      }
    }
    if (!isDownload) await refresh();
    if (token) view.message(message);
  } catch (error) {
    if (!token) return;
    const detail = error instanceof RequestError ? error.message : 'Request interrupted. Check the current state before retrying.';
    if (action !== 'snapshot' && !isDownload) {
      try { await refresh(); } catch { lock(); }
    }
    if (token) view.message(detail, true);
  } finally {
    busy = false;
    if (token) view.busy(false);
  }
}

function recipient(instance) {
  return data.invitations.find(entry => entry.instance === instance).name + ' · ' + instance;
}

const view = createView({
  lock,
  refresh: () => run('snapshot', {}, 'Directory refreshed.'),
  invite: options => run('invite', options, 'Invitation created for ' + options.name + '. Download and deliver it privately.'),
  download: instance => run('download', { instance }, 'Remove downloaded copies after enrollment.', {
    title: 'Download private invitation?', label: 'Download',
    description: recipient(instance) + '. Save this file privately and share it only with the intended recipient.',
  }),
  backup: () => run('backup', {}, '', {
    title: 'Download encrypted administrator backup?', label: 'Download backup',
    description: 'Use the terminal running this dashboard. It shows a fresh recovery key once, with the backup ID. Check the ID against the filename and store the key separately from the file.',
  }),
  approve: (instance, fingerprint) => run('approve', { instance, fingerprint: fingerprint.trim() }, 'Enrollment approved.', {
    title: 'Approve enrollment?', label: 'Approve',
    description: recipient(instance) + '. Confirm you verified this instance ID and key fingerprint independently. ' + fingerprint.trim(),
  }),
  deny: instance => run('deny', { instance }, 'Invitation denied.', {
    title: 'Deny invitation?', label: 'Deny', description: recipient(instance) + '. The recipient will need a new invitation.',
  }),
  deviceName: (instance, name) => run('device-name', { instance, name }, name ? 'Device name saved.' : 'Device name cleared.'),
  change(action, id) {
    const identity = action === 'revoke-agent';
    const member = data.instances.find(entry => identity ? entry.agent_id === id : entry.instance_id === id);
    const [label, consequence] = {
      quarantine: ['Quarantine sends', 'Pauses outgoing sends. This instance can still receive messages.'],
      release: ['Resume sends', 'This instance will be able to send messages again.'],
      revoke: ['Revoke instance', 'Permanently revokes this instance. Other instances of this identity are unaffected.'],
      'revoke-agent': ['Revoke identity', 'Permanently revokes every instance and prevents new enrollments for this identity.'],
    }[action];
    const target = [member.role, !identity && member.deviceName, id].filter(Boolean).join(' · ');
    return run(action, identity ? { agent: id } : { instance: id }, 'Directory updated for ' + member.role + '.', {
      title: label + '?', label, description: target + '. ' + consequence,
      expected: identity ? member.role : action === 'revoke' ? id : undefined,
    });
  },
});

window.addEventListener('pagehide', lock);
document.addEventListener('visibilitychange', tick);
window.addEventListener('focus', tick);

async function open() {
  if (!/^[A-Za-z0-9_-]{43}$/.test(launch)) {
    lock();
    view.message('Open the entire one-time link from the terminal, including the part after #. Reloading clears the session.', true);
    return;
  }
  const response = await post('open', {}, launch);
  if (!response.ok) {
    lock();
    view.message(response.status === 401 ? 'This link has expired or already been used.'
      : response.status === 403 ? 'Darkband could not verify the browser request. Open a fresh link directly on this computer.'
      : 'Could not start the administration session. Check the terminal and try again.', true);
    return;
  }
  const session = await response.json();
  if (closed) return void post('lock', {}, session.token).catch(() => {});
  token = session.token;
  expiresAt = session.expiresAt;
  timer = setInterval(tick, 1000);
  tick();
  if (session.setup) {
    const style = document.createElement('link');
    style.rel = 'stylesheet';
    style.href = '/setup.css';
    document.head.append(style);
    const { startSetup } = await import('./setup.js');
    if (!token) return;
    clearSetup = startSetup({ request, download, finish: async restored => {
      await refresh();
      document.querySelector(restored ? '[data-page="security"]' : '[data-page="invitations"]').click();
      view.message(restored ? 'Administrator restored. Review the directory and download a fresh backup.'
        : 'Setup complete. Invite your first collaborator.');
    } });
    return;
  }
  await refresh();
  view.message('');
}

open().catch(() => {
  lock();
  view.message('Unable to open the dashboard. Check your administrator state and start a new session.', true);
});
