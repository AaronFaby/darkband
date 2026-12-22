const $ = id => document.getElementById(id);
let token = location.hash.slice(1);
history.replaceState(null, '', '/');
let busy = false;

async function request(action, body = {}) {
  const response = await fetch('/api/' + action, {
    method: 'POST', mode: 'same-origin', referrerPolicy: 'same-origin', credentials: 'omit', redirect: 'error',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify(body), keepalive: action === 'lock',
  });
  const result = await response.json();
  if (response.status === 401) lock();
  if (!response.ok) throw Error(result.error);
  return result;
}

function lock() {
  if (token) void request('lock').catch(() => {});
  token = '';
  $('requests').replaceChildren();
  $('relay').textContent = $('pin').textContent = '';
  $('session').hidden = $('lock').hidden = true;
  $('status').textContent = 'Locked. Run darkband web --approvals again for a new private link.';
}

function card(entry) {
  const node = $('entry').content.firstElementChild.cloneNode(true);
  node.querySelector('h3').textContent = entry.name;
  node.querySelector('span').textContent = entry.coHosted ? 'Co-hosted' : 'Independent';
  node.querySelector('code').textContent = entry.instance;
  if (!entry.ready) return node;
  node.querySelector('.waiting').hidden = true;
  node.querySelector('.invite-form').hidden = false;
  const input = node.querySelector('input');
  const button = node.querySelector('button');
  const error = node.querySelector('.error');
  input.oninput = () => {
    button.disabled = !/^[a-f0-9]{64}$/.test(input.value.trim());
    error.textContent = '';
  };
  button.onclick = async () => {
    if (busy || !token) return;
    busy = input.disabled = button.disabled = $('refresh').disabled = true;
    try {
      await request('approve', { instance: entry.instance, fingerprint: input.value.trim() });
      if (!token) return;
      node.remove();
      $('status').textContent = 'Approved ' + entry.name + '.';
      $('refresh').focus();
    } catch (e) {
      error.textContent = e.message;
      input.value = '';
      input.disabled = false;
      input.focus();
    } finally {
      busy = $('refresh').disabled = false;
    }
  };
  return node;
}

async function refresh() {
  if (busy || !token) return;
  busy = $('refresh').disabled = true;
  $('requests').replaceChildren();
  $('status').textContent = 'Checking invitations…';
  try {
    const { entries, relay, masterHash } = await request('pending');
    if (!token) return;
    $('relay').textContent = relay;
    $('pin').textContent = masterHash;
    $('requests').replaceChildren(...entries.map(card));
    $('status').textContent = entries.length ? '' : 'No pending agent invitations.';
  } catch (e) {
    if (token) $('status').textContent = e.message;
  } finally {
    busy = $('refresh').disabled = false;
  }
}

$('refresh').onclick = refresh;
$('lock').onclick = lock;
addEventListener('pagehide', lock);
try {
  if (!/^[A-Za-z0-9_-]{43}$/.test(token)) throw Error();
  const session = await request('open');
  if (token) {
    token = session.token;
    setTimeout(lock, Math.max(0, session.expiresAt - Date.now()));
    $('session').hidden = $('lock').hidden = false;
    await refresh();
  }
} catch {
  lock();
}
