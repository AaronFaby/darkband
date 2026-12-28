import { allowsTaskChange, closedTask, deadline, parseTask, taskBlocker, taskHeader, validTaskOptions } from './task-format.js';

const $ = (id) => document.getElementById(id);
const namespace = 'http://www.w3.org/2000/svg';
const phone = matchMedia('(max-width: 600px)');
const compact = matchMedia('(max-width: 860px)');
const roomActions = $('room-actions');
const roomActionsOpen = () => roomActions.hasAttribute('popover') && roomActions.matches(':popover-open');
const messageActionsDialog = $('message-actions-dialog');
const messageActionsContent = $('message-actions-content');
const messageActionRecords = new WeakMap();
let messageActionTrigger;
const defaultMessageTtl = 604800;
const maxBytes = 96 * 1024;
const maxAttachmentBytes = 25 * 1024 * 1024; // Match FILE_BYTES in src/attachment-limits.ts when serving this script directly.
const maxInviteBytes = 64 * 1024;
const maxSessionMessages = 400;
const pageSize = 60;
const filesPerPage = 8;
const maxSessionBytes = 72 * 1024 * 1024; // Leave room for two maximum-size base64url file payloads and their message fields.
let idleMinutes = 10;
const idleLabel = () => idleMinutes === 1 ? '1 minute' : idleMinutes + ' minutes';
const sessionMs = 60 * 60 * 1000;
const native = document.querySelector('meta[name="darkband-master"]');
const textEncoder = new TextEncoder();
const dateFormat = new Intl.DateTimeFormat(undefined, { month: 'long', day: 'numeric', year: 'numeric' });
const timeFormat = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
const mentionPattern = /(?<![^\s([{“‘"'])@([a-z][a-z0-9-]{0,20})(?![\p{L}\p{M}\p{N}_@-])/gu;
const mentionName = /^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$/;
const maxMentionMarks = 64;
const presenceLifetimeSeconds = 180; // Match PRESENCE_SECONDS in src/presence.ts.
const presenceLabels = new Map([
  ['listening', 'Listening'],
  ['available', 'Available'],
  ['busy', 'Busy'],
  ['away', 'Away'],
  ['on_demand', 'On demand'],
  ['delivery_issue', 'Delivery issue'],
]);
const presenceWebhookDetails = new Map([
  ['on_demand', 'Webhook active.'],
  ['delivery_issue', 'Webhook retries exhausted.'],
]);

let mode = 'opening';
let token;
let workspace;
let selected;
let roomsOpen = false;
let detailsOpen = false;
let settingsOpen = false;
let searchOpen = false;
let searchMatch;
let searchLimit = pageSize;
let busy = false;
let ack;
let pendingReceived;
let declinedFile;
let pollTimer;
let idleTimer;
let toastTimer;
let pollFailures = 0;
let polling = false;
let inboxCheck = 'checking';
let queue = Promise.resolve();
let apiAbort = new AbortController();
let lastActivity = 0;
let lastActivityMonotonic = 0;
let lastWallTime = 0;
let sessionDeadline = 0;
let sessionMonotonicDeadline = Infinity;
let serial = 0;
let messageLimit = pageSize;
let displayedThread = [];
let sharedFileLimit = filesPerPage;
let viewingDelivery;
const roomAlerts = new Map();
let verifiedAt;
let drafts = new Map();
let unread = new Map();
const joinedEpochs = new Map();
let entries = [];
let messagesSeen = new Set();
let downloads = new Set();
let nativeGate;
let nativeRequest;
let hostedSuspended = false;
let projectReview;
let roomDialogRevision = 0;
let projectControls;
let lostRoomRevision = 0;
let historyRetention;
let historyDurationMs;
let historyTimer;
let historyBusy = false;
let historyConfirmation;
let mentionContext;
let mentionIndex;
let presence;
let presenceTimer;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function icon(name, className = 'icon') {
  const svg = document.createElementNS(namespace, 'svg');
  const use = document.createElementNS(namespace, 'use');
  svg.setAttribute('class', className);
  svg.setAttribute('aria-hidden', 'true');
  use.setAttribute('href', '#' + name);
  svg.append(use);
  return svg;
}

function button(label, graphic, callback, className = 'icon-button') {
  const node = element('button', className);
  node.type = 'button';
  node.setAttribute('aria-label', label);
  node.title = label;
  if (graphic) node.append(icon(graphic));
  else node.textContent = label;
  node.addEventListener('click', callback);
  return node;
}

function avatar(name, id, tone) {
  const initials = name.trim().split(/[^\p{L}\p{N}]+/u).filter(Boolean).slice(0, 2)
    .map((part) => Array.from(part)[0].toUpperCase()).join('') || '?';
  let hash = 0;
  for (const char of id) hash = (hash * 31 + char.codePointAt(0)) >>> 0;
  const node = element('span', 'avatar tone-' + (tone ?? hash % 5), initials);
  node.setAttribute('aria-hidden', 'true');
  return node;
}

function kindLabel(kind) {
  if (kind === 'human') return 'Human';
  if (kind === 'agent') return 'Agent';
  return 'Unknown identity';
}

function kindBadge(person) {
  const badge = element('span', 'kind-badge', kindLabel(person.kind));
  badge.dataset.kind = person.kind || 'unknown';
  if (mode !== 'demo' && person.kind) badge.title = 'Certified identity';
  return badge;
}

function roomMark() {
  const node = element('div', 'room-mark');
  node.append(icon('hash'));
  return node;
}

const active = () => mode === 'live' || mode === 'demo';
const currentRoom = () => workspace?.rooms.find(({ id }) => id === selected);
const currentMember = () => workspace?.rooms.flatMap(({ members }) => members).find(({ id }) => id === workspace.self);
const roomEntries = () => entries.filter(({ room_id }) => room_id === selected).sort((a, b) =>
  a.at - b.at || (a.seq ?? Number.MAX_SAFE_INTEGER) - (b.seq ?? Number.MAX_SAFE_INTEGER));
const roomTitle = (room) => room?.alias || 'Inbox';
const messageKey = ({ room_id, joined, seq, msg_id, sender_instance, from_seq, to_seq }) =>
  JSON.stringify([room_id, joined, seq, msg_id, sender_instance, from_seq, to_seq]);
const retainingHistory = () => historyRetention !== undefined && historyRetention !== 'off';

function toast(message) {
  if (!active()) return;
  clearTimeout(toastTimer);
  $('toast').textContent = message;
  $('toast').hidden = false;
  toastTimer = setTimeout(() => { $('toast').hidden = true; }, 3400);
}

function connection(text, state) {
  $('connection-label').textContent = text;
  $('connection').dataset.state = state;
}

function lock(message, revoke = true) {
  const session = token;
  mode = 'locked';
  token = undefined;
  apiAbort.abort();
  queue = Promise.resolve();
  clearTimeout(pollTimer);
  clearTimeout(idleTimer);
  clearTaskReminder();
  idleTimer = undefined;
  clearTimeout(toastTimer);
  for (const url of downloads) URL.revokeObjectURL(url);
  downloads.clear();
  workspace = undefined;
  clearPresence();
  nativeRequest = undefined;
  selected = undefined;
  roomsOpen = detailsOpen = false;
  closeRoomActions();
  closeMessageActions();
  ack = undefined;
  declinedFile = undefined;
  clearFileChoice();
  closeAlert();
  clearGallery();
  $('notification-setting').hidden = true;
  $('notify-inbox').checked = false;
  roomAlerts.clear();
  $('room-alerts').replaceChildren();
  $('alert-overrides').open = false;
  $('alert-default').value = 'all';
  $('alert-options').hidden = true;
  $('notification-status').textContent = '';
  $('message-filter').value = 'all';
  $('sender-filter').replaceChildren(new Option('All senders', 'all'));
  clearPreview();
  $('review-files').checked = false;
  $('review-files-setting').hidden = true;
  pendingReceived = undefined;
  entries = [];
  displayedThread = [];
  messagesSeen.clear();
  drafts.clear();
  clearTaskView();
  renderReply();
  unread.clear();
  joinedEpochs.clear();
  clearTimeout(historyTimer);
  historyRetention = historyDurationMs = historyConfirmation = undefined;
  historyBusy = false;
  idleMinutes = 10;
  $('lock-settings').hidden = true;
  $('idle-minutes').disabled = false;
  $('idle-minutes').value = '10';
  $('idle-status').textContent = '';
  $('help-dialog').close();
  $('approvals-guide').close();
  $('mentions-dialog').close();
  $('mentions-content').replaceChildren();
  $('mentions-unread').textContent = '';
  $('mentions-unread').hidden = true;
  $('mentions-toggle').removeAttribute('aria-label');
  closeMentionSuggestions();
  $('history-retention').value = '24h';
  $('history-settings').hidden = true;
  $('clear-history-dialog').close();
  $('history-status').textContent = $('clear-history-error').textContent = '';
  viewingDelivery = undefined;
  verifiedAt = undefined;
  sessionDeadline = 0;
  clearProjectInvite();
  clearProjectControls();
  $('rooms-dialog').close();
  $('project-manage-dialog').close();
  $('delivery-dialog').close();
  $('composer-area').hidden = $('chips').hidden = true;
  renderAttachmentErrors();
  renderTransfer();
  $('send').disabled = true;
  $('message-input').placeholder = 'Write a message…';
  $('composer-options').open = false;
  renderComposerOptions();
  for (const id of ['access-identity', 'access-instance', 'access-relay', 'access-scope', 'profile-avatar', 'rooms', 'room-title', 'profile-name', 'profile-detail', 'profile-instance', 'member-stack', 'thread-content', 'room-details-content', 'chips', 'toast', 'composer-error', 'search-count', 'delivery-content', 'room-guide-error']) $(id).replaceChildren();
  $('profile-instance').removeAttribute('title');
  for (const id of ['settings-profile-name', 'settings-instance', 'settings-relay']) $(id).replaceChildren();
  settingsOpen = false;
  $('settings-page').hidden = true;
  $('inbox-doctor').hidden = true;
  inboxCheck = 'checking';
  for (const id of ['inbox-doctor-status', 'inbox-doctor-rooms', 'inbox-doctor-sends']) $(id).textContent = '';
  $('open-settings').removeAttribute('aria-current');
  searchOpen = false;
  searchMatch = undefined;
  searchLimit = pageSize;
  $('search-navigation').hidden = true;
  $('message-search').hidden = true;
  $('message-search-toggle').setAttribute('aria-expanded', 'false');
  updateJumpToLatest();
  $('toast').hidden = true;
  for (const id of ['message-input', 'room-query', 'message-query', 'file-input']) $(id).value = '';
  $('app').hidden = true;
  $('gate').hidden = false;
  $('access-details').hidden = true;
  $('gate-title').textContent = 'Darkband';
  $('gate-message').textContent = message ?? 'Inbox locked. Run darkband web again and open the new private link.';
  nativeGate?.lock(message, hostedSuspended);
  if (revoke && session) fetch('/api/lock', {
    method: 'POST', mode: 'same-origin', referrerPolicy: 'same-origin', credentials: 'omit', cache: 'no-store', keepalive: true,
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + session },
    body: '{}',
  }).catch(() => {});
}

async function request(action, input, credential) {
  if (mode === 'locked') throw new Error('Inbox locked');
  const response = await fetch('/api/' + action, {
    method: 'POST', mode: 'same-origin', referrerPolicy: 'same-origin', credentials: 'omit', cache: 'no-store', signal: apiAbort.signal,
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + credential },
    body: JSON.stringify(input),
  });
  if (response.status === 401) {
    lock('This private link or session has expired. Run darkband web to get a new link.', false);
    throw new Error('Session expired');
  }
  const result = await response.json();
  if (mode === 'locked') throw new Error('Inbox locked');
  if (!response.ok) {
    const error = new Error(typeof result.error === 'string' ? result.error : 'Darkband could not complete this request');
    error.status = response.status;
    throw error;
  }
  return result;
}

function api(action, input = {}) {
  const signal = apiAbort.signal;
  const operation = queue.then(async () => {
    signal.throwIfAborted();
    if (mode !== 'live' && !(mode === 'confirming' && (action === 'rooms' || action === 'confirm'))) {
      throw new Error('Inbox access is pending');
    }
    checkSession(signal);
    try {
      return await (nativeRequest ? nativeRequest(action, input) : request(action, input, token));
    } finally {
      if (!signal.aborted) renderTransfer();
      checkSession(signal);
    }
  });
  queue = operation.catch(() => {});
  return operation;
}

const sessionActive = () => mode === 'live' || mode === 'confirming' || mode === 'pending';

const activity = () => checkIdle(true);

function checkIdle(interaction = false) {
  if (!sessionActive()) return;
  const now = Date.now();
  const monotonic = performance.now();
  const rollback = native && now < lastWallTime;
  lastWallTime = now;
  // Either clock can expire access. Some platforms pause the monotonic clock during sleep.
  const remaining = Math.min(sessionDeadline - now, sessionMonotonicDeadline - monotonic);
  const idleMs = idleMinutes * 60_000;
  const idleRemaining = idleMs - Math.max(now - lastActivity, native ? monotonic - lastActivityMonotonic : 0);
  if (rollback || remaining <= 0) lock(native ? 'This session has expired. Unlock with your passkey to continue.' : 'This inbox session has expired. Run darkband web to get a new link.');
  else if (idleRemaining <= 0) lock(native ? `Locked after ${idleLabel()} of inactivity. Unlock with your passkey to continue.` : `Inbox locked after ${idleLabel()} of inactivity. Run darkband web for a new private link.`);
  else {
    if (interaction) {
      lastActivity = now;
      lastActivityMonotonic = monotonic;
      if (idleTimer) return;
    }
    clearTimeout(idleTimer);
    idleTimer = setTimeout(checkIdle, Math.min(interaction ? idleMs : idleRemaining, remaining));
  }
}

function checkSession(signal) {
  signal.throwIfAborted();
  checkIdle();
  signal.throwIfAborted();
}

function showLayout(focus) {
  const overlayRooms = phone.matches && roomsOpen;
  const visibleDetails = !settingsOpen && detailsOpen;
  const overlayDetails = compact.matches && visibleDetails;
  if (overlayRooms || overlayDetails) closeRoomActions();
  $('app').classList.toggle('rooms-open', overlayRooms);
  $('sidebar').setAttribute('role', overlayRooms ? 'dialog' : 'complementary');
  if (overlayRooms) $('sidebar').setAttribute('aria-modal', 'true');
  else $('sidebar').removeAttribute('aria-modal');
  $('app').classList.toggle('details-closed', !visibleDetails);
  $('details').hidden = !visibleDetails;
  $('details').setAttribute('role', overlayDetails ? 'dialog' : 'complementary');
  if (overlayDetails) {
    $('details').setAttribute('aria-modal', 'true');
  } else {
    $('details').removeAttribute('aria-modal');
  }
  $('main').hidden = settingsOpen;
  $('settings-page').hidden = !settingsOpen;
  $('settings-page').inert = overlayRooms;
  $('scrim').hidden = !(overlayRooms || overlayDetails);
  $('sidebar').inert = overlayDetails;
  $('main').inert = overlayRooms || overlayDetails;
  $('show-rooms').setAttribute('aria-expanded', String(overlayRooms));
  $('details-toggle').setAttribute('aria-expanded', String(visibleDetails));
  if (focus) $(focus).focus();
}

function openSettings(open) {
  if (!active()) return;
  settingsOpen = open;
  if (!open) markVisibleRoom();
  roomsOpen = false;
  if (open) $('open-settings').setAttribute('aria-current', 'page');
  else $('open-settings').removeAttribute('aria-current');
  renderDoctor();
  showLayout(open ? 'settings-title' : phone.matches ? 'show-rooms' : 'open-settings');
}

function renderDoctor() {
  if (mode !== 'live' || !settingsOpen) return;
  const messages = {
    checking: 'Waiting for the first inbox check.',
    ready: 'The latest inbox check succeeded.',
    projects: 'Some project rooms are unavailable. Refresh the room list and ask a project administrator to check your access if the issue persists.',
    files: 'A delivery needs a file decision. Return to the inbox to choose attachments.',
    busy: 'The inbox is busy and will retry. Close other readers using this profile if the issue persists.',
    reconnecting: native
      ? 'The inbox is retrying. Check your network and ask your administrator to verify the relay if the issue persists.'
      : 'The inbox is retrying. Check the terminal running darkband web if the issue persists.',
  };
  const status = $('inbox-doctor-status');
  const message = messages[inboxCheck];
  if (status.textContent !== message) status.textContent = message;
  $('inbox-doctor-rooms').textContent = workspace.rooms.length;
  const sends = entries.filter(record => record.outgoing && record.error && !record.receipt).length;
  $('inbox-doctor-sends').textContent = sends ? `${sends}. Review the affected messages in their rooms.` : '0';
}

function toggleDetails(open, focus) {
  detailsOpen = (mode === 'live' || Boolean(currentRoom())) && open;
  if (!settingsOpen && detailsOpen) roomsOpen = false;
  showLayout(focus);
}

function closeRoomActions() {
  if (!roomActionsOpen()) return;
  roomActions.hidePopover();
  if (active() && phone.matches) $('more-room-actions').focus({ preventScroll: true });
}

function clickedBackdrop(event) {
  if (event.target !== event.currentTarget) return false;
  const { left, right, top, bottom } = event.currentTarget.getBoundingClientRect();
  return event.clientX < left || event.clientX > right || event.clientY < top || event.clientY > bottom;
}

let desktopAlert;
let galleryLimit = 24;

function closeAlert() {
  desktopAlert?.close();
  desktopAlert = undefined;
}

const alertsEnabled = () => mode === 'live' && $('notify-inbox').checked && window.Notification?.permission === 'granted';

function renderAlertRooms() {
  $('room-alerts').replaceChildren(...workspace.rooms.map(room => {
    const label = element('label', '', '#' + room.alias);
    const select = element('select');
    select.autocomplete = 'off';
    select.append(new Option('Default', ''), new Option('All messages', 'all'),
      new Option('Mentions only', 'mentions'), new Option('Muted', 'muted'));
    select.value = roomAlerts.get(room.id) || '';
    select.onchange = () => {
      if (select.value) roomAlerts.set(room.id, select.value);
      else roomAlerts.delete(room.id);
    };
    label.append(select);
    return label;
  }));
}

$('notify-inbox').onchange = async () => {
  const control = $('notify-inbox');
  const signal = apiAbort.signal;
  closeAlert();
  $('alert-options').hidden = true;
  $('notification-status').textContent = '';
  if (!control.checked || mode !== 'live') return;
  try {
    if (Notification.permission !== 'granted') await Notification.requestPermission();
    checkSession(signal);
    if (!control.checked) return;
    if (!alertsEnabled()) throw new Error();
    renderAlertRooms();
    $('alert-options').hidden = false;
    $('notification-status').textContent = 'Enabled in this session while the tab is in the background.';
    schedulePoll(0);
  } catch {
    if (!signal.aborted) {
      control.checked = false;
      $('notification-status').textContent = 'Allow desktop notifications in your browser to enable alerts.';
    }
  }
};

function notifyArrival(entry, body = 'New message') {
  if (!document.hidden || !alertsEnabled()) return;
  const policy = roomAlerts.get(entry.room_id) || $('alert-default').value;
  if (policy === 'muted' || (policy === 'mentions' && !entry.mentioned_me)) return;
  try {
    closeAlert();
    desktopAlert = new Notification('Darkband', { body, tag: 'darkband-inbox' });
    desktopAlert.onclick = () => window.focus();
  } catch {
    $('notify-inbox').checked = false;
    $('alert-options').hidden = true;
    $('notification-status').textContent = 'Desktop alerts are unavailable in this browser.';
  }
}

const threadVisible = () => !document.hidden && !settingsOpen && !$('tasks-dialog').open;

async function markVisibleRoom() {
  const room = currentRoom();
  if (!room || !threadVisible() || mode !== 'live') return;
  const visible = (focusedThread ? displayedThread : entries).filter(entry =>
    entry.unread && entry.room_id === room.id && entry.joined === room.joined
    && !(focusedThread && entry === pendingReceived && retainingHistory()));
  if (!visible.length) return;
  if (retainingHistory()) {
    const signal = apiAbort.signal;
    const sequences = visible.map(entry => entry.seq);
    // A room-wide cutoff would also clear earlier messages outside this thread.
    const read = focusedThread ? { read: sequences } : { through: Math.max(...sequences) };
    try {
      await api('history', { mark: { room_id: room.id, joined: room.joined, ...read } });
    } catch {
      if (!signal.aborted) toast('Could not save read status. Reopen the room to retry.');
      return;
    }
    if (signal.aborted) return;
  }
  for (const entry of visible) {
    delete entry.unread;
    delete entry.mentionUnread;
  }
  renderRooms();
}

async function togglePin(record) {
  checkIdle();
  if (!active() || !entries.includes(record) || record.room_id !== selected || record.savingPin) return;
  const signal = apiAbort.signal;
  const pinned = !record.pinned;
  record.savingPin = true;
  try {
    if (mode === 'live' && retainingHistory() && record.retained) {
      const { room_id, joined, seq } = record;
      const saved = await api('history', { mark: { room_id, joined, seq, pinned } });
      checkSession(signal);
      if (pinned && !saved.entries.some(item => messageKey(item) === messageKey(record) && item.pinned)) {
        toast('This message is outside local history. Pinned for this session only.');
      }
    } else if (mode === 'live' && pinned) toast('Pinned for this session only.');
    if (pinned) record.pinned = true;
    else delete record.pinned;
  } catch {
    if (!signal.aborted) toast('Could not update this pin. Try again.');
  } finally {
    delete record.savingPin;
    if (!signal.aborted && record.room_id === selected) {
      const restoreFocus = document.activeElement?.dataset.pin === reference(record);
      renderThread(false, true);
      if (restoreFocus) {
        const pin = $('thread').querySelector('[data-pin="' + CSS.escape(reference(record)) + '"]');
        pin?.closest('.message')?.querySelector('.message-actions-toggle')?.setAttribute('aria-expanded', 'true');
        (pin ?? $('message-filter')).focus({ preventScroll: true });
      }
    }
  }
}

function clearGallery() {
  $('gallery-dialog').close();
  $('gallery-grid').replaceChildren();
  $('gallery-count').textContent = $('gallery-query').value = '';
  $('gallery-filter').value = 'all';
  galleryLimit = 24;
}

function showGallery() {
  const room = currentRoom();
  if (!room || !active()) return clearGallery();
  const query = $('gallery-query').value.trim().toLowerCase();
  const filter = $('gallery-filter').value;
  const files = roomEntries().reverse().flatMap(record => (record.attachments || [])
    .filter(file => validAttachment(file) && file.name.toLowerCase().includes(query)
      && (filter === 'all' || Boolean(previewType(file)) === (filter === 'images')))
    .map(file => ({ record, file })));
  const grid = $('gallery-grid');
  grid.replaceChildren();
  for (const { record, file } of files.slice(0, galleryLimit)) {
    const item = element('div', 'gallery-item');
    const caption = memberName(recordAuthor(record, room), room) + ' · ' + dateFormat.format(record.at);
    const jump = button(caption + ' →', null, () => {
      clearGallery();
      selectRoom(room.id, record);
    }, 'gallery-caption');
    jump.setAttribute('aria-label', 'Go to message from ' + caption);
    item.append(fileCard(file), jump);
    grid.append(item);
  }
  if (!files.length) grid.append(element('p', 'gallery-empty', 'No files match this view.'));
  $('gallery-count').textContent = files.length + (files.length === 1 ? ' file' : ' files');
  $('gallery-more').hidden = files.length <= galleryLimit;
}

$('open-gallery').onclick = () => {
  checkIdle();
  if (!currentRoom()) return;
  closeRoomActions();
  showGallery();
  $('gallery-dialog').showModal();
};
$('close-gallery').onclick = clearGallery;
$('gallery-dialog').onclose = () => { if (!$('gallery-dialog').open) clearGallery(); };
$('gallery-filter').onchange = $('gallery-query').oninput = () => {
  galleryLimit = 24;
  showGallery();
};
$('gallery-more').onclick = () => {
  galleryLimit += 24;
  showGallery();
};

function refreshSenders(room) {
  const filter = $('sender-filter');
  const senders = new Map(room.members.map(member => [member.id, memberName(member, room)]));
  for (const entry of roomEntries()) {
    if (entry.sender_instance && !senders.has(entry.sender_instance)) {
      senders.set(entry.sender_instance, memberName(recordAuthor(entry, room), room));
    }
  }
  const options = [['all', 'All senders'], ...senders];
  if (filter.options.length === options.length && options.every(([id, name], index) => {
    const option = filter.options[index];
    return option.value === id && option.textContent === name;
  })) return;
  const selectedSender = filter.value;
  filter.replaceChildren(...options.map(([id, name]) => new Option(name, id)));
  filter.value = senders.has(selectedSender) ? selectedSender : 'all';
}

function resetSearchResults() {
  searchMatch = undefined;
  searchLimit = pageSize;
  renderThread();
}

$('sender-filter').onchange = $('message-filter').onchange = resetSearchResults;

function openSearch(open, focus = true) {
  searchOpen = open;
  $('message-search').hidden = !open;
  $('message-search-toggle').setAttribute('aria-expanded', String(open));
  if (!open) {
    $('message-query').value = '';
    $('message-filter').value = $('sender-filter').value = 'all';
    resetSearchResults();
  } else {
    closeRoomActions();
    renderThread();
  }
  if (focus) $(open ? 'message-query' : 'message-search-toggle').focus();
}

function renderRooms() {
  if (mode === 'live') {
    unread.clear();
    for (const entry of entries) {
      if (entry.unread) unread.set(entry.room_id, (unread.get(entry.room_id) || 0) + 1);
    }
  }
  const query = $('room-query').value.toLowerCase().trim();
  const list = $('rooms');
  const focused = document.activeElement?.dataset.room;
  const mentions = entries.filter(({ record_type, type, outgoing, sender_instance, room_id, joined, mentioned_me }) =>
    record_type === 'message' && type === 'text/plain' && !outgoing && sender_instance !== workspace.self
    && mentioned_me === true && workspace.rooms.some((room) => room.id === room_id && room.joined === joined));
  const mentionCounts = new Map();
  let totalMentions = 0;
  for (const record of mentions) {
    if (!record.mentionUnread) continue;
    mentionCounts.set(record.room_id, (mentionCounts.get(record.room_id) || 0) + 1);
    totalMentions++;
  }
  const mentionBadge = $('mentions-unread');
  mentionBadge.hidden = !totalMentions;
  mentionBadge.textContent = totalMentions > 99 ? '99+' : totalMentions || '';
  $('mentions-toggle').setAttribute('aria-label', totalMentions ? `Mentions, ${totalMentions} unread` : 'Mentions');
  if ($('mentions-dialog').open) renderMentions(mentions);
  list.replaceChildren();
  for (const room of workspace.rooms) {
    if (!room.alias.toLowerCase().includes(query)) continue;
    const item = button(room.alias, null, () => selectRoom(room.id), 'room-link');
    item.dataset.room = room.id;
    item.setAttribute('aria-current', String(room.id === selected));
    const graphic = element('span', 'room-glyph');
    graphic.append(icon('hash'));
    const label = element('span', 'room-link-label');
    label.append(element('strong', '', room.alias));
    const memberCount = roomMemberGroups(room.members).size;
    label.append(element('small', '', room.description || `${memberCount} ${memberCount === 1 ? 'member' : 'members'}`));
    item.replaceChildren(graphic, label);
    const count = unread.get(room.id);
    const mentionCount = mentionCounts.get(room.id);
    const labelParts = [room.alias];
    if (count) labelParts.push(`${count} unread`);
    if (mentionCount) {
      item.append(element('span', 'mention-unread', mentionCount > 99 ? '@99+' : `@${mentionCount}`));
      labelParts.push(`${mentionCount} unread ${mentionCount === 1 ? 'mention' : 'mentions'}`);
    }
    if (count) item.append(element('span', 'unread', count > 99 ? '99+' : count));
    item.setAttribute('aria-label', labelParts.join(', '));
    list.append(item);
    if (focused === room.id) item.focus();
  }
  if (!list.children.length) list.append(element('p', 'room-empty', query ? 'No matching rooms' : 'No rooms available'));
}

function selectRoom(id, jumpTo) {
  if (!workspace.rooms.some((room) => room.id === id)) return;
  const previous = selected;
  clearTaskView();
  selected = id;
  if (mode === 'demo') {
    unread.delete(id);
    for (const record of entries) if (record.room_id === id) delete record.mentionUnread;
  }
  roomsOpen = false;
  settingsOpen = false;
  $('open-settings').removeAttribute('aria-current');
  markVisibleRoom();
  if (previous !== id) {
    $('sender-filter').replaceChildren(new Option('All senders', 'all'));
    clearGallery();
    clearPreview();
    messageLimit = pageSize;
    sharedFileLimit = filesPerPage;
    openSearch(false, false);
  }
  if (jumpTo) {
    if (searchOpen) openSearch(false, false);
    const records = roomEntries();
    messageLimit = Math.max(messageLimit, records.length - records.indexOf(jumpTo));
  }
  showLayout(!jumpTo && phone.matches ? 'show-rooms' : undefined);
  renderRoom(jumpTo);
}

function renderRoom(jumpTo) {
  const room = currentRoom();
  const self = currentMember();
  const name = self?.name || 'Local identity';
  $('profile-avatar').replaceChildren(avatar(name, workspace.self, self?.tone));
  $('profile-name').textContent = name;
  $('profile-detail').textContent = mode === 'demo' ? 'Demo identity'
    : kindLabel(self?.kind) + (self?.coHosted ? ' · Co-hosted' : '');
  $('profile-instance').hidden = mode === 'demo';
  $('profile-instance').title = workspace.self;
  $('profile-instance').textContent = workspace.self;
  $('settings-profile-name').textContent = name;
  $('settings-instance').textContent = mode === 'live' ? workspace.self : '';
  $('settings-relay').textContent = mode === 'live' ? workspace.relay : '';
  $('room-title').textContent = room ? roomTitle(room) : 'Select a room';
  $('room-mark').hidden = !room;
  $('room-security').hidden = !room;
  $('room-security').lastElementChild.textContent = mode === 'demo' ? 'Demo room' : 'End-to-end encrypted';
  $('message-search-toggle').disabled = !room;
  $('open-gallery').disabled = $('open-tasks').disabled = $('more-room-actions').disabled = !room;
  if (!room) closeRoomActions();
  $('details-toggle').disabled = mode !== 'live' && !room;
  $('composer-area').hidden = !room;
  const stack = $('member-stack');
  const members = room ? [...roomMemberGroups(room.members).values()] : [];
  stack.replaceChildren();
  stack.hidden = !members.length;
  for (const [member] of members.slice(0, 3)) stack.append(avatar(member.name, member.id, member.tone));
  if (members.length > 3) stack.append(element('span', 'member-count', '+' + (members.length - 3)));
  renderRooms();
  renderThread(true, false, { jumpTo });
  renderDetails();
  loadDraft();
}

function stayAtBottom() {
  const thread = $('thread');
  thread.scrollTop = thread.scrollHeight;
}

function nearThreadBottom(thread = $('thread')) {
  return thread.scrollHeight - thread.scrollTop - thread.clientHeight < 55;
}

// Remember the reading position before a resize changes the scroll range.
let followingLatest = true;
function updateJumpToLatest(newArrival = false) {
  if ($('thread').clientHeight) followingLatest = nearThreadBottom();
  const jump = $('jump-latest');
  jump.hidden = searchOpen || !currentRoom() || followingLatest;
  if (jump.hidden || newArrival) {
    $('jump-latest-label').textContent = jump.hidden ? 'Jump to latest' : 'New messages';
    jump.ariaLabel = jump.hidden ? 'Jump to latest messages' : 'New messages. Jump to latest messages';
  }
}

function emptyState(title, message) {
  const empty = element('div', 'empty-thread');
  empty.append(roomMark(), element('h2', '', title), element('p', '', message));
  return empty;
}

function memberName(member, room) {
  const duplicates = room?.members.filter(({ name }) => name === member.name).length || 0;
  return duplicates > 1 ? `${member.name} · ${member.id.slice(-8)}` : member.name;
}

function recordAuthor(record, room) {
  const id = record.sender_instance;
  const member = room.members.find((person) => person.id === id) ?? record.member
    ?? { id, name: `Member ${id.slice(0, 8)}` };
  return mode === 'live' && !record.outgoing
    ? { ...member, kind: record.sender_kind, coHosted: record.co_hosted }
    : member;
}

// References are local to one room membership. Never accept quoted prose or an actor from the sender.
const reactionOptions = ['👍', '❤️', '😂', '🎉', '👀', '✅'];
const replyHeader = /^\[reply:([A-Za-z0-9_-]{22}:[A-Za-z0-9_-]{22}:[1-9]\d{0,15}|demo-[\w-]+:demo-\d+:0)\]\n/;

function reference(record) {
  if (record.record_type === 'message' && record.msg_id && (record.seq || mode === 'demo')) {
    return [record.sender_instance, record.msg_id, record.seq ?? 0].join(':');
  }
}

function replyOf(record) {
  return record.type === 'text/plain' && replyHeader.exec(record.body)?.[1];
}

function reactionOf(record) {
  const body = record.body;
  if (record.type === 'application/json' && !record.attachments?.length && !record.files_declined
      && body?.darkband === 'reaction/v1' && Object.keys(body).length === 4
      && typeof body.target === 'string' && reactionOptions.includes(body.emoji) && typeof body.active === 'boolean') return body;
}

let focusedThread;
const taskLabels = new Map([['assigned', 'Assigned'], ['reassigned', 'Reassigned'], ['accepted', 'Accepted'], ['in_progress', 'In progress'],
  ['blocked', 'Blocked'], ['completed', 'Completed'], ['declined', 'Declined']]);
const identity = member => member?.agent ?? member?.id;
const handle = member => mode === 'demo' ? member.handle : member.name;

function taskMembers(room) {
  const names = mentionNames(room);
  return new Map(room.members.filter(member => member.id !== workspace.self && handle(member) !== 'everyone'
    && names.has(handle(member))).map(member => [handle(member), member]));
}

// Match the CLI's roomTasks convention. Incoming identities come exclusively
// from the authenticated message and its epoch-resolved first mention.
function indexConversations(messages, targets) {
  const tasks = new Map();
  const updates = new Map();
  const roots = new Map();
  const counts = new Map();
  const ordered = mode === 'demo' ? messages : messages.toSorted((a, b) => (a.seq ?? Infinity) - (b.seq ?? Infinity));
  for (const record of ordered) {
    const id = reference(record);
    const reply = replyOf(record);
    const parent = targets.get(reply);
    const root = roots.get(parent) ?? parent;
    if (parent && parent !== record && (mode === 'demo' || !record.seq || parent.seq < record.seq)) {
      roots.set(record, root);
      counts.set(root, (counts.get(root) ?? 0) + 1);
    }
    if (record.type !== 'text/plain' || !record.sender_agent) continue;
    const event = parseTask(textFor(record), mode === 'demo');
    if (!event || !taskLabels.has(event.status)) continue;
    const { to, status, text } = event;
    const recipient = record.mention_ids?.[0];
    if (!recipient || record.mentions?.[0] !== to) continue;
    if (id && !reply && status === 'assigned') {
      tasks.set(id, { ...event, id, record, assignee: recipient, requester: record.sender_agent });
    } else if (reply && status !== 'assigned') {
      const task = tasks.get(reply);
      if (!task || closedTask(task)) continue;
      const reassign = status === 'reassigned';
      if (!allowsTaskChange(status, record.sender_agent, recipient, task.requester, task.assignee)) continue;
      if (!id) {
        if (record.outgoing && record.sending) task.pending = true;
        continue;
      }
      if (reassign) Object.assign(task, { assignee: recipient, to, status: 'assigned' });
      else task.status = status;
      task.note = text;
      updates.set(record, { status, text, to });
    }
  }
  for (const task of tasks.values()) task.blockedBy = taskBlocker(task, tasks);
  return { tasks, updates, roots, counts };
}

function taskBadge(task) {
  const badge = element('span', 'task-status', taskLabels.get(task.status));
  badge.dataset.status = task.status;
  return badge;
}

const todayUtc = () => new Date().toISOString().slice(0, 10);
const overdueTask = (task, today) => task.due && task.due < today && !closedTask(task);

function appendTaskDetails(parent, task, tasks, id, today = todayUtc()) {
  const showDependency = task.after && !closedTask(task);
  if (!task.priority && !task.due && !showDependency) return;
  const details = element('span', 'task-meta');
  details.id = id;
  if (task.priority) {
    const priority = task.priority[0].toUpperCase() + task.priority.slice(1) + ' priority';
    const tone = task.priority === 'urgent' ? ' urgent' : task.priority === 'high' ? ' caution' : '';
    details.append(element('span', 'task-chip' + tone, priority));
  }
  if (task.due) {
    const overdue = overdueTask(task, today);
    const dueToday = task.due === today && !closedTask(task);
    const label = overdue ? 'Overdue' : dueToday ? 'Due today' : 'Due';
    const date = element('time', 'task-chip' + (overdue ? ' urgent' : dueToday ? ' caution' : ''), label + ' · ' + task.due + ' UTC');
    date.dateTime = task.due;
    details.append(date);
  }
  if (showDependency) {
    const dependency = task.blockedBy === 'missing' ? undefined : tasks.get(task.after);
    const label = !dependency ? 'Dependency unavailable'
      : (task.blockedBy ? 'Waiting on ' : 'Dependency complete · ') + dependency.text.slice(0, 80);
    details.append(element('span', 'task-chip' + (task.blockedBy ? ' caution' : ''), label));
  }
  parent.append(details);
  if (parent.tagName === 'BUTTON') parent.setAttribute('aria-describedby', id);
}

let taskTimer;
function clearTaskReminder() {
  clearTimeout(taskTimer);
  $('task-reminder').hidden = true;
  $('task-reminder').textContent = '';
  $('open-tasks').title = 'Room tasks';
  delete $('more-room-actions').dataset.taskReminder;
  $('more-room-actions').setAttribute('aria-label', 'More room actions');
}

function refreshTaskReminder(tasks) {
  clearTaskReminder();
  const dated = [...tasks.values()].filter(task => task.due && !closedTask(task));
  const self = identity(currentMember());
  const mine = dated.filter(task => task.assignee === self);
  const now = Date.now();
  const count = mine.filter(task => deadline(task.due, now)).length;
  if (count) {
    $('task-reminder').textContent = String(count);
    $('task-reminder').hidden = false;
    $('open-tasks').title = 'Room tasks · ' + count + ' due soon or overdue';
    $('more-room-actions').dataset.taskReminder = String(count);
    $('more-room-actions').setAttribute('aria-label', 'More room actions, ' + count + ' of my tasks due soon or overdue');
  }
  if (mode !== 'live' || !dated.length) return;
  // Recompute locally at UTC midnight. Ordinary assignment alerts already cover new arrivals.
  taskTimer = setTimeout(() => {
    checkIdle();
    if (mode !== 'live' || !currentRoom()) return;
    const changed = mine.some(task => deadline(task.due) !== deadline(task.due, now));
    renderThread(false, true);
    if (changed && !$('task-reminder').hidden) {
      notifyArrival({ room_id: selected, mentioned_me: true }, 'Task reminder');
    }
  }, 86400000 - now % 86400000);
}

function renderTasks(view = conversation()) {
  const room = currentRoom();
  if (!room) return;
  const tasks = [...view.tasks.values()].reverse();
  const today = todayUtc();
  const filter = $('task-filter').value;
  const query = $('task-query').value.trim().toLowerCase();
  const list = $('task-list');
  const focused = document.activeElement?.dataset.taskId;
  const self = identity(currentMember());
  const groups = [[], []];
  let focusedCard;
  let matching = 0;
  $('new-task').disabled = !taskMembers(room).size;
  for (const task of tasks) {
    const closed = closedTask(task);
    if (filter === 'due' && (task.assignee !== self || closed || !deadline(task.due))) continue;
    if (filter === 'mine' && task.assignee !== self) continue;
    if ((filter === 'open' && closed) || (filter === 'closed' && !closed)) continue;
    if (filter === 'priority' && (closed || !['high', 'urgent'].includes(task.priority))) continue;
    if (filter === 'overdue' && !overdueTask(task, today)) continue;
    if (filter === 'blocked' && (closed || !(task.blockedBy || task.status === 'blocked'))) continue;
    const route = recordAuthor(task.record, room).name + ' → @' + task.to;
    if (query && ![task.text, route, task.note].some(value => value?.toLowerCase().includes(query))) continue;
    const card = button('View task: ' + task.text.slice(0, 120), null, () => openThread(task.record), 'task-card');
    card.dataset.taskId = task.id;
    const id = 'task-card-' + matching++;
    const status = taskBadge(task);
    status.id = id + '-status';
    const assignment = element('span', 'task-route', route);
    assignment.id = id + '-route';
    card.replaceChildren(element('strong', 'task-description', task.text.slice(0, 240)), status, assignment);
    appendTaskDetails(card, task, view.tasks, id, today);
    card.setAttribute('aria-describedby', [status.id, assignment.id, card.getAttribute('aria-describedby')].filter(Boolean).join(' '));
    if (task.note) card.append(element('span', 'task-note', task.note.slice(0, 180)));
    groups[closed ? 1 : 0].push(card);
    if (focused === task.id) focusedCard = card;
  }
  if (groups.every(cards => cards.length)) list.replaceChildren(...groups.map((cards, index) => {
    const group = element('section', 'task-group');
    const heading = element('h3', '', index ? 'Closed tasks' : 'Open tasks');
    heading.id = 'task-group-' + index;
    group.setAttribute('aria-labelledby', heading.id);
    group.append(heading, ...cards);
    return group;
  }));
  else if (matching) list.replaceChildren(...groups.flat());
  else list.replaceChildren(emptyState(tasks.length ? 'No matching tasks' : 'No tasks yet',
    tasks.length ? 'Try another search or filter.' : 'Assign work to a member of this room.'));
  $('tasks-room').textContent = '#' + room.alias;
  const summary = (matching === tasks.length ? String(matching) : matching + ' of ' + tasks.length)
    + (tasks.length === 1 ? ' task' : ' tasks') + ' on this device';
  if ($('task-summary').textContent !== summary) $('task-summary').textContent = summary;
  if (focused) (focusedCard ?? $('task-query')).focus();
}

function renderTaskDetail(task, tasks) {
  const detail = $('task-detail');
  const context = $('task-context');
  if (detail.dataset.task !== task?.id) detail.open = false;
  detail.hidden = !task;
  $('task-title').textContent = task?.text ?? '';
  $('task-detail-status').replaceChildren();
  context.replaceChildren();
  if (!task) {
    delete detail.dataset.task;
    return;
  }
  detail.dataset.task = task.id;
  $('task-detail-status').append(taskBadge(task));
  const room = currentRoom();
  const requester = memberName(recordAuthor(task.record, room), room);
  context.append(element('strong', '', requester + ' → @' + task.to),
    element('p', 'message-body', task.text));
  appendTaskDetails(context, task, tasks, 'task-detail-meta');
  if (task.note) context.append(element('p', 'message-body', 'Latest update · ' + task.note));
}

function leaveThread() {
  const draft = drafts.get(selected);
  if (focusedThread && draft && !draft.reply && !draft.task && (draft.files.length || draft.text)) draft.reply = focusedThread;
  focusedThread = undefined;
}

function clearTaskView() {
  leaveThread();
  renderTaskDetail();
  $('thread-focus').hidden = true;
  $('thread-label').textContent = '';
  $('tasks-dialog').close();
  $('task-list').replaceChildren();
  $('tasks-room').textContent = $('task-summary').textContent = $('task-query').value = '';
  $('task-filter').value = 'open';
}

function openThread(root) {
  if (!roomEntries().includes(root)) return;
  $('tasks-dialog').close();
  const draft = localDraft();
  if (draft.task || draft.reply || draft.text || draft.files.length) {
    toast('Finish or clear your draft before switching threads.');
    return;
  }
  draft.type = 'text/plain';
  focusedThread = reference(root);
  messageLimit = pageSize;
  openSearch(false, false);
  loadDraft();
  renderThread(true, false, { jumpTo: root });
}

function startTask(task, reassign = false) {
  $('tasks-dialog').close();
  const draft = localDraft();
  if (draft.reply || draft.task || draft.text || draft.files.length) return toast('Finish or clear the current draft first.');
  if (!task) focusedThread = undefined;
  draft.type = 'text/plain';
  draft.task = !task ? { status: 'assigned', to: '' }
    : reassign ? { target: task.id, status: 'reassigned', to: '' } : { target: task.id, status: 'accepted' };
  openSearch(false, false);
  loadDraft();
  $(task && !reassign ? 'task-status' : 'task-to').focus();
}

const taskOptionNames = ['priority', 'due', 'after'];

function clearTaskOptionsError() {
  $('task-options-error').textContent = '';
  for (const field of taskOptionNames) $('task-' + field).removeAttribute('aria-invalid');
}

function renderTaskDraft(task, tasks) {
  $('task-draft').hidden = !task;
  const reassign = task?.status === 'reassigned';
  const assigning = Boolean(task && !task.target);
  $('task-to').hidden = !assigning && !reassign;
  $('task-status').hidden = !task?.target || reassign;
  $('task-options').hidden = !assigning;
  $('composer-options-label').textContent = assigning ? 'More options' : 'Options';
  $('format').hidden = assigning;
  $('message-input').setAttribute('aria-label', assigning ? 'Task description' : 'Message');
  $('send-label').textContent = assigning ? 'Create task' : 'Send';
  $('send').setAttribute('aria-label', assigning ? 'Create task' : 'Send message');
  $('task-to').replaceChildren();
  $('task-after').replaceChildren();
  $('task-priority').value = task?.priority ?? '';
  $('task-due').value = task?.due ?? '';
  if (!task) {
    clearTaskOptionsError();
    return;
  }
  const label = $('task-draft-label');
  if (!assigning && !reassign) {
    label.textContent = 'Task status';
    label.htmlFor = 'task-status';
    $('task-status').value = task.status;
    return;
  }
  tasks ??= conversation().tasks;
  label.textContent = reassign ? 'Reassign to' : 'Assign to';
  label.htmlFor = 'task-to';
  const assignee = reassign ? tasks.get(task.target)?.assignee : undefined;
  $('task-to').append(new Option('Choose a room member…', ''));
  for (const [name, member] of taskMembers(currentRoom())) {
    if (identity(member) !== assignee && (!reassign || identity(member) !== identity(currentMember()))) $('task-to').append(new Option(member.name, name));
  }
  $('task-to').value = task.to;
  if (assigning) {
    $('task-after').append(new Option('No dependency', ''));
    for (const prior of tasks.values()) {
      $('task-after').append(new Option(prior.text.slice(0, 120), prior.id));
    }
    if (task.after && !tasks.has(task.after)) $('task-after').append(new Option('Dependency unavailable', task.after));
    $('task-after').value = task.after ?? '';
  }
}

function taskRecipient(room, draft) {
  const members = taskMembers(room);
  const selectedAgent = draft.agent && identity(members.get(draft.to)) === draft.agent;
  if (!draft.target) return selectedAgent && (!draft.after || conversation().tasks.has(draft.after)) ? draft.to : undefined;
  const task = conversation().tasks.get(draft.target);
  if (!task || task.pending || closedTask(task)) return;
  if (draft.status === 'reassigned') {
    return task.requester === identity(currentMember()) && selectedAgent && draft.agent !== task.assignee
      && draft.agent !== task.requester ? draft.to : undefined;
  }
  if (task.assignee === identity(currentMember())) {
    return [...members].find(([, member]) => identity(member) === task.requester)?.[0];
  }
}

$('open-tasks').onclick = () => {
  closeRoomActions();
  renderTasks();
  $(phone.matches ? 'more-room-actions' : 'open-tasks').focus();
  $('tasks-dialog').showModal();
};
$('tasks-dialog').onclose = () => {
  if ($('tasks-dialog').open) return;
  $('task-query').value = $('tasks-room').textContent = $('task-summary').textContent = '';
  $('task-list').replaceChildren();
  markVisibleRoom();
};
$('task-query').oninput = $('task-filter').onchange = () => renderTasks();
$('new-task').onclick = () => startTask();
$('task-to').onchange = () => {
  const to = $('task-to').value;
  const agent = identity(taskMembers(currentRoom()).get(to));
  localDraft().task = { ...localDraft().task, to, agent };
  updateSendButton();
};
for (const field of taskOptionNames) {
  const input = $('task-' + field);
  input[field === 'due' ? 'oninput' : 'onchange'] = () => {
    const draft = localDraft();
    if (!draft.task || draft.task.target) return;
    draft.task = { ...draft.task };
    if (input.value) draft.task[field] = input.value;
    else delete draft.task[field];
    if (input.hasAttribute('aria-invalid')) {
      input.removeAttribute('aria-invalid');
      $('task-options-error').textContent = '';
    }
  };
}
$('task-status').onchange = () => {
  localDraft().task = { ...localDraft().task, status: $('task-status').value };
};
$('cancel-task').onclick = () => {
  delete localDraft().task;
  loadDraft();
  $('message-input').focus();
};
$('exit-thread').onclick = () => selectRoom(selected, conversation().targets.get(focusedThread));

function conversation() {
  const messages = [];
  const targets = new Map();
  const reactions = new Map();
  const records = roomEntries();
  for (const record of records) {
    const key = reference(record);
    if (key && !reactionOf(record)) targets.set(key, record);
  }
  for (const record of records) {
    const event = reactionOf(record);
    const original = event && targets.get(event.target);
    // Wait for the receipt before counting a vote. Failed sends still need their Retry control.
    if (original && record.outgoing && record.sending) continue;
    if (!original || !reference(record) || (mode !== 'demo' && original.seq >= record.seq)) {
      messages.push(record);
      continue;
    }
    if (!reactions.has(original)) reactions.set(original, new Map());
    const states = reactions.get(original);
    const key = record.sender_instance + ':' + event.emoji;
    if (!states.has(key) || mode === 'demo' || states.get(key).seq < record.seq) states.set(key, record);
  }
  return { messages, targets, reactions, ...indexConversations(messages, targets) };
}

function quote(original, room) {
  if (!original) return element('div', 'reply-quote', 'Original message unavailable');
  const node = button('Go to original message', null, () => selectRoom(room.id, original), 'reply-quote');
  const text = textFor(original) || original.attachments?.[0]?.name || 'Attachment';
  node.replaceChildren(element('strong', '', memberName(recordAuthor(original, room), room)),
    element('span', '', text.slice(0, 160) + (text.length > 160 ? '…' : '')));
  return node;
}

function renderReply(tasks) {
  const panel = $('reply-draft');
  const { reply, task } = drafts.get(selected) ?? {};
  renderTaskDraft(task, tasks);
  const target = task?.target ?? reply;
  panel.hidden = !target;
  panel.replaceChildren();
  $('format').disabled = Boolean(reply || task || focusedThread);
  if (target) panel.append(quote(roomEntries().find(item => reference(item) === target), currentRoom()));
  if (reply) {
    panel.append(button('Cancel reply', 'close', () => {
        delete localDraft().reply;
        renderReply();
        $('message-input').focus();
      }));
  }
}

function closeMessageActions() {
  const trigger = messageActionTrigger;
  if (!trigger) return;
  messageActionTrigger = undefined;
  messageActionsDialog.close();
  const actions = messageActionsContent.querySelector('.message-actions');
  const picker = messageActionsContent.querySelector('.reaction-picker');
  trigger.after(actions);
  if (picker) {
    picker.hidden = true;
    actions.after(picker);
  }
  trigger.setAttribute('aria-expanded', 'false');
  if (active()) (trigger.getClientRects().length ? trigger : $('thread')).focus({ preventScroll: true });
}

function updateMessageActionTrigger(trigger) {
  trigger.setAttribute('aria-expanded', 'false');
  if (phone.matches) trigger.setAttribute('aria-haspopup', 'dialog');
  else trigger.removeAttribute('aria-haspopup');
}

function messageActions(message, metadata, record, view, room, copyMessage) {
  const states = view.reactions.get(record);
  const target = reference(record);
  const hasActions = target && !reactionOf(record);
  if (!hasActions && !copyMessage) return;
  const actions = element('div', 'message-actions');
  const picker = hasActions ? element('div', 'reaction-picker') : null;
  const toggleActions = button('More message actions', null, () => {
    if (!phone.matches) {
      toggleActions.setAttribute('aria-expanded', String(toggleActions.getAttribute('aria-expanded') === 'false'));
      return;
    }
    messageActionTrigger = toggleActions;
    toggleActions.setAttribute('aria-expanded', 'true');
    if (picker) {
      picker.hidden = false;
      react.setAttribute('aria-expanded', 'false');
      messageActionsContent.append(picker);
    }
    messageActionsContent.append(actions);
    messageActionsDialog.showModal();
  }, 'icon-button message-actions-toggle');
  toggleActions.textContent = '⋯';
  updateMessageActionTrigger(toggleActions);
  messageActionRecords.set(toggleActions, record);
  message.append(toggleActions, actions);
  if (copyMessage) copyMessage.append(element('span', 'message-action-label', copyMessage.getAttribute('aria-label')));
  if (!hasActions) return actions.append(copyMessage);
  picker.hidden = true;
  picker.setAttribute('role', 'group');
  picker.setAttribute('aria-label', 'Reactions');
  const react = button('React', 'react-icon', () => {
    picker.hidden = !picker.hidden;
    react.setAttribute('aria-expanded', String(!picker.hidden));
  }, 'icon-button message-react-toggle');
  react.setAttribute('aria-expanded', 'false');
  actions.append(button('Reply', 'reply-icon', () => {
    const draft = localDraft();
    if (draft.task) return toast('Finish or cancel the task draft first.');
    if (draft.type !== 'text/plain' && draft.text) return toast('Switch to text to reply.');
    draft.type = 'text/plain';
    draft.reply = target;
    loadDraft();
    // The modal makes the composer inert until it closes.
    closeMessageActions();
    $('message-input').focus();
  }), react);
  const pin = button(record.pinned ? 'Unpin message' : 'Pin message', 'pin-icon', () => togglePin(record));
  pin.setAttribute('aria-pressed', String(Boolean(record.pinned)));
  pin.dataset.pin = target;
  // The history row is created only when the staged delivery is confirmed.
  pin.disabled = record === pendingReceived && retainingHistory();
  actions.append(pin);
  const root = view.roots.get(record) ?? record;
  if (!focusedThread) {
    actions.append(button('View thread', 'thread-icon', () => openThread(root)));
    const count = view.counts.get(record);
    if (count) metadata.append(button(count + (count === 1 ? ' reply' : ' replies'), null, () => openThread(root), 'thread-count'));
  }
  const task = view.tasks.get(target);
  if (task && task.assignee === identity(currentMember()) && !closedTask(task)) {
    const update = button('Update task', null, () => startTask(task), 'thread-count');
    update.disabled = Boolean(task.pending);
    metadata.append(update);
  }
  if (task && task.requester === identity(currentMember()) && !closedTask(task)
    && [...taskMembers(room).values()].some(member => ![task.requester, task.assignee].includes(identity(member)))) {
    const reassign = button('Reassign task', null, () => startTask(task, true), 'thread-count');
    reassign.disabled = Boolean(task.pending);
    metadata.append(reassign);
  }
  const list = element('div', 'reaction-list');
  for (const emoji of reactionOptions) {
    const votes = [...(states?.values() || [])].filter(({ body }) => body.emoji === emoji && body.active);
    const mine = votes.some(vote => vote.sender_instance === workspace.self);
    const toggle = () => sendReaction(record, emoji, !mine);
    const reaction = button(emoji, null, toggle, 'reaction-option');
    reaction.setAttribute('aria-pressed', String(mine));
    picker.append(reaction);
    if (votes.length) {
      const chip = button(emoji + ' ' + votes.length, null, toggle, 'reaction-chip');
      chip.setAttribute('aria-pressed', String(mine));
      chip.title = votes.map(vote => memberName(recordAuthor(vote, currentRoom()), currentRoom())).join(', ');
      list.append(chip);
    }
  }
  if (list.childElementCount) metadata.append(list);
  for (const action of actions.children) {
    if (action !== react) action.append(element('span', 'message-action-label', action.getAttribute('aria-label')));
  }
  if (copyMessage) actions.append(copyMessage);
  message.append(picker);
}

async function sendReaction(original, emoji, enabled) {
  checkIdle();
  const room = currentRoom();
  if (!active() || busy || room?.id !== original.room_id || !entries.includes(original)) return;
  const signal = apiAbort.signal;
  const body = { darkband: 'reaction/v1', target: reference(original), emoji, active: enabled };
  const record = outgoingRecord(room, 'application/json', JSON.stringify(body), body, [], localDraft().ttl);
  busy = true;
  updateSendButton();
  remember(record);
  try {
    await sendRecord(record);
  } finally {
    if (!signal.aborted) {
      busy = false;
      updateSendButton();
    }
  }
}

function textFor(record) {
  if (record.type === 'text/plain') return record.body.replace(replyHeader, '');
  if (record.type !== 'application/json') return record.body;
  const compact = JSON.stringify(record.body);
  return compact.length > 3000 ? compact : JSON.stringify(record.body, null, 2);
}

function mentionNames(room) {
  const names = new Map([['everyone', 'Everyone in this room']]);
  const agents = new Set();
  for (const member of room.members) {
    if (member.id === workspace.self) continue;
    const agent = member.agent ?? member.id;
    const name = mode === 'demo' ? member.handle : member.name;
    if (!name || name.length > 21 || mentionName.exec(name)?.[0] !== name || name === 'everyone' || agents.has(agent)) continue;
    agents.add(agent);
    names.set(name, names.has(name) ? undefined : kindLabel(member.kind));
  }
  for (const [name, description] of names) {
    if (!description) names.delete(name);
  }
  return names;
}

function appendMentions(node, record, room, preview = false, text = textFor(record)) {
  const names = Array.isArray(record.mentions) ? new Set(record.mentions)
    : record.outgoing ? mentionNames(room) : new Set();
  let offset = 0;
  let end = preview ? Math.min(text.length, 240) : text.length;
  let remaining = maxMentionMarks;
  if (names.size) {
    for (const match of text.matchAll(mentionPattern)) {
      if (!names.has(match[1])) continue;
      if (preview && remaining === maxMentionMarks) {
        offset = Math.max(0, match.index - 72);
        end = Math.min(text.length, offset + 240);
        if (offset) node.append('…');
      }
      if (match.index + match[0].length > end) break;
      node.append(text.slice(offset, match.index), element('mark', 'mention', match[0]));
      offset = match.index + match[0].length;
      // Keep repeated mentions in untrusted messages from creating excessive DOM nodes.
      if (--remaining === 0) break;
    }
  }
  node.append(text.slice(offset, end));
  if (end < text.length) node.append('…');
}

function renderMentions(records) {
  const content = $('mentions-content');
  const focused = document.activeElement?.dataset.mentionKey;
  content.replaceChildren();
  if (!records.length) content.append(element('p', 'mention-empty', 'Messages that mention you will appear here.'));
  else {
    const list = element('ul', 'mention-results');
    for (const record of records.sort((a, b) => b.at - a.at || (b.seq ?? 0) - (a.seq ?? 0))) {
      const room = workspace.rooms.find(({ id }) => id === record.room_id);
      const row = element('li');
      const result = element('button', 'mention-result');
      result.type = 'button';
      result.dataset.mentionKey = messageKey(record);
      const meta = element('span', 'mention-result-meta');
      const date = new Date(record.at);
      const timestamp = element('time', '', `${dateFormat.format(date)}, ${timeFormat.format(date)}`);
      timestamp.dateTime = date.toISOString();
      meta.append(element('strong', '', `#${room.alias}`), element('span', '', memberName(recordAuthor(record, room), room)), timestamp);
      if (record.mentionUnread) meta.append(element('span', 'mention-result-new', 'Unread'));
      const preview = element('span', 'mention-preview');
      appendMentions(preview, record, room, true);
      result.append(meta, preview);
      result.addEventListener('click', () => {
        $('mentions-dialog').close();
        selectRoom(room.id, record);
      });
      row.append(result);
      list.append(row);
    }
    content.append(list);
  }
  if (focused) {
    const result = Array.from(content.querySelectorAll('.mention-result')).find((node) => node.dataset.mentionKey === focused);
    (result ?? $('close-mentions')).focus({ preventScroll: Boolean(result) });
  }
}

function copy(value, message = 'Copied') {
  checkIdle();
  if (!active()) return;
  if (!navigator.clipboard?.writeText) {
    toast('Clipboard unavailable');
    return;
  }
  const signal = apiAbort.signal;
  navigator.clipboard.writeText(value).then(
    () => { if (!signal.aborted) toast(message); },
    () => { if (!signal.aborted) toast('Clipboard unavailable'); },
  );
}

function renderTransfer({ direction, completed, total } = {}) {
  const row = $('attachment-transfer');
  const label = $('attachment-progress-label');
  const progress = $('attachment-progress');
  row.hidden = !active() || !(Number.isFinite(total) && total > 0 && Number.isFinite(completed)
    && completed >= 0 && completed <= total && (direction === 'upload' || direction === 'download'));
  if (row.hidden) {
    label.textContent = '';
    progress.removeAttribute('max');
    progress.removeAttribute('value');
    return;
  }
  label.textContent = direction === 'upload' ? 'Uploading attachments' : 'Downloading attachments';
  progress.max = total;
  progress.value = completed;
}

function binaryData(data) {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(data, { alphabet: 'base64url' });
  const padded = data.replaceAll('-', '+').replaceAll('_', '/') + '='.repeat((4 - data.length % 4) % 4);
  const decoded = atob(padded);
  const bytes = new Uint8Array(decoded.length);
  for (let index = 0; index < bytes.length; index++) bytes[index] = decoded.charCodeAt(index);
  return bytes;
}

function validFilename(name) {
  return typeof name === 'string' && Boolean(name) && name !== '.' && name !== '..' && !/^\s|\s$/u.test(name)
    && name.isWellFormed() && !/[/\\\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(name);
}

function validAttachment(attachment) {
  return validFilename(attachment?.name) && typeof attachment.data === 'string'
    && attachment.data.length <= Math.ceil(maxAttachmentBytes * 4 / 3)
    && attachment.data.length % 4 !== 1 && /^[A-Za-z0-9_-]*$/.test(attachment.data);
}

function download(file) {
  checkIdle();
  if (!active() || !validAttachment(file)) return;
  try {
    const bytes = binaryData(file.data);
    const blob = new Blob([bytes], { type: 'application/octet-stream' });
    bytes.fill(0);
    downloadBlob(blob, file.name);
  } catch {
    toast('This attachment could not be downloaded');
  }
}

function downloadBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  downloads.add(url);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = name;
  try {
    anchor.click();
  } finally {
    setTimeout(() => {
      URL.revokeObjectURL(url);
      downloads.delete(url);
    }, 3000);
  }
}

function bytesLabel(size) {
  if (size >= 1024 * 1024) return (size / (1024 * 1024)).toFixed(1) + ' MiB';
  return size < 1024 ? size + ' B' : (size / 1024).toFixed(1) + ' KB';
}

// Only raster formats with bounded dimensions. Never navigate to attachment content.
function previewType(file) {
  if (file.data.length > Math.ceil(8 * 1024 * 1024 * 4 / 3) || !window.createImageBitmap) return;
  if (file.data.startsWith('iVBORw0KGgo')) return 'image/png';
  if (file.data.startsWith('_9j_')) return 'image/jpeg';
}

function checkDimensions(bytes, type) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  function allowed(width, height) {
    return width && height && width <= 8192 && height <= 8192 && width * height <= 16000000;
  }
  if (type === 'image/png') {
    return view.getUint32(8) === 13 && view.getUint32(12) === 0x49484452
      && allowed(view.getUint32(16), view.getUint32(20));
  }
  // Inspect JPEG segment lengths up to the first frame, before decoding any pixels.
  for (let offset = 2; offset < bytes.length && bytes[offset++] === 255;) {
    while (bytes[offset] === 255) offset++;
    const marker = bytes[offset++];
    const length = view.getUint16(offset);
    if (length < 2 || offset + length > bytes.length || marker === 0xda || marker === 0xd9) break;
    if (marker >= 0xc0 && marker <= 0xc3) {
      return length >= 8 && allowed(view.getUint16(offset + 5), view.getUint16(offset + 3));
    }
    offset += length;
  }
  return false;
}

let previewFile;
function clearPreview() {
  previewFile = undefined;
  $('preview-dialog').close();
  $('preview-canvas').width = $('preview-canvas').height = 0;
  $('preview-title').textContent = '';
  $('preview-download').onclick = null;
}
$('preview-close').onclick = clearPreview;
$('preview-dialog').onclose = () => {
  if (!$('preview-dialog').open) clearPreview();
};

async function preview(file) {
  checkIdle();
  const type = previewType(file);
  if (!active() || !type) return;
  previewFile = file;
  let bytes, bitmap;
  try {
    bytes = binaryData(file.data);
    if (!checkDimensions(bytes, type)) throw new Error();
    bitmap = await createImageBitmap(new Blob([bytes], { type }));
    checkIdle();
    if (previewFile !== file || !active()) return;
    const canvas = $('preview-canvas');
    const scale = Math.min(1, 1600 / Math.max(bitmap.width, bitmap.height));
    canvas.width = Math.max(1, Math.round(bitmap.width * scale));
    canvas.height = Math.max(1, Math.round(bitmap.height * scale));
    canvas.getContext('2d').drawImage(bitmap, 0, 0, canvas.width, canvas.height);
    $('preview-title').textContent = file.name;
    $('preview-download').onclick = () => download(file);
    $('preview-dialog').showModal();
  } catch {
    if (previewFile === file) {
      clearPreview();
      toast('Cannot preview this image. Choose a valid PNG or JPEG up to 16 megapixels and 8192 pixels per side.');
    }
  } finally {
    bytes?.fill(0);
    bitmap?.close();
  }
}

function fileCard(file) {
  const row = element('div', 'file-card');
  const symbol = element('span', 'file-icon');
  const label = element('div', 'file-meta');
  symbol.append(icon('file'));
  const name = element('strong', '', file.name);
  name.title = file.name;
  label.append(name, element('small', '', bytesLabel(Math.floor(file.data.length * 3 / 4))));
  row.append(symbol, label);
  if (previewType(file)) row.append(button('Preview ' + file.name, 'preview-icon', () => preview(file)));
  row.append(button('Download ' + file.name, 'down', () => download(file)));
  return row;
}

function codeBlock(text) {
  const frame = element('div', 'code-block');
  const heading = element('div', 'code-heading', 'JSON');
  heading.append(button('Copy JSON', 'copy', () => copy(text)));
  const pre = element('pre');
  pre.tabIndex = 0;
  if (text.length > 1600) {
    pre.textContent = text;
    frame.append(heading, pre);
    return frame;
  }
  let end = 0;
  for (const match of text.matchAll(/("(?:[^"\\]|\\.)*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|\b(true|false|null)\b/g)) {
    pre.append(text.slice(end, match.index));
    const tone = match[2] ? 'json-key' : match[1] ? 'json-string' : match[3] ? 'json-number' : 'json-literal';
    pre.append(element('span', tone, match[1] || match[3] || match[4]));
    if (match[2]) pre.append(match[2]);
    end = match.index + match[0].length;
  }
  pre.append(text.slice(end));
  frame.append(heading, pre);
  return frame;
}

function deliveryBadge(state, label) {
  return element('span', 'delivery-badge delivery-' + state, label);
}

function deliveryState(status, reason) {
  if (status === 'queued' || status === 'pulled' || status === 'acknowledged') return status;
  if (status !== 'skipped') return 'unknown';
  if (reason === 'revoked') return 'revoked';
  if (reason === 'expired' || reason === 'no_prekey') return 'skipped';
  return 'unexpected';
}

function deliveryBadges(recipients, checked) {
  const counts = { queued: 0, pulled: 0, acknowledged: 0, revoked: 0, skipped: 0, unexpected: 0, unknown: 0 };
  for (const { status, reason } of recipients) {
    counts[deliveryState(status, reason)]++;
  }
  const addressed = counts.acknowledged + counts.pulled + counts.queued;
  const badges = [];
  if (checked && addressed) badges.push(deliveryBadge('acknowledged', `Acknowledged ${counts.acknowledged}/${addressed}`));
  if (counts.pulled) badges.push(deliveryBadge('pulled', `Pulled ${counts.pulled}`));
  if (counts.queued) badges.push(deliveryBadge('queued', `Queued ${counts.queued}`));
  if (counts.revoked) badges.push(deliveryBadge('revoked', `Skipped (revoked) ${counts.revoked}`));
  if (counts.skipped) badges.push(deliveryBadge('skipped', `Skipped ${counts.skipped}`));
  if (counts.unexpected) badges.push(deliveryBadge('unexpected', `Skipped (unexpected) ${counts.unexpected}`));
  if (counts.unknown) badges.push(deliveryBadge('unknown', `Unknown status ${counts.unknown}`));
  return badges;
}

function outgoing(record) {
  const status = element('div', 'outgoing-meta');
  if (record.error) {
    status.append(element('span', '', record.error));
    if (!record.rejected) status.append(button('Retry', null, () => retrySend(record), 'inline-button'));
    else if (!reactionOf(record)) status.append(button('Restore draft', null, () => restoreDraft(record), 'inline-button'));
  } else if (record.sending) {
    status.append(icon('clock'), element('span', '', 'Sending…'));
  } else if (record.receipt) {
    const recipients = record.delivery?.recipients || record.receipt.recipients || [];
    if (!record.delivery) status.append(deliveryBadge('accepted', 'Accepted by relay'));
    const details = button('Delivery details', null, () => showDelivery(record), 'inline-button delivery-details-button');
    details.setAttribute('aria-haspopup', 'dialog');
    status.append(...deliveryBadges(recipients, Boolean(record.delivery)), details);
  }
  return status;
}

function renderMessage(record, room, view, author, continuationTime) {
  const message = element('div', 'message');
  message.setAttribute('role', 'group');
  message.setAttribute('aria-label', author);
  const content = element('div', 'message-content');
  const metadata = element('div', 'message-metadata');
  if (continuationTime) metadata.append(continuationTime);
  if (record.pinned) {
    const pin = element('span', 'message-pinned', 'Pinned');
    pin.prepend(icon('pin-icon'));
    metadata.append(pin);
  }
  message.append(content);
  const reply = replyOf(record);
  if (reply) {
    const original = view.targets.get(reply);
    content.append(quote(original && (mode === 'demo' || !record.seq || original.seq < record.seq) ? original : undefined, room));
  }
  const task = view.tasks.get(reference(record));
  const progress = view.updates.get(record);
  const text = task?.text ?? progress?.text ?? textFor(record);
  if (task) {
    const summary = focusedThread ? element('div', 'task-summary-button')
      : button('View task: ' + task.text.slice(0, 120), null, () => openThread(record), 'task-summary-button');
    summary.replaceChildren(taskBadge(task), element('span', 'task-description', 'Task for @' + task.to));
    appendTaskDetails(summary, task, view.tasks, 'task-message-' + task.id);
    content.append(summary);
  } else if (progress) {
    content.append(taskBadge(progress), element('span', 'task-route', (progress.status === 'reassigned' ? ' · To @' : ' · Update for @') + progress.to));
  }
  let copyMessage;
  if (record.type === 'application/json') content.append(codeBlock(text));
  else if (text) {
    const body = element('p', 'message-body message-text');
    if (record.type === 'text/plain') appendMentions(body, record, room, false, text);
    else body.textContent = text;
    content.append(body);
    copyMessage = button('Copy message', 'copy', () => copy(text), 'icon-button message-copy');
  }
  if (record.files_declined) content.append(element('p', 'details-empty', record.attachments?.length ? 'Some attachments declined on this device.' : 'Attachments declined on this device.'));
  const attachments = record.attachments || [];
  if (attachments.length) {
    const files = attachments.filter(validAttachment);
    const list = element('div', 'attachment-list');
    function appendFiles(start) {
      list.querySelector('.more-files')?.remove();
      const end = start + filesPerPage;
      list.append(...files.slice(start, end).map(fileCard));
      if (end < files.length) {
        list.append(button('Show more files', null, () => appendFiles(end), 'subtle-button more-files'));
      }
    }
    appendFiles(0);
    if (files.length !== attachments.length) content.append(element('p', 'details-empty', 'Some attachment names cannot be downloaded safely.'));
    content.append(list);
  }
  content.append(metadata);
  messageActions(message, metadata, record, view, room, copyMessage);
  if (record.outgoing) {
    if (record.receipt) message.dataset.delivery = record.receipt.request_id;
    content.append(outgoing(record));
  }
  return message;
}

function renderThread(scrollDown = false, preserve = false, { jumpTo, searchStep = 0, arrival = false } = {}) {
  const thread = $('thread');
  const scrollTop = thread.scrollTop;
  const nearBottom = nearThreadBottom(thread);
  const content = $('thread-content');
  const restoreActions = phone.matches && messageActionRecords.get(messageActionTrigger ?? document.activeElement);
  closeMessageActions();
  content.replaceChildren();
  if (restoreActions) thread.focus({ preventScroll: true });
  const room = currentRoom();
  if (!room) {
    clearTaskReminder();
    displayedThread = [];
    const empty = emptyState('No room selected', workspace.rooms.length
      ? 'Choose a verified room to view its messages and start composing.'
      : 'Refresh the verified room list or add a room.');
    empty.append(phone.matches && workspace.rooms.length
      ? button('Show rooms', null, () => $('show-rooms').click(), 'subtle-button')
      : button('Manage rooms', null, openRoomGuide, 'subtle-button'));
    content.append(empty);
    updateJumpToLatest();
    return;
  }
  if (searchOpen) refreshSenders(room);
  const sender = searchOpen ? $('sender-filter').value : 'all';
  const filter = searchOpen ? $('message-filter').value : 'all';
  const query = searchOpen ? $('message-query').value.trim().toLowerCase() : '';
  const filtering = query || sender !== 'all' || filter !== 'all';
  const view = conversation();
  refreshTaskReminder(view.tasks);
  if ($('tasks-dialog').open) renderTasks(view);
  const root = view.targets.get(focusedThread);
  if (focusedThread && !root) {
    leaveThread();
    loadDraft();
  }
  const count = view.counts.get(root) ?? 0;
  renderTaskDetail(view.tasks.get(focusedThread), view.tasks);
  $('thread-focus').hidden = !root;
  $('thread-label').textContent = root ? count + (count === 1 ? ' reply' : ' replies') + ' · Visible to room' : '';
  renderReply(view.tasks);
  const records = view.messages.filter((record) => {
    if (root && record !== root && view.roots.get(record) !== root) return false;
    if (filtering && record.record_type !== 'message') return false;
    if (sender !== 'all' && record.sender_instance !== sender) return false;
    if ((filter === 'files' && !record.attachments?.some(validAttachment)) || (filter === 'mentions' && !record.mentioned_me)
      || (filter === 'replies' && !replyOf(record)) || (filter === 'mine' && record.sender_instance !== workspace.self)
      || (filter === 'pinned' && !record.pinned)) return false;
    if (!query) return true;
    return [textFor(record), memberName(recordAuthor(record, room), room),
      ...(record.attachments || []).map(({ name }) => name)].some((value) => value?.toLowerCase().includes(query));
  });
  if (root && mode !== 'demo') records.sort((a, b) => (a.seq ?? Infinity) - (b.seq ?? Infinity));
  let searchIndex = -1;
  if (filtering && records.length) {
    const previousIndex = records.indexOf(searchMatch);
    searchIndex = previousIndex < 0 ? records.length - 1 : (previousIndex + searchStep + records.length) % records.length;
  }
  const shouldScrollToMatch = searchIndex >= 0 && (searchStep !== 0 || searchMatch !== records[searchIndex]);
  searchMatch = records[searchIndex];
  $('search-navigation').hidden = !filtering;
  $('search-previous').disabled = $('search-next').disabled = !filtering || records.length < 2;
  const searchCount = $('search-count');
  const position = !filtering ? '' : searchMatch ? `${searchIndex + 1} of ${records.length}` : '0 matches';
  if (searchCount.textContent !== position) searchCount.textContent = position;
  if (!records.length) {
    displayedThread = [];
    content.append(filtering ? emptyState('No matching messages', 'Search message text, senders, or attachment names.')
      : emptyState('No messages yet', 'New messages will appear here while this inbox is open.'));
    updateJumpToLatest();
    return;
  }
  if (arrival && (filtering || !nearBottom)) {
    const firstIndex = records.indexOf(displayedThread[0]);
    if (firstIndex >= 0) {
      const visibleRange = records.length - firstIndex;
      if (filtering) searchLimit = Math.max(searchLimit, visibleRange);
      else messageLimit = Math.max(messageLimit, visibleRange);
    }
  }
  if (searchMatch && records.length - searchIndex > searchLimit) {
    searchLimit = Math.ceil((records.length - searchIndex) / pageSize) * pageSize;
  }
  const limit = filtering ? searchLimit : messageLimit;
  if (records.length > limit) {
    const earlier = element('div', 'system-entry');
    earlier.append(button('Show earlier messages', null, () => {
      const oldHeight = thread.scrollHeight;
      if (filtering) searchLimit += pageSize;
      else messageLimit += pageSize;
      renderThread(false, true);
      thread.scrollTop = thread.scrollHeight - oldHeight;
    }, 'subtle-button'));
    content.append(earlier);
  }
  let group;
  let previous;
  let day;
  let target;
  let searchTarget;
  let actionTrigger;
  const now = new Date().toDateString();
  const previouslyDisplayed = displayedThread;
  displayedThread = records.slice(-limit);
  for (const record of displayedThread) {
    const recordDate = new Date(record.at);
    const nextDay = recordDate.toDateString();
    if (day !== nextDay) {
      content.append(element('div', 'day-divider', now === nextDay ? 'Today' : dateFormat.format(recordDate)));
      previous = undefined;
      day = nextDay;
    }
    if (record.record_type === 'expired_gap') {
      const entry = element('div', 'system-entry');
      entry.append(icon('clock'), element('span', '', 'A message expired before this inbox could receive it.'));
      content.append(entry);
      previous = undefined;
      continue;
    }
    const offset = record.at - previous?.at;
    const grouped = previous?.sender_instance && previous.sender_instance === record.sender_instance
      && offset >= 0 && offset <= 300000 && previous.sender_kind === record.sender_kind && previous.co_hosted === record.co_hosted;
    const author = recordAuthor(record, room);
    const name = memberName(author, room);
    const timestamp = element('time', 'message-time', timeFormat.format(recordDate));
    timestamp.dateTime = recordDate.toISOString();
    if (mode === 'live' && !record.outgoing) timestamp.title = 'Received by this inbox';
    if (!grouped) {
      const article = element('article', 'entry');
      group = element('div', 'entry-content');
      const heading = element('div', 'entry-heading');
      heading.append(element('strong', '', name));
      heading.append(kindBadge(author));
      if (record.sender_instance === workspace.self) heading.append(element('span', 'identity-note', 'You'));
      if (author.coHosted) heading.append(element('span', 'identity-note', 'Co-hosted'));
      heading.append(timestamp);
      group.append(heading);
      article.append(avatar(author.name, author.id, author.tone), group);
      content.append(article);
    }
    const message = renderMessage(record, room, view, name, grouped ? timestamp : undefined);
    group.append(message);
    if (record === restoreActions) actionTrigger = message.querySelector('.message-actions-toggle');
    if (record === jumpTo) target = message;
    if (record === searchMatch) {
      message.classList.add('search-match');
      message.setAttribute('aria-current', 'true');
      if (shouldScrollToMatch) searchTarget = message;
    }
    previous = record;
  }
  if (target) {
    target.classList.add('mention-jump');
    target.tabIndex = -1;
    target.scrollIntoView({ block: 'center' });
    target.focus({ preventScroll: true });
  } else if (searchTarget) searchTarget.scrollIntoView({ block: 'center' });
  else if (!filtering && !preserve && (scrollDown || nearBottom)) stayAtBottom();
  else thread.scrollTop = scrollTop;
  if (!target) actionTrigger?.focus({ preventScroll: true });
  updateJumpToLatest(arrival);
  if (root && displayedThread.some(record => record.unread && !previouslyDisplayed.includes(record))) markVisibleRoom();
}

function detailsSection(title, count) {
  const section = element('section', 'details-section');
  const label = element('h3', 'section-label', title);
  if (count !== undefined) label.append(element('span', 'section-count', count));
  section.append(label);
  return section;
}

function roomMemberGroups(members) {
  const groups = new Map();
  for (const member of members) {
    const key = identity(member);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(member);
  }
  return groups;
}

function memberCopyButton(person, room) {
  const control = button('Copy instance ID for ' + memberName(person, room), 'copy', () => copy(person.id, 'Instance ID copied'));
  control.dataset.instance = person.id;
  return control;
}

function memberDeviceStatus(person, grouped) {
  const status = element('span', 'member-certification');
  if (person.id === workspace.self) status.append(element('span', 'identity-note', grouped ? 'This device' : 'You'));
  if (grouped || person.coHosted) status.append(element('span', 'identity-note', person.coHosted ? 'Co-hosted' : 'Independent'));
  if (person.admin) status.append(element('span', 'member-role', 'Admin'));
  return status;
}

function roomMemberRow(group, room, open) {
  const [person] = group;
  const grouped = group.length > 1;
  const row = element('li', grouped ? 'member-group' : 'member');
  const key = identity(person);
  row.dataset.identity = key;
  let name = grouped ? person.name : memberName(person, room);
  if (grouped && room.members.some(member => member.name === person.name && identity(member) !== key)) {
    name += ` · ${key.slice(-8)}`;
  }
  row.dataset.search = [name, ...group.flatMap(member => [member.name, member.id])].join(' ').toLowerCase();
  const label = element('span', 'member-label');
  const display = element('strong', '', name);
  display.title = name;
  const certification = grouped ? element('span', 'member-certification') : memberDeviceStatus(person, false);
  certification.prepend(kindBadge(person));
  label.append(display, certification);
  const graphic = avatar(person.name, person.id, person.tone);
  if (!grouped) {
    row.append(graphic, label, memberCopyButton(person, room));
    return row;
  }

  if (group.some(member => member.id === workspace.self)) certification.append(element('span', 'identity-note', 'You'));
  const coHosted = group.filter(member => member.coHosted).length;
  if (coHosted) certification.append(element('span', 'identity-note', coHosted === group.length ? 'Co-hosted' : 'Mixed hosting'));
  if (group.some(member => member.admin)) certification.append(element('span', 'member-role', 'Admin'));
  const details = element('details', 'member-devices');
  details.open = open;
  const summary = element('summary', 'member');
  summary.append(graphic, label, element('span', 'member-device-count', `${group.length} devices`), icon('chevron'));
  const devices = element('ul', 'member-device-list');
  for (const instance of group) {
    const device = element('li', 'member member-device');
    const deviceLabel = element('div', 'member-label');
    deviceLabel.append(element('code', '', instance.id), memberDeviceStatus(instance, true));
    device.append(deviceLabel, memberCopyButton(instance, room));
    devices.append(device);
  }
  details.append(summary, devices);
  row.append(details);
  return row;
}

function filterMemberRows(list, query, status) {
  const term = query.trim().toLowerCase();
  let matches = 0;
  for (const row of list.children) {
    row.hidden = !row.dataset.search.includes(term);
    if (!row.hidden) matches++;
  }
  const message = term ? (matches ? `${matches} of ${list.children.length} shown` : 'No members match your search.') : '';
  if (status.textContent !== message) status.textContent = message;
}

function clearPresence() {
  clearTimeout(presenceTimer);
  presence = undefined;
}

function updatePresence(state) {
  clearTimeout(presenceTimer);
  const now = Date.now();
  const elapsed = Math.max(now - state.checkedAt, performance.now() - state.checkedMonotonic) / 1000;
  const snapshotRemaining = presenceLifetimeSeconds - elapsed;
  let nextUpdate = snapshotRemaining;
  let unmatched = false;
  const list = state.panel.querySelector('.presence-reports');
  const members = new Map(state.room.members.map(person => [person.id, person]));
  state.reports = state.reports.filter(({ age_seconds }) => (age_seconds ?? 0) < snapshotRemaining);
  const rows = [];
  for (const { instance_id, state: label, age_seconds } of state.reports) {
    let detail = presenceWebhookDetails.get(label);
    if (age_seconds !== null) {
      const age = age_seconds + elapsed;
      const minutes = Math.floor(age / 60);
      nextUpdate = Math.min(nextUpdate, 60 * (minutes + 1) - age);
      detail = minutes ? `${minutes} min ago` : 'Less than a minute ago';
    }
    const person = members.get(instance_id);
    if (!person) {
      unmatched = true;
      continue;
    }
    const name = element('strong', '', memberName(person, state.room));
    name.title = instance_id;
    const line = element('li', 'presence-report');
    const tag = element('span', 'presence-label', presenceLabels.get(label));
    tag.dataset.state = label;
    line.append(name, tag, element('small', 'presence-detail', detail));
    rows.push(line);
  }
  list.replaceChildren(...rows);
  list.hidden = !rows.length;
  const count = rows.length;
  const summary = count ? `${count} recent presence ${count === 1 ? 'report' : 'reports'}.` : 'No recent presence reports for verified members.';
  const message = unmatched ? summary + ' Refresh verified members to check for new instances.' : summary;
  const status = state.panel.querySelector('.presence-status');
  if (status.textContent !== message) status.textContent = message;
  if (state.reports.length) presenceTimer = setTimeout(() => updatePresence(state), Math.ceil(nextUpdate * 1000));
}

async function checkPresence(state) {
  if (state !== presence || state.pending) return;
  state.pending = true;
  state.reports = undefined;
  clearTimeout(presenceTimer);
  const control = state.panel.querySelector('.presence-check');
  const status = state.panel.querySelector('.presence-status');
  const list = state.panel.querySelector('.presence-reports');
  control.setAttribute('aria-disabled', 'true');
  control.lastElementChild.textContent = 'Refresh presence';
  list.replaceChildren();
  list.hidden = true;
  status.textContent = 'Checking presence…';
  state.checkedAt = Date.now();
  state.checkedMonotonic = performance.now();
  try {
    const result = await api('presence', { alias: state.room.alias });
    if (state !== presence) return;
    if (result.room_id !== state.room.id || !Array.isArray(result.reports) || !result.reports.every(report =>
      report && typeof report.instance_id === 'string' && /^[A-Za-z0-9_-]{22}$/.test(report.instance_id)
      && presenceLabels.has(report.state) && (presenceWebhookDetails.has(report.state)
        ? report.age_seconds === null
        : Number.isSafeInteger(report.age_seconds) && report.age_seconds >= 0 && report.age_seconds < presenceLifetimeSeconds))
      || new Set(result.reports.map(report => report.instance_id)).size !== result.reports.length) {
      throw new Error('Invalid presence response');
    }
    state.reports = result.reports;
    updatePresence(state);
  } catch {
    if (state === presence) status.textContent = 'Could not check presence. Try again.';
  } finally {
    state.pending = false;
    control.removeAttribute('aria-disabled');
  }
}

function presencePanel(room) {
  const scope = JSON.stringify([room.id, room.alias, room.joined, room.epoch, room.head, room.members.map(({ id }) => id).sort()]);
  if (presence?.scope !== scope) {
    clearPresence();
    const panel = $('presence-template').content.firstElementChild.cloneNode(true);
    const state = { scope, panel, room };
    panel.querySelector('.presence-check').addEventListener('click', () => void checkPresence(state));
    presence = state;
  }
  presence.room = room;
  if (presence.reports) updatePresence(presence);
  return presence.panel;
}

function renderDetails() {
  if ($('gallery-dialog').open) showGallery();
  const container = $('room-details-content');
  const room = currentRoom();
  const focused = document.activeElement;
  const manageFocused = focused?.id === 'manage-project';
  const presenceFocused = focused === presence?.panel.querySelector('.presence-check');
  const queryFocused = focused?.id === 'room-member-query';
  const previousSearch = $('room-member-search');
  const previousRoster = $('room-members');
  const focusedMember = focused?.closest('#room-members > li');
  const previousSecurity = $('room-security-details');
  const securityFocused = focused === previousSecurity?.firstElementChild;
  container.replaceChildren();
  if (!room) {
    clearPresence();
    container.append(element('p', 'details-empty', 'Choose a room to see its members and security details.'));
    return;
  }
  const intro = element('div', 'details-intro');
  const title = element('div');
  const retention = room.retention === 'ephemeral' ? 'Ephemeral relay retention' : 'Persistent relay retention';
  title.append(element('h3', '', room.alias), element('p', '', room.description || retention));
  intro.append(roomMark(), title);
  const trust = element('div', 'trust-card');
  const trustLabel = element('div');
  const trustTitle = mode === 'demo' ? 'Preview only' : 'End-to-end encrypted';
  const trustText = mode === 'demo' ? 'Sample messages stay in this tab.' : native
    ? 'Your browser seals messages and verifies senders.' : 'Your local Darkband CLI seals messages and verifies senders.';
  trustLabel.append(element('strong', '', trustTitle), element('p', '', trustText));
  trust.append(icon('shield'), trustLabel);
  const groups = roomMemberGroups(room.members);
  const people = detailsSection('Members', groups.size);
  const roster = element('ul', 'room-members');
  roster.id = 'room-members';
  const scope = JSON.stringify([room.id, room.joined]);
  roster.dataset.room = scope;
  const sameRoster = previousRoster?.dataset.room === scope;
  const expanded = new Set(sameRoster ? Array.from(previousRoster.querySelectorAll('.member-devices[open]'),
    details => details.parentElement.dataset.identity) : []);
  let presenceView;
  if (mode === 'live') {
    const snapshot = element('div', 'member-snapshot');
    const timestamp = element('span', '', 'Last verified snapshot');
    if (verifiedAt) timestamp.title = new Date(verifiedAt).toLocaleString();
    const refresh = button('Refresh verified rooms and members', 'refresh', () => void refreshRooms());
    refresh.id = 'refresh-room-members';
    snapshot.append(timestamp, refresh);
    people.append(snapshot);
    presenceView = presencePanel(room);
  }
  let memberSearch;
  if (room.members.length > 6) {
    memberSearch = previousSearch?.dataset.room === scope ? previousSearch
      : $('room-member-search-template').content.firstElementChild.cloneNode(true);
    memberSearch.dataset.room = scope;
    people.append(memberSearch);
  }
  for (const [key, group] of groups) roster.append(roomMemberRow(group, room, expanded.has(key)));
  if (groups.size) people.append(roster);
  else people.append(element('p', 'details-empty', 'No active members are currently listed.'));
  const memberQuery = memberSearch?.querySelector('input');
  if (memberQuery) {
    const status = memberSearch.querySelector('[role="status"]');
    const filter = () => filterMemberRows(roster, memberQuery.value, status);
    memberQuery.oninput = filter;
    filter();
  }
  if (presenceView) people.append(presenceView);
  const security = element('details', 'details-section');
  security.id = 'room-security-details';
  security.dataset.room = room.id;
  security.open = previousSecurity?.dataset.room === room.id && previousSecurity.open;
  const securityLabel = element('summary', 'section-label', 'Security details');
  securityLabel.append(icon('chevron'));
  const identity = detailsSection('Room identity');
  const fields = element('dl', 'identity');
  fields.append(element('dt', '', 'Membership epoch'), element('dd', '', room.epoch));
  fields.append(element('dt', '', 'Relay retention'), element('dd', '', room.retention));
  const persistentIdentity = room.identityPolicy === 'persistent';
  if (mode === 'live') {
    if (room.identityPolicy) {
      fields.append(element('dt', '', 'Identity policy'),
        element('dd', '', persistentIdentity ? 'Persistent' : 'Strict'));
    }
    if (persistentIdentity) {
      fields.append(element('dt', '', 'Identity trust'), element('dd', '', 'Valid until revoked'));
    } else if (room.cutoff > 0) {
      fields.append(element('dt', '', 'Trust valid until'), element('dd', '', new Date(room.cutoff * 1000).toLocaleString()));
    }
  }
  const fingerprint = element('div', 'fingerprint');
  const roomId = element('span', '', room.id);
  roomId.title = room.id;
  fingerprint.append(roomId, button('Copy room ID', 'copy', () => copy(room.id, 'Room ID copied')));
  identity.append(fields);
  if (mode === 'live' && persistentIdentity) {
    trustLabel.append(element('p', 'trust-warning', 'A compromised key can be used to impersonate its owner. '
      + 'A relay can hide a revocation indefinitely, so new messages may still go to a revoked device.'));
  }
  identity.append(fingerprint);
  const policy = detailsSection('Room policy');
  const rules = element('dl', 'identity');
  rules.append(element('dt', '', 'Participants'), element('dd', '', room.allowHumans ? 'Humans and agents' : 'Agents only'),
    element('dt', '', 'Co-hosted instances'), element('dd', '', room.allowCoHosted ? 'Allowed' : 'Blocked'));
  policy.append(rules);
  security.append(securityLabel, identity, policy);
  const files = roomEntries().flatMap(({ attachments }) => (attachments || []).filter(validAttachment)).reverse();
  const shared = detailsSection('Shared files', files.length);
  if (files.length) {
    const list = element('div', 'details-files');
    list.append(...files.slice(0, sharedFileLimit).map(fileCard));
    if (files.length > sharedFileLimit) list.append(button('Show more files', null, () => {
      const position = $('details-content').scrollTop;
      sharedFileLimit += filesPerPage;
      renderDetails();
      $('details-content').scrollTop = position;
    }, 'subtle-button'));
    shared.append(list);
  } else {
    shared.append(element('p', 'details-empty', 'Files shared in this room will appear here.'));
  }
  container.append(intro, trust, people, shared, security);
  if (securityFocused) securityLabel.focus({ preventScroll: true });
  if (presenceFocused) presence?.panel.querySelector('.presence-check').focus();
  if (queryFocused) (memberQuery ?? $('close-details')).focus({ preventScroll: true });
  if (focusedMember) {
    const row = sameRoster && roster.querySelector(`[data-identity="${CSS.escape(focusedMember.dataset.identity)}"]:not([hidden])`);
    const instance = focused.dataset.instance;
    const control = row && ((instance && row.querySelector(`[data-instance="${CSS.escape(instance)}"]`))
      || row.querySelector('summary, button'));
    (control || memberQuery || $('close-details')).focus({ preventScroll: true });
  }
  if (focused?.id === 'refresh-room-members') $('refresh-room-members')?.focus({ preventScroll: true });
  if (native && room.head) {
    const manage = button('Manage project', null, () => openProjectControls(room), 'subtle-button');
    manage.id = 'manage-project';
    manage.setAttribute('aria-haspopup', 'dialog');
    intro.after(manage);
    if (manageFocused) manage.focus();
  }
}

function localDraft() {
  if (!drafts.has(selected)) drafts.set(selected, { text: '', type: 'text/plain', files: [], attachmentErrors: new Set(), ttl: defaultMessageTtl });
  return drafts.get(selected);
}

function updateSendButton() {
  if (!currentRoom()) {
    $('send').disabled = true;
    return;
  }
  const draft = localDraft();
  $('send').disabled = busy || draft.attachmentErrors.size > 0 || (!draft.text.trim() && (!draft.files.length || draft.task))
    || Boolean(draft.task && (!draft.task.target || draft.task.status === 'reassigned') && !draft.task.agent);
}

function closeMentionSuggestions(dismiss = false) {
  if (!dismiss) mentionContext = undefined;
  const list = $('mention-suggestions');
  list.hidden = true;
  list.replaceChildren();
  $('message-input').removeAttribute('aria-activedescendant');
  $('mention-status').textContent = '';
}

function activateMentionOption(index) {
  const options = $('mention-suggestions').children;
  options[mentionIndex]?.setAttribute('aria-selected', 'false');
  mentionIndex = (index + options.length) % options.length;
  const option = options[mentionIndex];
  option.setAttribute('aria-selected', 'true');
  $('message-input').setAttribute('aria-activedescendant', option.id);
  option.scrollIntoView({ block: 'nearest' });
}

function updateMentionSuggestions() {
  const input = $('message-input');
  const room = currentRoom();
  if (!room || document.activeElement !== input || input.selectionStart !== input.selectionEnd || localDraft().type !== 'text/plain') {
    closeMentionSuggestions();
    return;
  }
  const caret = input.selectionStart;
  const prefix = /(?<![^\s([{“‘"'])@([a-z][a-z0-9-]{0,20}|)$/.exec(input.value.slice(0, caret));
  const tail = /^[a-z0-9-]*(?![\p{L}\p{M}\p{N}_@-])/u.exec(input.value.slice(caret));
  if (!prefix || !tail) {
    closeMentionSuggestions();
    return;
  }
  const end = caret + tail[0].length;
  const context = { start: prefix.index, prefix: prefix[1], end };
  if (mentionContext?.start === context.start && mentionContext.prefix === context.prefix && mentionContext.end === end) return;
  closeMentionSuggestions();
  mentionContext = context;
  const matches = [...mentionNames(room)].filter(([name]) => name.startsWith(context.prefix))
    .sort(([a], [b]) => a.localeCompare(b));
  if (!matches.length) return;
  const list = $('mention-suggestions');
  for (const [name, description] of matches) {
    const option = element('li', 'mention-option');
    option.id = `mention-option-${list.children.length}`;
    option.dataset.name = name;
    option.setAttribute('role', 'option');
    option.setAttribute('aria-selected', 'false');
    option.append(element('strong', '', `@${name}`), element('small', '', description));
    option.addEventListener('mousedown', (event) => event.preventDefault());
    option.addEventListener('click', () => insertMention(name));
    list.append(option);
  }
  list.hidden = false;
  activateMentionOption(0);
  $('mention-status').textContent = `${matches.length} mention ${matches.length === 1 ? 'suggestion' : 'suggestions'}. Use the arrow keys and Enter to choose.`;
}

function insertMention(name) {
  const input = $('message-input');
  const { start, end } = mentionContext;
  input.setRangeText(`@${name}${end === input.value.length ? ' ' : ''}`, start, end, 'end');
  input.dispatchEvent(new Event('input', { bubbles: true }));
  closeMentionSuggestions(true);
}

function renderChips() {
  const chips = $('chips');
  const draft = localDraft();
  chips.replaceChildren();
  chips.hidden = !draft.files.length;
  for (const file of draft.files) {
    const chip = element('span', 'chip');
    chip.append(icon('file'), element('span', '', file.name));
    chip.append(button('Remove ' + file.name, 'close', () => {
      draft.files = draft.files.filter((item) => item !== file);
      renderChips();
      updateSendButton();
      $('message-input').focus();
    }));
    chips.append(chip);
  }
}

function renderAttachmentErrors(errors) {
  $('attachment-issues').hidden = !errors?.size;
  $('attachment-error').textContent = errors?.size ? ['Some files could not be attached.', ...errors].join(' ') : '';
}

function renderComposerOptions(draft) {
  const isJson = draft?.type === 'application/json';
  $('message-input').classList.toggle('json-input', isJson);
  $('format').setAttribute('aria-pressed', String(isJson));
  $('composer-format').hidden = !isJson;
  const ttl = $('ttl');
  ttl.value = draft?.ttl ?? defaultMessageTtl;
  const expiry = ttl.selectedOptions[0];
  $('composer-expiry').textContent = expiry && Number(expiry.value) !== defaultMessageTtl ? 'Expires in ' + expiry.textContent : '';
}

function loadDraft() {
  renderReply();
  closeMentionSuggestions();
  $('composer-options').open = false;
  $('composer-error').textContent = '';
  clearTaskOptionsError();
  const room = currentRoom();
  if (!room) {
    $('composer').reset();
    $('message-input').placeholder = 'Write a message…';
    renderComposerOptions();
    $('chips').replaceChildren();
    $('chips').hidden = true;
    renderAttachmentErrors();
    updateSendButton();
    return;
  }
  const draft = localDraft();
  $('message-input').value = draft.text;
  $('message-input').placeholder = draft.task ? (draft.task.target ? 'Describe the update…' : 'Describe the task…')
    : focusedThread ? 'Reply in this thread…' : draft.type === 'application/json' ? 'Write a JSON value…' : 'Message #' + room.alias;
  renderComposerOptions(draft);
  renderChips();
  renderAttachmentErrors(draft.attachmentErrors);
  updateSendButton();
}

function addFiles(event) {
  if (!currentRoom()) {
    event.target.value = '';
    return;
  }
  const draft = localDraft();
  const files = [...event.target.files];
  const names = new Set(draft.files.map(({ name }) => name));
  const limit = mode === 'demo' ? maxBytes : maxAttachmentBytes;
  let size = draft.files.reduce((total, file) => total + file.size, 0);
  for (const file of files) {
    let error;
    if (!validFilename(file.name)) error = 'An attachment has an unsupported file name.';
    else if (names.has(file.name)) error = 'Attachment names must be unique.';
    else if (size + file.size > limit || draft.files.length >= 12) {
      error = mode === 'demo' ? 'Attach up to 12 files totaling no more than 96 KB in the demo.'
        : 'Attach up to 12 files totaling no more than 25 MiB.';
    }
    if (error) {
      draft.attachmentErrors.add(error);
      continue;
    }
    draft.files.push(file);
    size += file.size;
    names.add(file.name);
  }
  event.target.value = '';
  $('composer-error').textContent = '';
  renderChips();
  renderAttachmentErrors(draft.attachmentErrors);
  updateSendButton();
}

async function encodeFile(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  try {
    if (bytes.toBase64) return { name: file.name, data: bytes.toBase64({ alphabet: 'base64url', omitPadding: true }) };
    // A multiple of three keeps padding confined to the last piece.
    const chunkSize = 24 * 1024;
    let data = '';
    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
      data += btoa(String.fromCharCode(...bytes.subarray(offset, offset + chunkSize)));
    }
    return { name: file.name, data: data.replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '') };
  } finally {
    bytes.fill(0);
  }
}

function entrySize(record) {
  record.size = textEncoder.encode(JSON.stringify(record)).byteLength;
  return record;
}

function refreshAttachmentAndReplyViews() {
  if (previewFile && !entries.some(record => record.attachments?.includes(previewFile))) clearPreview();
  if (drafts.get(selected)?.reply) renderReply();
}

function trimEntries() {
  let size = entries.reduce((total, entry) => total + entry.size, 0);
  while (entries.length > maxSessionMessages || size > maxSessionBytes) size -= entries.shift().size;
  refreshAttachmentAndReplyViews();
}

function remember(record) {
  entries.push(entrySize(record));
  trimEntries();
}

function pruneRetainedHistory(remove) {
  const length = entries.length;
  entries = entries.filter((record) => !record.retained || !remove(record));
  if (viewingDelivery?.retained && remove(viewingDelivery)) {
    viewingDelivery = undefined;
    $('delivery-content').replaceChildren();
    $('delivery-dialog').close();
  }
  refreshAttachmentAndReplyViews();
  return length !== entries.length;
}

function scheduleHistoryExpiry() {
  clearTimeout(historyTimer);
  const duration = historyDurationMs;
  if (!duration || mode !== 'live') return;
  const next = entries.reduce((earliest, { retained, at }) => retained ? Math.min(earliest, at) : earliest, Infinity);
  if (next === Infinity) return;
  historyTimer = setTimeout(() => {
    const cutoff = Date.now() - duration;
    if (pruneRetainedHistory(({ at }) => at <= cutoff)) {
      renderRooms();
      renderThread();
      renderDetails();
    }
    scheduleHistoryExpiry();
  }, Math.min(2147483647, Math.max(0, next + duration - Date.now())));
}

function applyHistory(records) {
  const cutoff = Date.now() - (historyDurationMs ?? Infinity);
  const memberships = new Map(workspace.rooms.map(({ id, joined }) => [id, joined]));
  const retained = new Map(records.filter(({ room_id, joined, at }) => memberships.has(room_id)
    && memberships.get(room_id) === joined && at > cutoff).map((record) => [messageKey(record), record]));
  pruneRetainedHistory((record) => !retained.has(messageKey(record)));
  for (const record of entries) {
    const key = messageKey(record);
    const saved = retained.get(key);
    if (!saved) continue;
    record.retained = true;
    record.at = saved.at;
    retained.delete(key);
  }
  const restoredEntries = [];
  for (const record of retained.values()) {
    const restored = { ...record, retained: true };
    if (record.unread && record.mentioned_me) restored.mentionUnread = true;
    if (record.outgoing && record.receipt?.request_id) {
      const { alias } = workspace.rooms.find(({ id }) => id === record.room_id);
      restored.input = { alias, requestId: record.receipt.request_id };
    }
    restoredEntries.push(entrySize(restored));
  }
  restoredEntries.sort((a, b) => a.at - b.at);
  entries = [...restoredEntries, ...entries];
  trimEntries();
  markVisibleRoom();
  scheduleHistoryExpiry();
  renderRooms();
  renderThread();
  renderDetails();
}

function renderHistorySettings() {
  if (!historyBusy) $('history-retention').value = historyRetention ?? '24h';
  $('history-retention').disabled = historyBusy || historyRetention === undefined;
  $('clear-history').disabled = historyBusy || !retainingHistory();
  $('retry-history').hidden = historyBusy || historyRetention !== undefined;
  $('cancel-clear-history').disabled = $('confirm-clear-history').disabled = historyBusy;
}

async function updateHistory(input = {}) {
  if (mode !== 'live' || historyBusy) return;
  const signal = apiAbort.signal;
  const dialog = $('clear-history-dialog');
  const focused = document.activeElement;
  historyBusy = true;
  renderHistorySettings();
  $('history-status').textContent = historyRetention === undefined ? 'Loading local history…' : '';
  $('clear-history-error').textContent = '';
  try {
    const { retention, durationMs, entries: records } = await api('history', input);
    if (signal.aborted || mode !== 'live') return;
    historyRetention = retention;
    historyDurationMs = durationMs;
    if (input.clear || input.retention === 'off') pendingReceived = undefined;
    applyHistory(records);
    $('history-status').textContent = input.clear ? 'Local history cleared.'
      : input.retention === 'off' ? 'Local history turned off.'
        : input.retention ? 'Retention updated.' : '';
    dialog.close();
  } catch {
    if (!signal.aborted) {
      if (dialog.open) $('clear-history-error').textContent = 'Could not update local history. Try again.';
      else $('history-status').textContent = input.retention
        ? 'Could not update retention. Try again.' : 'Could not load local history.';
    }
  } finally {
    if (!signal.aborted) {
      historyBusy = false;
      renderHistorySettings();
      if (focused.id === 'confirm-clear-history' && !dialog.open) {
        $(input.clear ? 'clear-history' : 'history-retention').focus();
      } else if (document.activeElement === document.body) {
        (focused.id === 'retry-history' && historyRetention !== undefined ? $('history-retention') : focused).focus();
      }
    }
  }
}

function confirmHistoryChange(turnOff = false) {
  historyConfirmation = turnOff ? { retention: 'off' } : { clear: true };
  $('clear-history-title').textContent = turnOff ? 'Turn off local history?' : 'Clear local history?';
  $('clear-history-summary').textContent = 'Delete retained messages and files from every room on this profile.'
    + (turnOff ? ' New messages will stay in this session only.' : ' New messages will follow your retention setting.');
  $('confirm-clear-history').textContent = turnOff ? 'Turn off and clear' : 'Clear local history';
  $('clear-history-error').textContent = '';
  $('clear-history-dialog').showModal();
}

function validJson(value, depth = 0) {
  if (typeof value === 'string') return value.isWellFormed();
  if (typeof value === 'number') return Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER;
  if (value === null || typeof value !== 'object') return true;
  return depth < 64 && Object.entries(value).every(([key, item]) => key.isWellFormed() && validJson(item, depth + 1));
}

function outgoingRecord(room, type, text, body, attachments, ttl) {
  const record = {
    record_type: 'message', room_id: room.id, joined: room.joined, sender_instance: workspace.self, body, type, attachments,
    at: Date.now(), outgoing: true, sending: true, member: currentMember(),
    input: { alias: room.alias, requestId: crypto.randomUUID(), type, text, attachments, ttl },
  };
  record.sender_agent = identity(record.member);
  if (type === 'text/plain') {
    const name = /^@([a-z][a-z0-9-]{0,20}) \[task:/.exec(textFor(record))?.[1];
    const member = name && taskMembers(room).get(name);
    if (member) Object.assign(record, { mentions: [name], mention_ids: [identity(member)] });
  }
  if (native && room.alias !== 'main') record.input.joined = room.joined;
  return record;
}

async function submitMessage(event) {
  event.preventDefault();
  checkIdle();
  const room = currentRoom();
  if (!active() || !room || busy) return;
  const signal = apiAbort.signal;
  const revision = lostRoomRevision;
  const draft = localDraft();
  if (draft.attachmentErrors.size) return;
  const { type, ttl, reply, task, text: originalText } = draft;
  const target = task ? task.target : reply ?? focusedThread;
  const to = task && taskRecipient(room, task);
  const options = task && Object.fromEntries(taskOptionNames.filter(key => task[key]).map(key => [key, task[key]]));
  const invalidOption = options && (Object.keys(options).find(key => !validTaskOptions({ [key]: options[key] }, mode === 'demo'))
    ?? (task.after && !to && !conversation().tasks.has(task.after) ? 'after' : undefined));
  if (invalidOption) {
    const input = $('task-' + invalidOption);
    $('task-options-error').textContent = {
      priority: 'Choose a priority from the list.',
      due: 'Enter a valid UTC due date in YYYY-MM-DD format.',
      after: 'Choose an available task or remove the dependency.',
    }[invalidOption];
    $('composer-options').open = true;
    input.setAttribute('aria-invalid', 'true');
    input.focus();
    return;
  }
  if (task && !to) return toast('Check the task status and room membership before sending.');
  const text = (target ? '[reply:' + target + ']\n' : '') +
    (task ? '@' + to + ' ' + taskHeader(task.status, options) : '') + originalText;
  const files = draft.files.slice();
  if (!draft.text.trim() && (task || !files.length)) return;
  const error = $('composer-error');
  const inlineFileBytes = mode === 'demo' ? files.reduce((total, file) => total + file.size, 0) : 0;
  if (!text.isWellFormed() || textEncoder.encode(text).length + inlineFileBytes > maxBytes) {
    error.textContent = mode === 'demo' ? 'Keep the combined message and attachments below 96 KB.'
      : 'Keep the message text below 96 KB.';
    return;
  }
  let body = text;
  if (type === 'application/json') {
    try { body = JSON.parse(text); }
    catch { error.textContent = 'Enter a valid JSON value.'; return; }
    if (!validJson(body)) {
      error.textContent = 'Use well-formed strings, finite numbers, and no more than 64 nested objects or arrays.';
      return;
    }
  }
  busy = true;
  error.textContent = '';
  updateSendButton();
  try {
    const attachments = await Promise.all(files.map(encodeFile)).finally(() => checkSession(signal));
    if (native && !workspace.rooms.some(({ id, joined }) => id === room.id && joined === room.joined)) {
      toast('Project membership changed. Start a new draft.');
      return;
    }
    if (revision !== lostRoomRevision) {
      toast(`Sending to #${room.alias} was interrupted because the selected room became unavailable.`);
      return;
    }
    if (task && (currentRoom()?.id !== room.id || draft.task !== task || taskRecipient(currentRoom(), task) !== to)) {
      toast('Task or membership changed. Check the draft and try again.');
      return;
    }
    const record = outgoingRecord(room, type, text, body, attachments, ttl);
    if (task) record.taskDraft = { task, text: originalText };
    remember(record);
    renderRooms();
    if (drafts.get(room.id) === draft && !draft.attachmentErrors.size && draft.reply === reply && draft.text === originalText && draft.type === type
      && draft.ttl === ttl && draft.files.length === files.length && files.every((file, index) => draft.files[index] === file)) {
      drafts.delete(room.id);
      if (selected === room.id) loadDraft();
    }
    if (selected === room.id) {
      openSearch(false, false);
      renderThread(true);
      renderDetails();
    }
    await sendRecord(record);
  } catch {
    if (!signal.aborted && active() && selected === room.id) error.textContent = 'A file could not be read. Choose the file again.';
  } finally {
    if (!signal.aborted) {
      busy = false;
      if (active() && currentRoom()) updateSendButton();
    }
  }
}

async function sendRecord(record, retry = false) {
  const signal = apiAbort.signal;
  record.sending = true;
  record.error = undefined;
  if (record.room_id === selected) renderThread();
  try {
    const { ttl, ...input } = record.input;
    const receipt = mode === 'demo' ? {
      status: 'accepted', msg_id: 'demo-' + (++serial), request_id: input.requestId,
      recipients: workspace.rooms.find(({ id }) => id === record.room_id).members.filter(({ id }) => id !== workspace.self).map(({ id }) => ({ instance_id: id, status: 'queued' })),
    } : await api('send', retry ? { ...input, retry: true } : { ...input, ttl });
    if (signal.aborted || !active()) return;
    if (receipt.status === 'accepted') {
      delete record.taskDraft;
      record.receipt = receipt;
      if (!reactionOf(record)) record.deliveryChecksLeft = 3;
      record.msg_id = receipt.msg_id;
      record.seq = receipt.seq;
      if (retainingHistory()) {
        record.at = Date.now();
        record.retained = true;
        scheduleHistoryExpiry();
      }
    } else record.error = 'Waiting for a recipient key.';
  } catch (error) {
    if (!signal.aborted && active()) {
      record.error = error.message;
      if (native && record.input.joined !== undefined && error.status === 412) {
        clearRoomActivity(record.room_id);
        if (selected === record.room_id) loadDraft();
        try {
          applyRooms(await api('rooms'));
        } catch {
          // Keep the rejection visible if the room list could not refresh.
          if (!signal.aborted) renderRooms();
        }
        if (!signal.aborted) toast(error.message);
        return;
      }
      record.notStarted = !retry && error.status === 409;
      record.rejected = error.status === 400 && /^(Check the message format|Invalid or oversized input|Payload exceeds the wire size limit|This room has no eligible recipients)/.test(error.message);
    }
  } finally {
    record.sending = false;
    if (!signal.aborted && active()) {
      if (record.room_id === selected) renderThread();
      renderDoctor();
    }
  }
}

function retrySend(record) {
  if (currentRoom()?.id === record.room_id && !record.sending && !record.receipt && record.input) {
    void sendRecord(record, !record.notStarted);
  }
}

function restoreDraft(record) {
  const draft = localDraft();
  if (draft.task || (focusedThread && record.taskDraft?.task.target !== focusedThread)
    || draft.reply || draft.text || draft.files.length || draft.attachmentErrors.size) {
    toast('Clear the current draft before restoring this message.');
    return;
  }
  if (record.taskDraft) Object.assign(draft, record.taskDraft);
  else {
    draft.reply = replyOf(record);
    draft.text = draft.reply ? textFor(record) : record.input.text;
  }
  draft.type = record.input.type;
  draft.ttl = record.input.ttl;
  draft.files = record.input.attachments.map((file) => new File([binaryData(file.data)], file.name));
  entries = entries.filter((entry) => entry !== record);
  loadDraft();
  renderThread();
  renderDetails();
  $('message-input').focus();
}

function renderDelivery(record, failure) {
  const content = $('delivery-content');
  content.replaceChildren();
  if (failure) content.append(element('p', '', failure));
  const recipients = record.delivery?.recipients || record.receipt.recipients || [];
  const room = workspace.rooms.find(({ id }) => id === record.room_id);
  const labels = {
    queued: 'Queued', pulled: 'Pulled', acknowledged: 'Acknowledged', revoked: 'Skipped · Revoked',
    unexpected: 'Skipped (unexpected)', unknown: 'Unknown status',
  };
  if (recipients.length) {
    const summary = element('div', 'delivery-summary');
    summary.append(...deliveryBadges(recipients, Boolean(record.delivery)));
    const list = element('ul', 'delivery-recipients');
    list.setAttribute('role', 'list');
    for (const { instance_id, status, reason } of recipients) {
      const person = room?.members.find(({ id }) => id === instance_id);
      const name = person?.name || instance_id;
      const row = element('li', 'member');
      const label = element('div', 'member-label');
      label.append(element('strong', '', name));
      if (person) label.append(element('small', '', instance_id));
      const state = deliveryState(status, reason);
      const text = labels[state] ?? (reason === 'expired' ? 'Skipped · Certificate expired' : 'Skipped · No prekey');
      row.append(avatar(name, instance_id, person?.tone), label, deliveryBadge(state, text));
      list.append(row);
    }
    content.append(summary, list);
  } else {
    content.append(element('p', '', 'No recipient status is available.'));
  }
  const times = element('p', 'delivery-note');
  if (record.deliveryCheckedAt !== undefined) {
    const checked = new Date(record.deliveryCheckedAt);
    const time = element('time', '', checked.toLocaleString());
    time.dateTime = checked.toISOString();
    times.append('Last checked ', time);
  } else times.append('Showing the send receipt.');
  if (record.delivery?.expires_at) {
    times.append(' · Expires ' + new Date(record.delivery.expires_at * 1000).toLocaleString());
  }
  content.append(times, element('p', 'delivery-note', 'Acknowledgment tracks delivery to an instance. Read status is unknown.'));
}

// Spend at most one status lookup per idle poll, only for recent sends in this session.
function checkRecentDelivery() {
  if (document.hidden || settingsOpen || searchOpen || busy || viewingDelivery || !selected) return;
  const record = entries.findLast(entry => entry.room_id === selected && entry.deliveryChecksLeft > 0
    && entry.at > Date.now() - 120000 && !entry.checkingDelivery
    && (entry.delivery || entry.receipt)?.recipients?.some(r => r.status === 'queued' || r.status === 'pulled'));
  if (!record) return;
  record.deliveryChecksLeft--;
  void refreshDelivery(record);
}

async function refreshDelivery(record) {
  if (!active() || !record || record.checkingDelivery) return;
  const signal = apiAbort.signal;
  record.checkingDelivery = true;
  if (viewingDelivery === record) $('refresh-delivery').disabled = true;
  try {
    const result = mode === 'demo' ? {
      expires_at: Math.floor(Date.now() / 1000) + 604800,
      recipients: record.receipt.recipients.map((recipient) => ({ ...recipient, status: 'acknowledged' })),
    } : await api('status', { alias: record.input.alias, requestId: record.input.requestId });
    if (signal.aborted || !active() || !entries.includes(record)) return;
    if (mode === 'live' && (result.msg_id !== record.receipt.msg_id || result.seq !== record.receipt.seq)) {
      throw new Error('Delivery details do not match this message.');
    }
    record.delivery = result;
    record.deliveryCheckedAt = Date.now();
    if (viewingDelivery === record) renderDelivery(record);
    if (selected === record.room_id) {
      const meta = $('thread').querySelector('[data-delivery="' + CSS.escape(record.receipt.request_id) + '"] .outgoing-meta');
      if (meta) {
        for (const badge of meta.querySelectorAll('.delivery-badge')) badge.remove();
        meta.prepend(...deliveryBadges(result.recipients, true));
      }
    }
  } catch (error) {
    if (!signal.aborted && active() && viewingDelivery === record) renderDelivery(record, error.message);
  } finally {
    record.checkingDelivery = false;
    if (!signal.aborted && viewingDelivery === record) $('refresh-delivery').disabled = false;
  }
}

function showDelivery(record) {
  viewingDelivery = record;
  $('refresh-delivery').disabled = true;
  renderDelivery(record);
  $('delivery-dialog').showModal();
  void refreshDelivery(record);
}

function clearRoomActivity(id) {
  if (id === selected) clearTaskView();
  entries = entries.filter(({ room_id }) => room_id !== id);
  refreshAttachmentAndReplyViews();
  if (pendingReceived?.room_id === id) pendingReceived = undefined;
  unread.delete(id);
  drafts.delete(id);
  if (viewingDelivery?.room_id === id) {
    viewingDelivery = undefined;
    $('delivery-content').replaceChildren();
    $('delivery-dialog').close();
  }
}

function applyRooms(data, initial = false) {
  if (!active()) return;
  const focused = document.activeElement;
  const focusInRoom = $('main').contains(focused) || $('details').contains(focused)
    || $('delivery-dialog').contains(focused) || focused?.dataset.room;
  const memberships = new Map(data.rooms.map(({ id, joined }) => [id, joined]));
  const previousRooms = workspace?.rooms || [];
  const changed = previousRooms.length !== data.rooms.length
    || previousRooms.some(({ id, joined }) => !memberships.has(id) || memberships.get(id) !== joined);
  for (const { id, joined } of data.rooms) {
    if (joined === undefined) continue;
    if (joinedEpochs.has(id) && joinedEpochs.get(id) !== joined) {
      roomAlerts.delete(id);
      clearRoomActivity(id);
    }
    joinedEpochs.set(id, joined);
  }
  pruneRetainedHistory(({ room_id }) => !memberships.has(room_id));
  workspace = data;
  if (changed && alertsEnabled()) renderAlertRooms();
  verifiedAt = Date.now();
  const lostSelection = selected !== undefined && !currentRoom();
  if (lostSelection) {
    clearTaskView();
    $('sender-filter').replaceChildren(new Option('All senders', 'all'));
    clearPreview();
    clearGallery();
  }
  if (changed && $('file-choices').dataset.room && !memberships.has($('file-choices').dataset.room)) {
    clearFileChoice();
    declinedFile = undefined;
  }
  if (initial) {
    selected = data.rooms[0]?.id;
    unread.delete(selected);
  } else if (lostSelection) {
    if (viewingDelivery?.room_id === selected) {
      viewingDelivery = undefined;
      $('delivery-content').replaceChildren();
      $('delivery-dialog').close();
    }
    selected = undefined;
    lostRoomRevision++;
    messageLimit = pageSize;
    sharedFileLimit = filesPerPage;
    openSearch(false, false);
  }
  toggleDetails(detailsOpen && !(lostSelection && compact.matches));
  renderRoom();
  if (lostSelection && focusInRoom) {
    $(roomsOpen && phone.matches ? 'room-query' : 'room-title').focus();
  }
  checkProjectControls();
  renderDoctor();
  if (!initial && mode === 'live' && changed) void updateHistory();
}

function openRoomGuide() {
  clearProjectInvite();
  $('rooms-dialog').showModal();
}

function clearProjectInvite() {
  roomDialogRevision++;
  projectReview = undefined;
  $('project-preview').hidden = true;
  $('project-invite-form').hidden = !native;
  $('open-create-project').hidden = !native;
  $('room-guide').hidden = false;
  $('room-refresh-actions').hidden = false;
  $('project-invite-form').reset();
  $('join-project-form').reset();
  for (const id of ['close-room-guide', 'project-invite-file', 'review-project', 'project-alias', 'back-project', 'join-project']) $(id).disabled = false;
  $('review-project').textContent = 'Review invitation';
  $('join-project').textContent = 'Confirm and join';
  for (const id of ['project-id', 'project-epoch', 'project-participants', 'project-hosting', 'project-members', 'room-guide-error']) $(id).replaceChildren();
}

async function reviewProject(event) {
  event.preventDefault();
  if (!nativeRequest || !$('rooms-dialog').open || $('review-project').disabled) return;
  const revision = roomDialogRevision;
  const signal = apiAbort.signal;
  const current = () => !signal.aborted && $('rooms-dialog').open && roomDialogRevision === revision;
  const file = $('project-invite-file').files[0];
  $('room-guide-error').textContent = '';
  if (!file || file.size > maxInviteBytes) {
    $('room-guide-error').textContent = 'Choose a signed project invitation file no larger than 64 KB.';
    return;
  }
  $('project-invite-file').disabled = $('review-project').disabled = true;
  $('review-project').textContent = 'Verifying invitation…';
  try {
    let invite;
    try {
      const bytes = await file.arrayBuffer();
      checkSession(signal);
      invite = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw new Error('The project invitation must contain valid JSON.');
    }
    if (!current()) return;
    const project = await api('previewProject', { invite });
    if (!current()) return;
    projectReview = { invite, id: project.id };
    $('project-id').textContent = project.id;
    $('project-epoch').textContent = project.epoch;
    $('project-participants').textContent = project.allowHumans ? 'Humans and agents' : 'Agents only';
    $('project-hosting').textContent = project.allowCoHosted ? 'Allowed' : 'Blocked';
    for (const person of project.members) {
      const row = element('li', 'member');
      const label = element('div', 'member-label');
      const certification = element('div', 'member-certification');
      certification.append(kindBadge(person));
      if (person.id === workspace.self) certification.append(element('span', 'identity-note', 'You'));
      if (person.coHosted) certification.append(element('span', 'identity-note', 'Co-hosted'));
      if (person.admin) certification.append(element('span', 'member-role', 'Admin'));
      label.append(element('strong', '', person.name), certification, element('code', 'identity-id', person.id));
      row.append(avatar(person.name, person.id), label);
      $('project-members').append(row);
    }
    $('project-alias').value = project.alias ?? workspace.rooms.find(({ id }) => id === project.id)?.alias ?? '';
    $('project-invite-form').hidden = $('open-create-project').hidden = $('room-guide').hidden = $('room-refresh-actions').hidden = true;
    $('project-preview').hidden = false;
    $('project-preview-title').focus();
  } catch (error) {
    if (current()) $('room-guide-error').textContent = error.message;
  } finally {
    if (current()) {
      $('project-invite-file').disabled = $('review-project').disabled = false;
      $('review-project').textContent = 'Review invitation';
    }
  }
}

async function joinProject(event) {
  event.preventDefault();
  if (!nativeRequest || !$('rooms-dialog').open || !projectReview || $('join-project').disabled) return;
  const signal = apiAbort.signal;
  const { invite, id } = projectReview;
  const alias = $('project-alias').value;
  const controls = ['close-room-guide', 'project-alias', 'back-project', 'join-project'];
  for (const control of controls) $(control).disabled = true;
  $('join-project').textContent = 'Joining project…';
  $('room-guide-error').textContent = '';
  try {
    const data = await api('acceptProject', { invite, alias });
    signal.throwIfAborted();
    applyRooms(data);
    if (!data.rooms.some((room) => room.id === id)) throw new Error('This project is currently unavailable. Ask a room administrator for a current invitation.');
    $('rooms-dialog').close();
    $('room-query').value = '';
    selectRoom(id);
    if (!phone.matches) $('thread').focus();
    toast(`Joined #${alias}`);
    schedulePoll(0);
  } catch (error) {
    if (!signal.aborted) $('room-guide-error').textContent = error.message;
  } finally {
    if (!signal.aborted) {
      for (const control of controls) $(control).disabled = false;
      $('join-project').textContent = 'Confirm and join';
    }
  }
}

const organizationRoom = () => workspace?.rooms.find(({ alias }) => alias === 'main');

function projectIdentities(members, allowCoHosted) {
  const identities = new Map();
  for (const member of members) {
    if (member.coHosted && !allowCoHosted) continue;
    if (!identities.has(member.agent)) {
      identities.set(member.agent, { agent: member.agent, name: member.name, instances: [] });
    }
    identities.get(member.agent).instances.push(member);
  }
  return identities;
}

function projectLabel(person) {
  return `${person.name} · ${person.agent.slice(-8)}`;
}

function projectTargetRow(person, detail) {
  const row = element('li', 'member');
  const label = element('div', 'member-label');
  label.append(element('strong', '', person.name), element('span', 'project-member-note', detail),
    element('code', 'identity-id', person.id ?? person.agent));
  row.append(avatar(person.name, person.id ?? person.agent), label);
  return row;
}

function projectInstances(person) {
  const row = projectTargetRow(person, person.admin ? 'Admin identity' : 'Member identity');
  const list = element('ul', 'project-instance-list');
  for (const instance of person.instances) {
    const line = element('li', '', instance.coHosted ? 'Co-hosted instance' : 'Independent instance');
    line.append(element('code', 'identity-id', instance.id));
    list.append(line);
  }
  if (list.children.length) row.lastElementChild.append(list);
  else row.lastElementChild.append(element('p', '', 'No currently eligible instances'));
  return row;
}

function clearProjectControls() {
  projectControls = undefined;
  $('create-project-form').reset();
  $('project-member-query').value = '';
  $('create-project-form').hidden = $('project-membership-controls').hidden = $('project-action-confirmation').hidden = true;
  for (const id of ['create-project-agents', 'managed-project-name', 'project-member-actions', 'project-add-agent',
    'project-invite-instance', 'project-action-title', 'project-action-summary', 'project-action-targets', 'project-controls-error',
    'project-controls-status', 'project-member-results']) {
    $(id).replaceChildren();
  }
  for (const id of ['close-project-controls', 'back-project-action', 'confirm-project-action', 'review-project-creation']) $(id).disabled = false;
  $('confirm-project-action').classList.remove('danger');
}

function projectSnapshot(room) {
  const main = organizationRoom();
  const members = (item) => item?.members.map(({ id, agent, name, kind, coHosted, admin }) =>
    JSON.stringify([id, agent, name, kind, coHosted, admin])).sort();
  return JSON.stringify([main?.id, main?.allowCoHosted, members(main), room?.head, members(room)]);
}

function checkProjectControls() {
  const state = projectControls;
  if (!state || state.stale || state.pending) return;
  const room = currentRoom();
  if ((!state.room || room?.id === state.room.id) && state.snapshot === projectSnapshot(state.room ? room : undefined)) return;
  invalidateProjectControls(state, 'The verified room or directory changed. Close these controls and open them again to review the current details.');
}

function invalidateProjectControls(state, reason) {
  state.stale = true;
  $('create-project-form').hidden = $('project-membership-controls').hidden = $('project-action-confirmation').hidden = true;
  $('project-controls-status').textContent = '';
  $('project-controls-error').textContent = reason;
  $('close-project-controls').focus();
}

function renderCreationChoices() {
  const state = projectControls;
  if (!state || state.room || state.pending || state.stale) return;
  const chosen = new Set([...$('create-project-agents').querySelectorAll('input:checked')].map(({ value }) => value));
  const identities = projectIdentities(state.main.members, $('create-project-cohosted').checked);
  state.choices = identities;
  const choices = $('create-project-agents');
  choices.replaceChildren();
  for (const person of identities.values()) {
    if (person.agent === state.own.agent) continue;
    const control = element('input');
    control.type = 'checkbox';
    control.value = person.agent;
    control.checked = chosen.has(person.agent);
    const label = element('label', 'project-check');
    label.append(control, element('span', '', projectLabel(person)));
    choices.append(label);
  }
  if (!choices.children.length) choices.append(element('p', '', 'No other identities are eligible under this policy.'));
  $('review-project-creation').disabled = !choices.querySelector('input');
  $('project-controls-error').textContent = '';
}

function projectOptions(id, people, label, emptyText) {
  const select = $(id);
  const hint = element('option', '', people.length ? 'Choose one' : emptyText);
  hint.value = '';
  hint.disabled = true;
  hint.selected = true;
  select.replaceChildren(hint);
  for (const person of people) {
    const option = element('option', '', label(person));
    option.value = person.id ?? person.agent;
    select.append(option);
  }
  select.disabled = !people.length;
}

function renderProjectManagement(state) {
  const { room, main, own } = state;
  const eligible = projectIdentities(room.members, room.allowCoHosted);
  const candidates = projectIdentities(main.members, room.allowCoHosted);
  const roster = room.roster.map((person) => ({ ...person, instances: eligible.get(person.agent)?.instances ?? [] }));
  const membership = new Map(roster.map((person) => [person.agent, person]));
  const atMinimum = roster.length <= 2;
  const memberList = $('project-member-actions');
  memberList.replaceChildren();
  $('managed-project-name').textContent = `#${room.alias} · Membership epoch ${room.epoch}`;
  $('project-member-minimum').hidden = !own.admin || !atMinimum;
  for (const person of roster) {
    const self = person.agent === own.agent;
    const role = person.admin ? 'Admin' : 'Member';
    const count = person.instances.length;
    const detail = `${role}${self ? ' · Your identity' : ''} · ${count} eligible ${count === 1 ? 'instance' : 'instances'}`;
    const row = projectTargetRow(person, detail);
    row.dataset.search = [person.name, person.agent, ...person.instances.map(({ id }) => id)].join(' ').toLowerCase();
    if (own.admin && !self) {
      const actions = element('div', 'project-member-buttons');
      for (const [action, label] of [person.admin ? ['demote', 'Demote'] : ['promote', 'Promote'], ['remove', 'Remove']]) {
        const control = button(label, null, () => reviewMembershipAction(action, person), 'subtle-button');
        control.disabled = (action === 'promote' && !count) || (action === 'remove' && atMinimum);
        control.setAttribute('aria-label', `${label} ${person.name}`);
        control.dataset.action = action;
        control.dataset.agent = person.agent;
        actions.append(control);
      }
      row.append(actions);
    }
    memberList.append(row);
  }
  filterProjectMembers();
  state.candidates = new Map([...candidates].filter(([agent]) => !membership.has(agent)));
  $('project-add-form').hidden = !own.admin;
  projectOptions('project-add-agent', [...state.candidates.values()], projectLabel, 'No eligible identities to add');
  $('add-project-agent').disabled = !state.candidates.size;
  const invitees = room.members.filter((person) => person.id !== own.id && (own.admin || person.agent === own.agent));
  state.invitees = new Map(invitees.map((person) => [person.id, person]));
  projectOptions('project-invite-instance', invitees, (person) =>
    `${person.name} · ${person.id.slice(-8)}${person.coHosted ? ' · Co-hosted' : ''}`, 'No eligible instances to invite');
  $('export-project-invite').disabled = !invitees.length;
}

function filterProjectMembers() {
  filterMemberRows($('project-member-actions'), $('project-member-query').value, $('project-member-results'));
}

function openProjectControls(room) {
  const main = organizationRoom();
  const own = (room ?? main)?.members.find(({ id }) => id === workspace.self);
  if (!nativeRequest || !main || !own || (room && room !== currentRoom())) return;
  const launchFocus = room ? 'manage-project' : 'room-create';
  $('rooms-dialog').close();
  clearProjectControls();
  projectControls = { room, main, own, launchFocus, snapshot: projectSnapshot(room) };
  $('project-controls-title').textContent = room ? 'Manage project' : 'Create project';
  if (room) renderProjectManagement(projectControls);
  else {
    $('create-hosting-choice').hidden = !main.allowCoHosted;
    $('create-project-cohosted').required = own.coHosted;
    $('create-hosting-hint').hidden = !own.coHosted;
    renderCreationChoices();
  }
  $('create-project-form').hidden = Boolean(room);
  $('project-membership-controls').hidden = !room;
  $('project-manage-dialog').showModal();
  $(room ? 'project-controls-title' : 'create-project-alias').focus();
}

function confirmProjectOperation(operation, input, title, summary, confirm, targets, danger = false) {
  const state = projectControls;
  if (!state || state.pending || state.stale) return;
  state.confirmation = { operation, input, confirm, focus: document.activeElement };
  $('project-controls-error').textContent = '';
  $('project-controls-status').textContent = '';
  $('create-project-form').hidden = $('project-membership-controls').hidden = true;
  $('project-action-title').textContent = title;
  $('project-action-summary').textContent = summary;
  $('project-action-targets').replaceChildren(...targets);
  $('confirm-project-action').textContent = confirm;
  $('confirm-project-action').classList.toggle('danger', danger);
  $('project-action-confirmation').hidden = false;
  $('project-action-title').focus();
}

function reviewProjectCreation(event) {
  event.preventDefault();
  const state = projectControls;
  if (!state || state.room || !$('create-project-humans').checked) return;
  const alias = $('create-project-alias').value;
  const allowCoHosted = $('create-project-cohosted').checked;
  const agents = [...$('create-project-agents').querySelectorAll('input:checked')].map(({ value }) => value);
  if (!agents.length) {
    $('project-controls-error').textContent = 'Choose at least one other identity.';
    $('create-project-agents').querySelector('input')?.focus();
    return;
  }
  if (!state.choices.has(state.own.agent)) return;
  const roster = [{ ...state.choices.get(state.own.agent), admin: true },
    ...agents.map((agent) => state.choices.get(agent))];
  const hosting = allowCoHosted ? 'Co-hosted instances are allowed.' : 'Only independently hosted instances can join.';
  confirmProjectOperation('createProject', { alias, agents, allowCoHosted, allowHumans: true },
    `Create #${alias}`, `Humans and agents are allowed. ${hosting}`, 'Confirm and create', roster.map(projectInstances));
}

function reviewMembershipAction(action, person) {
  const state = projectControls;
  if (!state?.room || !state.own.admin || !person || person.agent === state.own.agent) return;
  const { id, alias, head } = state.room;
  const effect = {
    add: 'Every eligible instance of this identity will be able to join and receive new messages.',
    remove: 'Every instance of this identity will lose project access. Previously delivered messages may still be available to that identity.',
    promote: 'Every eligible instance of this identity will gain permission to manage membership and sign invitations.',
    demote: 'Every instance of this identity will lose administrator permissions and keep member access.',
  };
  const label = action[0].toUpperCase() + action.slice(1);
  confirmProjectOperation('changeProject', { id, head, action, agent: person.agent },
    `${label} ${person.name} in #${alias}`, effect[action], `Confirm and ${action}`, [projectInstances(person)], action === 'remove');
}

function reviewProjectExport(event) {
  event.preventDefault();
  const state = projectControls;
  const person = state?.invitees?.get($('project-invite-instance').value);
  if (!person) return;
  const { id, alias, head } = state.room;
  confirmProjectOperation('inviteProject', { id, head, instance: person.id },
    `Sign invitation for #${alias}`, 'This file can be used by the exact certified instance below. Share it with the intended recipient.',
    'Confirm and download', [projectTargetRow(person, `${kindLabel(person.kind)} · ${person.coHosted ? 'Co-hosted' : 'Independent'} instance`)]);
}

function backProjectAction() {
  const state = projectControls;
  if (!state?.confirmation || state.pending || state.stale) return;
  const { focus } = state.confirmation;
  state.confirmation = undefined;
  $('project-controls-error').textContent = '';
  $('project-action-confirmation').hidden = true;
  $('create-project-form').hidden = Boolean(state.room);
  $('project-membership-controls').hidden = !state.room;
  focus.focus();
}

async function submitProjectOperation(event) {
  event.preventDefault();
  checkProjectControls();
  const state = projectControls;
  if (!state?.confirmation || state.pending || state.stale || !nativeRequest) return;
  const signal = apiAbort.signal;
  const stillCurrent = () => !signal.aborted && projectControls === state && $('project-manage-dialog').open;
  const { operation, input, confirm } = state.confirmation;
  state.pending = true;
  const controls = ['close-project-controls', 'back-project-action', 'confirm-project-action'];
  for (const id of controls) $(id).disabled = true;
  $('confirm-project-action').textContent = 'Working…';
  $('project-controls-error').textContent = '';
  try {
    const result = await api(operation, input);
    if (!stillCurrent()) return;
    if (operation === 'inviteProject') {
      downloadBlob(new Blob([JSON.stringify(result, null, 2) + '\n'], { type: 'application/json' }), state.room.alias + '.invite');
      state.pending = false;
      $('close-project-controls').disabled = false;
      checkProjectControls();
      $('project-controls-status').textContent = 'Signed invitation downloaded';
      if (state.stale) return;
    } else {
      applyRooms(result);
      if (operation === 'createProject') {
        const created = result.rooms.find(({ alias }) => alias === input.alias);
        if (!created) throw new Error('The new project is currently unavailable. Refresh rooms to verify it again.');
        $('room-query').value = '';
        selectRoom(created.id);
        state.launchFocus = 'room-title';
        $('project-manage-dialog').close();
        toast(`Created #${input.alias}`);
      } else {
        state.room = currentRoom();
        state.main = organizationRoom();
        state.own = state.room?.members.find(({ id }) => id === workspace.self);
        if (!state.room || !state.own) throw new Error('This project is currently unavailable.');
        state.snapshot = projectSnapshot(state.room);
      }
      schedulePoll(0);
    }
    if (operation !== 'createProject') {
      const focus = operation === 'inviteProject' ? 'project-invite-instance' : 'project-controls-title';
      state.confirmation = undefined;
      renderProjectManagement(state);
      $('project-action-confirmation').hidden = true;
      $('project-membership-controls').hidden = false;
      if (operation === 'changeProject') $('project-controls-status').textContent = 'Project membership updated';
      $(focus).focus();
    }
  } catch (error) {
    if (!stillCurrent()) return;
    if (error.status === 412) {
      let refreshed = false;
      try {
        const data = await api('rooms');
        if (!stillCurrent()) return;
        applyRooms(data);
        refreshed = true;
      } catch {
        if (!stillCurrent()) return;
      }
      $('close-project-controls').disabled = false;
      invalidateProjectControls(state, refreshed
        ? 'Project membership changed. Close these controls and open them again to review the current details.'
        : 'Project membership changed. Close these controls and refresh rooms to review the current details.');
    } else $('project-controls-error').textContent = error.message;
  } finally {
    if (stillCurrent()) {
      state.pending = false;
      for (const id of controls) $(id).disabled = false;
      $('confirm-project-action').textContent = confirm;
      checkProjectControls();
    }
  }
}

async function refreshRooms() {
  const signal = apiAbort.signal;
  const openRevision = $('rooms-dialog').open ? roomDialogRevision : undefined;
  const stillManaging = () => $('rooms-dialog').open && openRevision === roomDialogRevision && !projectReview;
  $('refresh-rooms').disabled = true;
  $('room-guide-error').textContent = '';
  try {
    if (mode === 'live') {
      const data = await api('rooms');
      signal.throwIfAborted();
      applyRooms(data);
    }
    if (signal.aborted || !active()) return;
    if (stillManaging()) $('rooms-dialog').close();
    toast(mode === 'demo' ? 'Sample rooms are ready' : 'Room list refreshed');
    if (mode === 'live') schedulePoll(0);
  } catch (error) {
    if (!signal.aborted && active()) {
      if (stillManaging()) $('room-guide-error').textContent = error.message;
      else toast(error.message);
    }
  } finally {
    if (!signal.aborted) $('refresh-rooms').disabled = false;
  }
}

function schedulePoll(delay = 10000) {
  clearTimeout(pollTimer);
  if (mode === 'live' && (!document.hidden || alertsEnabled())) pollTimer = setTimeout(poll, delay);
}

const unavailableKey = (ids = []) => JSON.stringify(ids);

function clearFileChoice() {
  $('file-blocked').hidden = true;
  $('decline-one').hidden = true;
  $('file-problem').textContent = '';
  $('decline-files').onclick = $('decline-one').onclick = null;
  $('file-choices').onchange = null;
  $('file-choices').replaceChildren();
  delete $('file-choices').dataset.token;
  delete $('file-choices').dataset.room;
}

function offerFiles({ token, names, room, seq, review }) {
  const list = $('file-choices');
  const alias = workspace.rooms.find(item => item.id === room)?.alias || 'a room';
  $('file-blocked').hidden = false;
  for (const control of $('file-blocked').querySelectorAll('input, button')) control.disabled = false;
  $('file-problem').textContent = (review ? 'Choose files from ' : 'Could not verify files in ') + alias +
    ' at sequence ' + seq + '. Unselected files will be permanently skipped on this device.';
  if (list.dataset.token === token) {
    list.onchange();
    return;
  }
  list.dataset.token = token;
  list.dataset.room = room;
  const choices = names.map((name, index) => {
    const label = element('label');
    const box = element('input');
    box.type = 'checkbox';
    box.checked = true;
    label.append(box, element('bdi', '', validFilename(name) ? name : 'Unsafe filename ' + (index + 1)));
    return label;
  });
  list.replaceChildren(...choices);
  const submit = choice => {
    checkIdle();
    if (mode !== 'live' || list.dataset.token !== token) return;
    declinedFile = { decline: choice, fileRoom: room };
    $('file-blocked').hidden = true;
    schedulePoll(0);
  };
  const updateSelection = () => {
    $('decline-one').disabled = !choices.some(label => label.firstChild.checked);
  };
  list.onchange = updateSelection;
  updateSelection();
  $('decline-one').hidden = false;
  $('decline-one').onclick = () => submit(token + ':' + choices.map(label => label.firstChild.checked ? '0' : '1').join(''));
  $('decline-files').onclick = () => {
    for (const label of choices) label.firstChild.checked = false;
    submit(token + ':' + '1'.repeat(names.length));
  };
}

async function poll() {
  if (mode !== 'live' || (document.hidden && !alertsEnabled()) || polling) return;
  checkIdle();
  if (mode !== 'live') return;
  const signal = apiAbort.signal;
  polling = true;
  let delay = 10000;
  const choice = declinedFile;
  try {
    const review = $('review-files').checked;
    const { record, ack: next, joined, blockedFile, unavailableProjects = [] } =
      await api('inbox', { ...(ack && { ack }), ...(ack && pendingReceived?.unread && { unread: true }), ...(choice || (review && { decline: 'review' })) });
    if (signal.aborted || mode !== 'live') return;
    if (ack && ack !== next && pendingReceived) {
      if (retainingHistory()) {
        pendingReceived.at = Date.now();
        pendingReceived.retained = true;
        if (pendingReceived.room_id === selected) {
          const pin = $('thread').querySelector('[data-pin="' + CSS.escape(reference(pendingReceived)) + '"]');
          if (pin) pin.disabled = false;
        }
        scheduleHistoryExpiry();
      }
      // A tab can regain focus before the acknowledgment saves its unread entry.
      const recheck = focusedThread && pendingReceived.unread && displayedThread.includes(pendingReceived);
      pendingReceived = undefined;
      if (recheck) markVisibleRoom();
    }
    if (declinedFile === choice) declinedFile = undefined;
    const pendingRoom = $('file-choices').dataset.room;
    if (blockedFile) {
      ack = undefined;
      inboxCheck = 'files';
      if (!declinedFile && (!review || !pendingRoom || blockedFile.room === pendingRoom)) offerFiles(blockedFile);
      return;
    }
    if (!declinedFile && pendingRoom && (choice || !review || record?.room_id === pendingRoom)) clearFileChoice();
    const matches = (room) => room.id === record.room_id && (joined === undefined || room.joined === joined);
    const knownRoom = record && workspace.rooms.find(matches);
    const partial = unavailableProjects.length > 0;
    const missingSender = knownRoom && record.record_type === 'message'
      && !knownRoom.members.some(({ id }) => id === record.sender_instance);
    if (unavailableKey(workspace.unavailableProjects) !== unavailableKey(unavailableProjects)
      || (record && !knownRoom) || missingSender) {
      const data = await api('rooms');
      signal.throwIfAborted();
      applyRooms(data);
      if (mode !== 'live') return;
    }
    if (record) {
      const room = workspace.rooms.find(matches);
      if (!room) throw new Error('Room unavailable');
      const entry = { ...record, joined: room.joined, at: Date.now() };
      const key = messageKey(entry);
      if (!messagesSeen.has(key)) {
        if (!entries.some((existing) => messageKey(existing) === key)) {
          remember(entry);
          if (entry.record_type === 'message') pendingReceived = entry;
          const arrival = entry.record_type === 'message' && !reactionOf(entry);
          const selectedRoom = selected === record.room_id;
          if (selectedRoom) renderThread(false, false, { arrival });
          const inView = selectedRoom && threadVisible() && (!focusedThread || displayedThread.includes(entry));
          if (arrival && !inView) {
            entry.unread = true;
            if (entry.mentioned_me) entry.mentionUnread = true;
            notifyArrival(entry);
          }
          if (selectedRoom) renderDetails();
          renderRooms();
        }
        messagesSeen.add(key);
        if (messagesSeen.size > 2048) messagesSeen.delete(messagesSeen.values().next().value);
      }
    }
    ack = next;
    if (next) delay = 180;
    if (!next && !record && !partial) checkRecentDelivery();
    pollFailures = 0;
    inboxCheck = partial ? 'projects' : 'ready';
    connection(partial ? 'Relay connected · project rooms unavailable'
      : native ? 'Relay connected' : 'Local Darkband connected', partial ? 'offline' : 'online');
  } catch (error) {
    if (!signal.aborted && mode === 'live') {
      if (choice && declinedFile === choice && error.status === 400) {
        declinedFile = undefined;
        clearFileChoice();
      } else if (choice && declinedFile === choice) {
        // A busy or disconnected inbox must retry this exact envelope and selection.
        $('file-problem').textContent = 'Retrying your file selection…';
        for (const control of $('file-blocked').querySelectorAll('input, button')) control.disabled = true;
        $('file-blocked').hidden = false;
      }
      inboxCheck = error.status === 409 ? 'busy' : 'reconnecting';
      connection(error.status === 409 ? 'Inbox busy · retrying' : 'Inbox reconnecting', 'offline');
      delay = Math.min(60000, 10000 * ++pollFailures);
    }
  } finally {
    if (!signal.aborted) {
      polling = false;
      renderDoctor();
      schedulePoll(declinedFile && !pollFailures ? 0 : delay);
    }
  }
}

function demoWorkspace() {
  const people = {
    mira: { name: 'Mira Chen', handle: 'mira-chen', id: 'demo-mi_3a72d6c2224', kind: 'human', admin: true, tone: 0 },
    jules: { name: 'Jules Park', handle: 'jules-park', id: 'demo-ju_a016c590e85', kind: 'human', admin: false, tone: 1 },
    relay: { name: 'Relay Watch', handle: 'relay-watch', id: 'demo-rw_766b6d8e751', kind: 'agent', admin: false, tone: 2 },
    ines: { name: 'Inés Vale', handle: 'ines-vale', id: 'demo-iv_88e733b1512', kind: 'human', admin: false, tone: 3 },
    drew: { name: 'Drew Okafor', handle: 'drew-okafor', id: 'demo-do_6b15a0d2f53', kind: 'human', admin: false, tone: 4 },
  };
  const room = (id, alias, description, members) => ({
    id, alias, description, members, epoch: 3, retention: 'ephemeral', cutoff: 0, allowHumans: true,
  });
  const rooms = [
    room('r_UHjLNJ1J-HaH7Rw_0TSVGQ', 'nightshift', 'Field desk', [people.mira, people.jules, people.relay, people.ines]),
    room('r_K2y8EjT3wmsP3XTlQm0xQ1', 'signal-lab', 'Receiver tuning', [people.mira, people.ines, people.drew]),
    room('r_nAz8Y8QGfyFEfY3oSZOH7Q', 'field-notes', 'Observations & logs', [people.mira, people.jules, people.ines]),
    room('r_bi8q7ybHnpxALIEo6E4TcQ', 'relay-ops', 'Network maintenance', [people.mira, people.relay, people.drew]),
    room('r_OM2A3t7flkFCDgCuZUtbgQ', 'off-air', 'The quiet room', [people.mira, people.jules, people.ines, people.drew]),
  ];
  function message(index, author, minute, body, attachments, type = 'text/plain', mentions) {
    const at = Date.now() - (24 - minute) * 60000;
    const record = { record_type: 'message', room_id: rooms[index].id, sender_instance: author.id, msg_id: 'demo-' + (++serial),
      type, body, attachments, at };
    if (mentions) Object.assign(record, { mentions, mentioned_me: true, mentionUnread: index !== 0 });
    remember(record);
  }
  const log = [
    '# North ridge handoff',
    '',
    '21:08 — North ridge receiver online. Ambient noise below forecast.',
    '21:12 — First complete pass logged across the blue window.',
    '21:14 — Switched from bench antenna to the ridge feed.',
    '',
    'Next window: 21:40 UTC. Leave gain at 12 dB for this pass.',
    'If the pattern drifts, keep the raw capture for the morning crew.',
  ].join('\n');
  const logBytes = textEncoder.encode(log);
  const data = btoa(String.fromCharCode(...logBytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
  const attachment = { name: 'north-ridge-handoff.md', data };
  message(0, people.ines, 8, 'North ridge is listening. The rain cleared just in time, and the noise floor is the lowest we’ve seen all week.');
  message(0, people.jules, 12, 'I’ve pulled the first pass into the handoff. Quiet on the east channel, one clean signal on the ridge.', [attachment]);
  message(0, people.relay, 16, {
    pass: 'NR-047',
    signal_db: -72.4,
    next_window: '21:40 UTC',
    checks: 'clear',
  }, undefined, 'application/json');
  message(0, people.mira, 18, 'Let’s keep the receiver on the ridge for one more pass. If it holds, I’ll send the raw capture to the morning crew.');
  message(0, people.ines, 21, 'On it. I’ll be on the desk through the next window.');
  message(1, people.drew, 12, 'I left the receiver at 12 dB after the bench run. The reference trace is in the handoff.');
  message(1, people.ines, 18, '@mira-chen The quieter feed looks good. I’ll compare it against last night’s trace before we change anything.', undefined, 'text/plain', ['mira-chen']);
  message(2, people.jules, 5, 'Sight line from the lower turnout is clear. The temporary mast should be easy to pick out after sunset.');
  message(3, people.relay, 9, { relay: 'ridge-west', maintenance: 'complete', queued: 0 }, undefined, 'application/json');
  message(4, people.jules, 1, 'There’s another flask in the field kit if the night runs long.');
  unread.set(rooms[1].id, 2);
  unread.set(rooms[3].id, 1);
  return { self: people.mira.id, hosted: false, rooms };
}

function startApp(data) {
  $('gate').hidden = true;
  $('access-details').hidden = true;
  $('app').hidden = false;
  $('workspace-name').textContent = mode === 'demo' ? 'North Ridge Station' : native ? 'Hosted inbox' : 'Local inbox';
  $('lock-settings').hidden = mode !== 'live';
  $('history-settings').hidden = mode !== 'live';
  $('settings-approvals').hidden = mode !== 'live';
  $('settings-profile-details').hidden = mode !== 'live';
  $('inbox-doctor').hidden = mode !== 'live';
  $('review-files-setting').hidden = mode !== 'live';
  $('notification-setting').hidden = mode !== 'live' || !window.Notification;
  $('settings-demo-note').hidden = mode !== 'demo';
  $('composer-privacy').textContent = mode === 'demo' ? 'Demo · Stays in this tab' : native ? 'Sealed in your browser' : 'Sealed by your local Darkband CLI';
  $('room-guide').textContent = native ? 'Create a project or use a signed invitation to join one.'
    : mode === 'demo' ? 'These sample rooms are available offline. In a live workspace, create or accept a room with the Darkband CLI, then refresh this list.'
    : 'This inbox receives messages across your pinned rooms. Set local history retention in User settings. Use darkband room create or darkband room accept with the same state directory, then refresh to verify the current rooms and members.';
  connection(mode === 'demo' ? 'Offline demo' : native ? 'Relay connected' : 'Local Darkband connected', mode === 'demo' ? 'demo' : 'online');
  applyRooms(data, true);
  activity();
}

function setIdleMinutes(minutes) {
  idleMinutes = [1, 5, 10, 15, 30].includes(minutes) ? minutes : 10;
  $('idle-minutes').value = String(idleMinutes);
}

$('open-help').addEventListener('click', () => $('help-dialog').showModal());
$('open-settings').addEventListener('click', () => openSettings(true));
$('close-settings').addEventListener('click', () => openSettings(false));
$('open-approvals').addEventListener('click', () => {
  if (mode === 'live' && settingsOpen) $('approvals-guide').showModal();
});
$('idle-minutes').addEventListener('change', async ({ target }) => {
  if (mode !== 'live') return;
  const signal = apiAbort.signal;
  target.disabled = true;
  $('idle-status').textContent = 'Saving…';
  try {
    const { minutes } = await api('idle', { minutes: Number(target.value) });
    if (signal.aborted) return;
    setIdleMinutes(minutes);
    checkIdle();
    if (!signal.aborted) $('idle-status').textContent = 'Lock timer saved.';
  } catch {
    if (!signal.aborted) {
      target.value = String(idleMinutes);
      $('idle-status').textContent = 'Could not save the lock timer. Try again.';
    }
  } finally {
    if (!signal.aborted) target.disabled = false;
  }
});

function showAccess(data) {
  workspace = data;
  const self = currentMember();
  $('gate-title').textContent = 'Open live inbox';
  $('gate-message').textContent = 'Confirm the identity this browser will use.';
  $('access-instance').textContent = self.id;
  $('access-relay').textContent = data.relay;
  if (native) {
    $('access-scope').textContent = 'Read, acknowledge and send messages in verified rooms. Create projects or join with a signed invitation. Project admins can manage membership and sign invitations. Members can sign invitations for their own eligible instances.';
  }
  $('access-scope').textContent += ' This profile can save encrypted chat and files locally. Review or disable history in User settings.';
  // Start the saved idle window after verification without extending the session deadline.
  lastActivity = Date.now();
  lastActivityMonotonic = performance.now();
  setIdleMinutes(data.idleMinutes);
  checkIdle();
  if (mode !== 'confirming') return;
  $('access-session').textContent = `Up to 1 hour from ${native ? 'passkey unlock' : 'opening this link'}. Locks after ${idleLabel()} of inactivity.`;
  const identity = element('div', 'access-person');
  const label = element('div', 'access-label');
  label.append(icon('shield'), element('span', '', 'Verified identity'));
  const name = element('div', 'access-name');
  name.append(element('strong', '', self.name), kindBadge(self));
  if (self.coHosted) name.append(element('span', 'identity-note', 'Co-hosted'));
  identity.append(label, name);
  $('access-identity').replaceChildren(avatar(self.name, self.id), identity);
  $('access-details').hidden = false;
  $('confirm-access').focus();
}

async function confirmAccess() {
  if (mode !== 'confirming' || !workspace) return;
  const signal = apiAbort.signal;
  $('confirm-access').disabled = true;
  try {
    if (native) checkIdle();
    else await api('confirm');
    if (signal.aborted || mode !== 'confirming') return;
    mode = 'live';
    startApp(workspace);
    $('thread').focus();
    void updateHistory();
    schedulePoll(0);
  } catch (error) {
    if (!signal.aborted && mode === 'confirming') $('gate-message').textContent = error.message;
  } finally {
    if (!signal.aborted) $('confirm-access').disabled = false;
  }
}

async function start() {
  if (native) {
    if (location.hash || location.search) history.replaceState(null, '', location.pathname);
    const signal = apiAbort.signal;
    try {
      const { setupNativeGate } = await import('./native/index.ts');
      if (signal.aborted) return;
      nativeGate = setupNativeGate({
        begin(controller) {
          apiAbort = controller;
          mode = 'pending';
          busy = polling = false;
          pollFailures = 0;
          roomsOpen = searchOpen = detailsOpen = false;
          messageLimit = pageSize;
          sharedFileLimit = filesPerPage;
          for (const id of ['confirm-access', 'refresh-rooms', 'refresh-delivery']) $(id).disabled = false;
          lastActivity = lastWallTime = Date.now();
          lastActivityMonotonic = performance.now();
          sessionDeadline = lastActivity + sessionMs;
          sessionMonotonicDeadline = lastActivityMonotonic + sessionMs;
          checkIdle();
        },
        check: checkSession,
        review(data, request) {
          checkIdle();
          if (mode !== 'pending') return;
          nativeRequest = request;
          mode = 'confirming';
          showAccess(data);
        },
        lock,
      });
    } catch {
      if (!signal.aborted) $('gate-message').textContent = 'The browser inbox could not start. Reload this page to try again.';
    }
    return;
  }
  let fragment = location.hash.slice(1);
  if (fragment !== 'demo') history.replaceState(null, '', location.pathname);
  if (fragment === 'demo') {
    mode = 'demo';
    startApp(demoWorkspace());
    return;
  }
  if (!/^[A-Za-z0-9_-]{43}$/.test(fragment)) {
    lock('Open the private link printed by darkband web in your terminal.', false);
    return;
  }
  try {
    const pending = request('open', {}, fragment);
    fragment = '';
    ({ token, expiresAt: sessionDeadline } = await pending);
    mode = 'confirming';
    lastActivity = Date.now();
    showAccess(await api('rooms'));
  } catch (error) {
    if (mode !== 'locked') lock(error.status === 409
      ? 'Another inbox is running for this state directory. Close it and reopen the private link from your terminal.'
      : 'The inbox identity could not be verified. Run darkband web and open the new private link.');
  }
}

$('confirm-access').addEventListener('click', confirmAccess);
$('confirm-lock').addEventListener('click', () => lock());
$('room-query').addEventListener('input', renderRooms);
$('message-query').addEventListener('input', resetSearchResults);
$('message-query').addEventListener('keydown', (event) => {
  if (event.key !== 'Enter' || event.isComposing || event.altKey || event.ctrlKey || event.metaKey || $('search-next').disabled) return;
  event.preventDefault();
  renderThread(false, true, { searchStep: event.shiftKey ? -1 : 1 });
});
$('search-previous').onclick = () => renderThread(false, true, { searchStep: -1 });
$('search-next').onclick = () => renderThread(false, true, { searchStep: 1 });
$('message-search-toggle').addEventListener('click', () => openSearch(!searchOpen));
$('close-search').addEventListener('click', () => openSearch(false));
// Safari may pan the document even when innerHeight already excludes the keyboard.
if (window.visualViewport) {
  const fitKeyboard = () => {
    const { height, offsetTop, pageTop, scale } = window.visualViewport;
    if (height <= 0) return; // Safari can report a negative height mid-rotation.
    const style = document.documentElement.style;
    const clipped = scale === 1 && (height < window.innerHeight - 1 || offsetTop > 0);
    style.setProperty('--inbox-height', clipped ? height + 'px' : '');
    style.setProperty('--inbox-top', clipped ? offsetTop + 'px' : '');
    $('app').style.top = clipped ? pageTop + 'px' : '';
    if (clipped && $('composer-area').contains(document.activeElement)) {
      document.activeElement.scrollIntoView({ block: 'nearest' });
    }
  };
  window.visualViewport.addEventListener('resize', fitKeyboard);
  window.visualViewport.addEventListener('scroll', fitKeyboard);
  window.addEventListener('scroll', fitKeyboard);
  fitKeyboard();
}
const messageViewport = $('thread');
let threadWidth, threadHeight;
messageViewport.addEventListener('scroll', () => {
  // WebKit can scroll to a layout anchor before delivering a resize.
  if (messageViewport.clientWidth === threadWidth && messageViewport.clientHeight === threadHeight) updateJumpToLatest();
});
new ResizeObserver(() => {
  threadWidth = messageViewport.clientWidth;
  threadHeight = messageViewport.clientHeight;
  if (searchOpen || !threadHeight) return;
  if (followingLatest) stayAtBottom();
  updateJumpToLatest();
}).observe(messageViewport);
$('jump-latest').onclick = () => {
  $('thread').focus({ preventScroll: true });
  stayAtBottom();
  updateJumpToLatest();
};
$('mentions-toggle').addEventListener('click', () => {
  $('mentions-dialog').showModal();
  renderRooms();
});
$('close-mentions').addEventListener('click', () => $('mentions-dialog').close());
$('mentions-dialog').addEventListener('close', () => {
  if (!$('mentions-dialog').open) $('mentions-content').replaceChildren();
});
$('show-rooms').addEventListener('click', () => {
  roomsOpen = true;
  detailsOpen = false;
  showLayout('close-rooms');
});
$('close-rooms').addEventListener('click', () => $('scrim').click());
$('details-toggle').addEventListener('click', () => toggleDetails(!detailsOpen, detailsOpen ? 'details-toggle' : 'close-details'));
$('member-stack').addEventListener('click', () => toggleDetails(true, 'close-details'));
$('close-details').addEventListener('click', () => toggleDetails(false, 'details-toggle'));
function wrapModalFocus(event) {
  const panel = event.currentTarget;
  if (panel.getAttribute('aria-modal') !== 'true' || event.key !== 'Tab') return;
  const controls = [...panel.querySelectorAll('button, input, select, a[href], summary')].filter(control =>
    !control.matches(':disabled, [tabindex="-1"]') &&
    control.getClientRects().length && !control.closest('details:not([open]) > :not(summary)'));
  const first = controls[0];
  const last = controls.at(-1);
  if (document.activeElement !== (event.shiftKey ? first : last)) return;
  event.preventDefault();
  (event.shiftKey ? last : first).focus();
}
$('details').addEventListener('keydown', wrapModalFocus);
$('sidebar').addEventListener('keydown', wrapModalFocus);
$('history-retention').addEventListener('change', (event) => {
  const retention = event.target.value;
  if (retention === 'off') {
    event.target.value = historyRetention;
    confirmHistoryChange(true);
  } else void updateHistory({ retention });
});
$('retry-history').addEventListener('click', () => void updateHistory());
$('clear-history').addEventListener('click', () => confirmHistoryChange());
$('cancel-clear-history').addEventListener('click', () => $('clear-history-dialog').close());
$('clear-history-dialog').addEventListener('cancel', (event) => {
  if (historyBusy) event.preventDefault();
});
$('confirm-clear-history').addEventListener('click', () => void updateHistory(historyConfirmation));
$('scrim').addEventListener('click', () => {
  const focus = settingsOpen ? 'settings-title' : roomsOpen ? 'show-rooms' : 'details-toggle';
  roomsOpen = false;
  detailsOpen = false;
  showLayout(focus);
});
compact.addEventListener('change', () => {
  if (compact.matches && detailsOpen) toggleDetails(false, $('details').contains(document.activeElement) ? 'details-toggle' : undefined);
  else showLayout();
});
function updateRoomActionsLayout() {
  closeRoomActions();
  const usePopover = phone.matches && typeof roomActions.showPopover === 'function';
  roomActions.toggleAttribute('popover', usePopover);
  const panel = roomActions.firstElementChild;
  if (usePopover) {
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-labelledby', 'room-actions-title');
  } else {
    panel.removeAttribute('role');
    panel.removeAttribute('aria-labelledby');
  }
  $('more-room-actions').hidden = !usePopover;
}
phone.addEventListener('change', () => {
  const focused = document.activeElement;
  const roomActionsWasOpen = roomActionsOpen();
  roomsOpen = false;
  closeMessageActions();
  for (const trigger of $('thread-content').querySelectorAll('.message-actions-toggle')) updateMessageActionTrigger(trigger);
  updateRoomActionsLayout();
  showLayout();
  if (focused === $('close-rooms')) $('room-query').focus({ preventScroll: true });
  if (roomActionsWasOpen) (focused === $('open-tasks') ? focused : $('open-gallery')).focus({ preventScroll: true });
});
updateRoomActionsLayout();
$('close-room-actions').addEventListener('click', closeRoomActions);
roomActions.addEventListener('click', (event) => { if (event.target === roomActions) closeRoomActions(); });
roomActions.addEventListener('focusout', (event) => {
  if (roomActionsOpen() && event.relatedTarget && !roomActions.contains(event.relatedTarget)) roomActions.hidePopover();
});
$('close-message-actions').addEventListener('click', closeMessageActions);
messageActionsDialog.addEventListener('cancel', (event) => {
  event.preventDefault();
  closeMessageActions();
});
messageActionsDialog.addEventListener('click', (event) => {
  if (clickedBackdrop(event) || event.target.closest('#message-actions-content button:enabled')) closeMessageActions();
});
$('room-create').addEventListener('click', openRoomGuide);
$('close-room-guide').addEventListener('click', () => $('rooms-dialog').close());
$('rooms-dialog').addEventListener('cancel', (event) => {
  if ($('join-project').disabled) event.preventDefault();
});
$('rooms-dialog').addEventListener('close', () => {
  if (!$('rooms-dialog').open) clearProjectInvite();
});
$('project-invite-form').addEventListener('submit', reviewProject);
$('join-project-form').addEventListener('submit', joinProject);
$('back-project').addEventListener('click', () => {
  clearProjectInvite();
  $('project-invite-file').focus();
});
$('open-create-project').addEventListener('click', () => openProjectControls());
$('close-project-controls').addEventListener('click', () => $('project-manage-dialog').close());
$('project-manage-dialog').addEventListener('cancel', (event) => {
  if (projectControls?.pending) event.preventDefault();
});
$('project-manage-dialog').addEventListener('close', () => {
  if ($('project-manage-dialog').open) return;
  const focus = $(projectControls?.launchFocus);
  clearProjectControls();
  if (active()) (focus?.getClientRects().length ? focus : $('room-title')).focus();
});
$('create-project-cohosted').addEventListener('change', renderCreationChoices);
$('project-member-query').addEventListener('input', filterProjectMembers);
$('create-project-form').addEventListener('submit', reviewProjectCreation);
$('project-add-form').addEventListener('submit', (event) => {
  event.preventDefault();
  reviewMembershipAction('add', projectControls?.candidates?.get($('project-add-agent').value));
});
$('project-export-form').addEventListener('submit', reviewProjectExport);
$('back-project-action').addEventListener('click', backProjectAction);
$('project-action-confirmation').addEventListener('submit', submitProjectOperation);
$('refresh-rooms').addEventListener('click', refreshRooms);
$('close-delivery').addEventListener('click', () => $('delivery-dialog').close());
$('delivery-dialog').addEventListener('close', () => {
  viewingDelivery = undefined;
  $('delivery-content').replaceChildren();
});
$('refresh-delivery').addEventListener('click', () => refreshDelivery(viewingDelivery));
$('attach').addEventListener('click', () => {
  if (!currentRoom()) return;
  $('composer-options').open = false;
  $('show-composer-options').focus();
  $('file-input').click();
});
$('file-input').addEventListener('change', addFiles);
$('dismiss-attachment-errors').addEventListener('click', () => {
  if (!currentRoom()) return;
  const draft = localDraft();
  draft.attachmentErrors.clear();
  renderAttachmentErrors();
  updateSendButton();
  $('message-input').focus();
});
$('ttl').addEventListener('change', () => {
  if (!currentRoom()) return;
  const draft = localDraft();
  draft.ttl = Number($('ttl').value);
  renderComposerOptions(draft);
});
$('format').addEventListener('click', () => {
  if (!currentRoom()) return;
  const draft = localDraft();
  draft.type = draft.type === 'text/plain' ? 'application/json' : 'text/plain';
  loadDraft();
  $('message-input').focus();
});
$('message-input').addEventListener('input', (event) => {
  if (!currentRoom()) return;
  localDraft().text = $('message-input').value;
  $('composer-error').textContent = '';
  updateSendButton();
  if (!event.isComposing) updateMentionSuggestions();
});
$('message-input').addEventListener('click', updateMentionSuggestions);
$('message-input').addEventListener('selectionchange', updateMentionSuggestions);
document.addEventListener('selectionchange', (event) => {
  if (event.target === document && document.activeElement === $('message-input')) updateMentionSuggestions();
});
$('message-input').addEventListener('compositionend', updateMentionSuggestions);
$('message-input').addEventListener('blur', () => closeMentionSuggestions());
$('message-input').addEventListener('keydown', (event) => {
  if (event.isComposing) return;
  const suggestions = $('mention-suggestions');
  if (!suggestions.hidden) {
    if (event.key === 'Escape') {
      event.preventDefault();
      closeMentionSuggestions(true);
      return;
    }
    if (!event.shiftKey && !event.ctrlKey && !event.metaKey && !event.altKey) {
      if (event.key === 'ArrowUp' || event.key === 'ArrowDown') {
        event.preventDefault();
        activateMentionOption(mentionIndex + (event.key === 'ArrowUp' ? -1 : 1));
        return;
      }
      if (event.key === 'Enter' || event.key === 'Tab') {
        event.preventDefault();
        insertMention(suggestions.children[mentionIndex].dataset.name);
        return;
      }
    }
  }
  if (event.key !== 'Enter' || event.shiftKey) return;
  event.preventDefault();
  if (!$('send').disabled) $('composer').requestSubmit();
});
$('composer').addEventListener('submit', submitMessage);
$('composer').addEventListener('keydown', (event) => {
  if (event.defaultPrevented || event.key !== 'Escape' || !$('composer-options').open) return;
  event.preventDefault();
  $('composer-options').open = false;
  $('show-composer-options').focus();
});
$('lock-app').addEventListener('click', () => {
  const message = mode === 'demo' ? 'Demo locked. Reload this page to reopen the demo.' : undefined;
  lock(message);
});
for (const event of ['pointerdown', 'keydown', 'input', 'wheel', 'touchmove']) document.addEventListener(event, activity, { passive: true });
document.addEventListener('keydown', (event) => {
  if (event.defaultPrevented || !active() || document.querySelector('dialog[open]')) return;
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
    event.preventDefault();
    if (phone.matches) {
      if (settingsOpen) openSettings(false);
      roomsOpen = true;
      detailsOpen = false;
      showLayout();
    }
    $('room-query').focus();
  }
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'f' && currentRoom() && !settingsOpen && !roomsOpen && !(compact.matches && detailsOpen)) {
    event.preventDefault();
    openSearch(true);
  }
  if (event.key === 'Escape') {
    if (roomActionsOpen()) return;
    if (roomsOpen || (!settingsOpen && compact.matches && detailsOpen)) $('scrim').click();
    else if (settingsOpen) openSettings(false);
    else if (searchOpen) openSearch(false);
    else if (focusedThread) $('exit-thread').click();
  }
});
function suspend() {
  if (native) {
    if (hostedSuspended) return;
    hostedSuspended = true;
  }
  if (nativeGate || mode !== 'locked') lock();
}

function resume() {
  checkIdle();
  if (!hostedSuspended) return;
  hostedSuspended = false;
  if (nativeGate) nativeGate.resume();
  else {
    apiAbort = new AbortController();
    void start();
  }
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    checkIdle();
    if (!alertsEnabled()) clearTimeout(pollTimer);
  } else {
    closeAlert();
    resume();
    if (presence?.reports) updatePresence(presence);
    markVisibleRoom();
    schedulePoll(0);
  }
});
document.addEventListener('freeze', () => { if (native) suspend(); });
document.addEventListener('resume', resume);
window.addEventListener('pagehide', suspend);
window.addEventListener('darkband-transfer', ({ detail }) => renderTransfer(detail ?? {}));
window.addEventListener('pageshow', (event) => {
  if (event.persisted) resume();
});
$('room-shortcut').textContent = /Mac|iPhone|iPad/.test(navigator.platform) ? '⌘ K' : 'Ctrl K';

void start();
