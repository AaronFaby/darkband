const $ = id => document.getElementById(id);
const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const date = seconds => Number.isFinite(seconds) ? dateFormat.format(seconds * 1000) : 'Unavailable';
const identityKind = kind => kind === 'human' ? 'Human' : 'Agent';
const hosting = coHosted => coHosted ? 'Co-hosted' : 'Independent';

function element(tag, className, value) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (value !== undefined) node.textContent = value;
  return node;
}

function button(label, action, kind = 'secondary', mutates = false) {
  const node = element('button', kind, label);
  node.type = 'button';
  node.onclick = action;
  node.dataset.control = mutates ? 'write' : 'read';
  return node;
}

function labeledCode(label, value) {
  const node = element('div', 'compact-label', label + ' ');
  node.append(element('code', 'item-code', value));
  return node;
}

export function createView(handlers) {
  let data;
  let working = false;
  let finishConfirmation;

  const showPage = (id, focus = false) => {
    for (const page of document.querySelectorAll('.page')) page.hidden = page.id !== id;
    for (const link of $('navigation').querySelectorAll('button')) {
      if (link.dataset.page === id) link.setAttribute('aria-current', 'page');
      else link.removeAttribute('aria-current');
    }
    if (focus) $(id + '-title').focus();
  };

  for (const link of document.querySelectorAll('[data-page]')) {
    link.onclick = () => showPage(link.dataset.page, true);
  }
  $('refresh').onclick = () => handlers.refresh();
  $('lock').onclick = () => handlers.lock();
  $('create-backup').onclick = () => {
    if (data && !working && !data.blocked) handlers.backup();
  };

  function updateInviteFields() {
    const additional = $('invite-kind').value === 'instance';
    $('new-identity').hidden = additional;
    $('invite-name').disabled = additional;
    $('existing-identity').hidden = !additional;
    $('invite-identity').disabled = !additional;
  }

  $('invite-kind').onchange = updateInviteFields;
  $('invite-form').onsubmit = event => {
    event.preventDefault();
    if (!data || working || data.blocked) return;
    const kind = $('invite-kind').value;
    const name = kind === 'instance' ? $('invite-identity').value : $('invite-name').value.trim();
    if (!name) return;
    handlers.invite({ kind, name, coHosted: $('invite-cohosted').checked });
  };

  function updateDisabled() {
    $('refresh').disabled = working;
    $('invite-fields').disabled = working || !!data?.blocked;
    $('invite-cohosted').disabled = !data?.allowCoHosted;
    for (const field of $('admin-shell').querySelectorAll('[data-control]')) {
      field.disabled = working || (field.dataset.control === 'write' && !!data?.blocked);
    }
  }

  function fillList(id, rows, empty) {
    $(id).replaceChildren(...(rows.length ? rows : [element('p', 'empty', empty)]));
  }

  function instanceDetails(instance) {
    const entry = element('details', 'instance');
    entry.dataset.instance = instance.instance_id;
    const summary = element('summary');
    const status = instance.quarantined && instance.status === 'active' ? 'quarantined' : instance.status;
    const id = element('code', 'item-code', instance.instance_id);
    const name = instance.deviceName;
    summary.append(name ? element('bdi', 'device-name', name) : id, element('span',
      'badge ' + (status === 'active' ? 'good' : status === 'revoked' ? 'bad' : 'warn'), status),
    element('span', 'badge', hosting(instance.co_hosted)));
    if (name) summary.append(id);
    entry.append(summary);
    const facts = element('div', 'inline-facts');
    facts.append(labeledCode('Key fingerprint', instance.fingerprint));
    if (data.policy !== 'persistent') facts.append(element('p', 'compact-label', 'Certificate expires ' + date(instance.expiresAt)));
    entry.append(facts);

    const form = element('form', 'device-name-form row');
    const label = element('label', '', 'Device name');
    const input = element('input');
    input.value = name ?? '';
    input.maxLength = 48;
    input.autocomplete = 'off';
    input.dir = 'auto';
    input.dataset.control = 'write';
    const submit = button('Save name', null, 'secondary', true);
    submit.type = 'submit';
    label.append(input);
    form.append(label, submit);
    async function saveName(value) {
      if (working || data.blocked) return;
      await handlers.deviceName(instance.instance_id, value);
      if ($('members').hidden || document.activeElement !== document.body) return;
      const updated = $('member-list').querySelector(`[data-instance="${CSS.escape(instance.instance_id)}"] summary`);
      (updated ?? $('member-search')).focus();
    }
    input.oninput = () => input.setCustomValidity('');
    form.onsubmit = event => {
      event.preventDefault();
      const raw = input.value;
      const value = raw.trim().normalize('NFC');
      const valid = value.length <= 48 && raw.isWellFormed() && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(raw);
      input.setCustomValidity(valid ? '' : 'Use up to 48 characters without control characters or line breaks.');
      if (input.reportValidity()) void saveName(value);
    };
    if (name) form.append(button('Clear name', () => saveName(''), 'text-button', true));
    entry.append(form);

    if (instance.status !== 'revoked') {
      const controls = element('div', 'row');
      if (instance.status === 'active') {
        controls.append(button(instance.quarantined ? 'Resume sends' : 'Quarantine sends',
          () => handlers.change(instance.quarantined ? 'release' : 'quarantine', instance.instance_id), 'secondary', true));
      }
      controls.append(button('Revoke instance', () => handlers.change('revoke', instance.instance_id), 'danger', true));
      entry.append(controls);
    }
    return entry;
  }

  function identities() {
    const grouped = new Map();
    for (const instance of data.instances) {
      if (!grouped.has(instance.agent_id)) grouped.set(instance.agent_id, []);
      grouped.get(instance.agent_id).push(instance);
    }
    return [...grouped.values()];
  }

  function renderMembers() {
    if (!data) return;
    const query = $('member-search').value.trim().normalize('NFC').toLowerCase();
    const status = $('member-status').value;
    const expanded = new Set(Array.from($('member-list').querySelectorAll('.instance[open]'), entry => entry.dataset.instance));
    const rows = [];
    for (const group of identities()) {
      const first = group[0];
      const visible = group.filter(instance =>
        (!status || (status === 'quarantined' ? instance.quarantined && instance.status === 'active' : instance.status === status))
        && [instance.role, instance.agent_id, instance.instance_id, instance.deviceName].some(value => value?.toLowerCase().includes(query)));
      if (!visible.length) continue;
      const card = element('article', 'panel member');
      const head = element('header', 'item-heading member-heading');
      const name = element('div', 'item-heading');
      name.append(element('h2', '', first.role), element('span', 'badge', identityKind(first.kind)));
      if (first.identityRevoked) name.append(element('span', 'badge bad', 'Identity revoked'));
      head.append(name);
      if (!first.identityRevoked) {
        head.append(button('Revoke identity', () => handlers.change('revoke-agent', first.agent_id), 'danger', true));
      }
      const list = element('div', 'instance-list');
      list.append(...visible.map(instance => {
        const entry = instanceDetails(instance);
        entry.open = expanded.has(instance.instance_id);
        return entry;
      }));
      card.append(head, labeledCode('Identity ID', first.agent_id), list);
      rows.push(card);
    }
    fillList('member-list', rows, query || status ? 'No members match these filters.' : 'No enrolled members.');
    updateDisabled();
  }

  $('member-search').oninput = renderMembers;
  $('member-status').onchange = renderMembers;

  function invitation(entry, approval) {
    const card = element('article', 'panel invitation');
    const title = element('header', 'item-heading');
    const status = entry.ready ? 'Ready for approval' : entry.ready === null ? 'Status unavailable' : 'Awaiting enrollment';
    title.append(element('h2', '', entry.name),
      element('span', 'badge', identityKind(entry.kind)),
      element('span', 'badge', hosting(entry.coHosted)),
      element('span', 'badge ' + (entry.ready ? 'good' : 'warn'), status));
    if (entry.additional) title.append(element('span', 'badge', 'Additional instance'));
    card.append(title, labeledCode('Instance ID', entry.instance),
      element('p', 'compact-label', 'Invitation expires ' + date(entry.expiresAt)));
    if (!approval && data.humanFirst && entry.kind === 'agent') {
      card.append(element('p', 'compact-label',
        'Ask the recipient to use an agent CLI from the same release as the relay. The public alpha.7 CLI cannot finish enrollment.'));
    }

    if (approval) {
      const form = element('form', 'approval-form');
      const label = element('label', '', 'Enrollment key fingerprint');
      const input = element('input');
      input.required = true;
      input.pattern = '[a-f0-9]{64}';
      input.maxLength = 64;
      input.placeholder = '64 lowercase hexadecimal characters';
      input.autocomplete = 'off';
      input.spellcheck = false;
      input.autocapitalize = 'none';
      input.dataset.control = 'write';
      const submit = element('button', 'primary', 'Approve');
      submit.type = 'submit';
      submit.dataset.control = 'write';
      label.append(input);
      form.append(label, submit);
      form.onsubmit = event => {
        event.preventDefault();
        if (working || data.blocked || !form.reportValidity()) return;
        handlers.approve(entry.instance, input.value);
      };
      card.append(form);
    }
    const controls = element('div', 'row');
    if (!approval) controls.append(button('Download', () => handlers.download(entry.instance), 'secondary', true));
    controls.append(button('Deny', () => handlers.deny(entry.instance), 'danger', true));
    card.append(controls);
    return card;
  }

  function render(next) {
    data = next;
    const choices = identities().filter(group => !group[0].identityRevoked);
    const ready = data.invitations.filter(entry => entry.ready === true);
    const compatible = data.health?.compatibility === data.compatibility;
    const relayState = !data.health ? 'Relay check unavailable' : compatible ? 'Relay healthy' : 'Relay compatibility mismatch';
    $('relay').textContent = data.relay;
    $('pin').textContent = data.masterHash;
    $('relay-status').textContent = relayState;
    $('relay-status').className = 'badge ' + (data.health && compatible ? 'good' : 'warn');
    $('identity-policy').textContent = data.policy === 'persistent' ? 'Persistent' : data.eventDriven ? 'Strict · Event-driven' : 'Strict · Daily refresh';
    $('revision').textContent = data.revision;
    $('human-policy').textContent = data.allowHumans ? 'Allowed' : 'Disabled';
    $('hosting-policy').textContent = data.allowCoHosted ? 'Allowed' : 'Disabled';
    const capacity = [
      ['identity', choices.length + data.invitations.filter(entry => !entry.additional).length,
        data.maxIdentities, 'Active identity capacity'],
      ['instance', data.instances.filter(instance => instance.status !== 'revoked').length + data.invitations.length,
        data.maxInstances, 'Active instance capacity'],
      ['record', data.instances.length + data.invitations.length, data.maxRecords, 'Lifetime instance history'],
    ];
    const warnings = [];
    for (const [key, count, limit, label] of capacity) {
      $(key + '-count').textContent = count;
      $(key + '-limit').textContent = '/ ' + limit;
      if (count >= limit * 0.8) {
        warnings.push(`${label} ${count >= limit ? 'is full' : 'is nearing its limit'} (${count} of ${limit}).`);
      }
    }
    $('capacity-warning').textContent = warnings.join(' ');
    $('ready-count').textContent = $('approvals-count').textContent = ready.length;
    $('approvals-count').hidden = ready.length === 0;
    $('blocked').textContent = data.blocked ?? '';
    $('blocked').hidden = !data.blocked;

    if (data.policy === 'persistent') {
      $('policy-description').textContent = 'Credentials have no scheduled expiry. Revoke lost or compromised instances promptly. A relay that withholds a revocation can delay peers from learning about it.';
    } else if (data.eventDriven) {
      $('policy-description').textContent = 'Instance credentials expire on schedule. The revocation list changes when the administrator publishes an update.';
    } else {
      $('policy-description').textContent = 'Instance credentials expire on schedule and the signed revocation list requires daily refresh.';
    }
    $('admin-expiry').textContent = data.policy === 'persistent' ? 'No scheduled expiry' : date(data.adminExpiresAt);
    $('signer-expiry').textContent = data.policy === 'persistent' ? 'No scheduled expiry' : date(data.signerExpiresAt);
    $('list-expiry').textContent = data.eventDriven || data.policy === 'persistent' ? 'On change' : date(data.listExpiresAt);
    $('renewal-count').textContent = data.policy === 'persistent' ? 'No scheduled renewals' : data.due;
    const renewalAdvice = [];
    if (data.due) renewalAdvice.push('Review the member roster before running darkband renew --due --state-dir PATH with this dashboard’s administrator state directory.');
    if (data.instances.some(instance => instance.status === 'expired')) {
      renewalAdvice.push('Review expired instances in Members and renew them individually if authorized.');
    }
    $('renewal-advice').textContent = renewalAdvice.join(' ');
    $('renewal-advice').hidden = renewalAdvice.length === 0;
    $('health-detail').textContent = !data.health
      ? 'Relay check unavailable. Check the relay deployment and network, then refresh this dashboard.'
      : compatible ? 'Relay health check passed.'
        : 'Relay compatibility mismatch. Use a local CLI and relay with matching compatibility generations.';
    $('relay-version').textContent = data.health?.version ?? 'Unavailable';
    $('local-version').textContent = data.version;
    $('compatibility').textContent = data.health?.compatibility ?? 'Unavailable';
    $('local-compatibility').textContent = data.compatibility;

    const select = $('invite-kind');
    select.options[1].disabled = !data.allowHumans;
    const existing = $('invite-identity');
    const before = existing.value;
    existing.replaceChildren(...choices.map(([instance]) => {
      const option = element('option', '', instance.role);
      option.value = instance.role;
      return option;
    }));
    if (choices.some(([instance]) => instance.role === before)) existing.value = before;
    select.options[2].disabled = choices.length === 0;
    if (select.selectedOptions[0]?.disabled) select.value = 'agent';
    if (!data.allowCoHosted) $('invite-cohosted').checked = false;
    updateInviteFields();

    renderMembers();
    fillList('invitation-list', data.invitations.map(entry => invitation(entry, false)), 'No outstanding invitations.');
    const emptyApproval = data.invitations.some(entry => entry.ready === null)
      ? 'Enrollment status is unavailable for some invitations. Refresh to check again.'
      : 'No submitted enrollments are ready for review.';
    fillList('approval-list', ready.map(entry => invitation(entry, true)), emptyApproval);
    updateDisabled();
    $('admin-shell').hidden = $('navigation').hidden = $('session-bar').hidden = false;
    $('locked').hidden = true;
  }

  const dialog = $('confirmation');
  const confirmInput = $('confirm-input');
  const confirmAction = $('confirm-action');
  confirmInput.oninput = () => { confirmAction.disabled = confirmInput.value !== $('confirm-expected').textContent; };
  dialog.querySelector('form').onsubmit = event => {
    if (event.submitter === confirmAction && !$('confirm-entry').hidden
      && confirmInput.value !== $('confirm-expected').textContent) event.preventDefault();
  };
  dialog.onclose = () => {
    const done = finishConfirmation;
    finishConfirmation = undefined;
    $('confirm-title').textContent = $('confirm-description').textContent = $('confirm-expected').textContent = '';
    confirmInput.value = '';
    done?.(dialog.returnValue === 'confirmed');
  };

  function confirm({ title, description, label, expected }) {
    if (!data || finishConfirmation) return Promise.resolve(false);
    const typed = typeof expected === 'string';
    $('confirm-title').textContent = title;
    $('confirm-description').textContent = description;
    $('confirm-entry').hidden = !typed;
    $('confirm-expected').textContent = typed ? expected : '';
    confirmInput.value = '';
    confirmInput.disabled = !typed;
    confirmAction.textContent = label;
    confirmAction.disabled = typed;
    dialog.returnValue = '';
    return new Promise(resolve => {
      dialog.showModal();
      finishConfirmation = resolve;
    });
  }

  function clear() {
    data = undefined;
    finishConfirmation?.(false);
    finishConfirmation = undefined;
    if (dialog.open) dialog.close();
    confirmInput.value = '';
    $('confirm-expected').textContent = '';
    $('confirm-title').textContent = $('confirm-description').textContent = '';
    for (const id of ['relay', 'pin', 'revision', 'human-policy', 'hosting-policy', 'relay-status', 'identity-policy',
      'ready-count', 'identity-count', 'identity-limit', 'instance-count', 'instance-limit', 'record-count', 'record-limit', 'capacity-warning',
      'approvals-count', 'admin-expiry', 'signer-expiry', 'list-expiry', 'renewal-count', 'policy-description',
      'relay-version', 'local-version', 'compatibility', 'local-compatibility', 'health-detail', 'renewal-advice', 'session-time', 'blocked', 'status']) $(id).textContent = '';
    $('renewal-advice').hidden = true;
    for (const id of ['member-list', 'approval-list', 'invitation-list', 'invite-identity']) $(id).replaceChildren();
    $('invite-form').reset();
    $('member-search').value = '';
    $('member-status').value = '';
    $('admin-shell').hidden = $('navigation').hidden = $('session-bar').hidden = true;
    $('locked').hidden = false;
    $('locked').querySelector('h1').focus();
  }

  return {
    render,
    confirm,
    clear,
    busy(value) {
      working = value;
      updateDisabled();
    },
    message(value, isError = false) {
      $('status').textContent = value ?? '';
      $('status').classList.toggle('error', isError);
    },
    countdown(seconds) {
      const whole = Math.max(0, Math.ceil(seconds));
      $('session-time').textContent = Math.floor(whole / 60) + ':' + String(whole % 60).padStart(2, '0');
    },
  };
}
