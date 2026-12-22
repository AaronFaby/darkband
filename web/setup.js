const headings = {
  new: ['Set up your organization', 'Choose where the relay runs and create the first human profile.'],
  'restore-upload': ['Restore from backup', 'Choose an encrypted administrator backup. Have its recovery key ready in your terminal.'],
  restore: ['Review administrator recovery', 'Confirm the organization and compare the saved directory with the relay before restoring.'],
  restored: ['Administrator restored', 'You can now manage the organization from this state directory.'],
  backup: ['Protect the recovery key', 'Move the organization master key to encrypted offline storage. You’ll need it to replace the administrator’s signing authority.'],
  deploy: ['Connect the relay', 'Set up the relay at the address chosen for this organization.'],
  enroll: ['Enroll your first participant', 'Create a passkey in the relay’s web inbox and verify the enrollment here.'],
  publish: ['Finish publishing', 'The owner was approved locally. Retry publication to finish setup.'],
  ready: ['Your organization is ready', 'The relay and signed directory are verified. Your first participant can open the inbox.'],
};

const steps = [
  ['new', 'Organization'], ['backup', 'Recovery'], ['deploy', 'Relay'], ['enroll', 'Enrollment'], ['ready', 'Ready'],
];
const restoreSteps = [['restore-upload', 'Backup'], ['restore', 'Review'], ['restored', 'Ready']];
const maxBackupBytes = 32 * 1024 * 1024;
const relayGuides = {
  cloudflare: 'https://github.com/AaronFaby/darkband/blob/main/docs/hosted-relay.md',
  standalone: 'https://github.com/AaronFaby/darkband/blob/main/docs/standalone-relay.md',
};
const ownerPattern = '(?!(?:author|reviewer|tester|operator|everyone)$)[a-z][a-z0-9]*(?:-[a-z0-9]+)*';
const date = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
const $ = id => document.getElementById(id);

function element(tag, text, properties = {}) {
  const node = document.createElement(tag);
  node.textContent = text;
  return Object.assign(node, properties);
}

function field(title, control, hint) {
  const label = element('label', title);
  label.append(control);
  if (hint) label.append(element('small', hint));
  return label;
}

function checkbox(id, text, hint) {
  const input = element('input', '', { id, type: 'checkbox' });
  const description = element('span', text);
  if (hint) description.append(element('small', hint));
  const label = element('label', '', { className: 'checkbox' });
  label.append(input, description);
  return label;
}

function select(id, choices) {
  const control = element('select', '', { id });
  for (const [value, label] of choices) control.append(new Option(label, value));
  return control;
}

function link(text, href, id, className = 'secondary') {
  return element('a', text, { href, id, className, target: '_blank', rel: 'noopener noreferrer' });
}

function facts(entries) {
  const list = element('dl', '', { className: 'facts setup-facts' });
  for (const [term, value, id] of entries) {
    const row = element('div', '');
    const detail = element('dd', '');
    detail.append(element('code', value, id ? { id } : {}));
    row.append(element('dt', term), detail);
    list.append(row);
  }
  return list;
}

function readEncryptedBackup(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve({ file: reader.result.split(',', 2)[1] });
    reader.onerror = () => reject(new Error('Unable to read the backup file. Choose it again.'));
    reader.readAsDataURL(file);
  });
}

export function startSetup({ request, download, finish }) {
  const wizard = element('section', '', { id: 'setup' });
  wizard.setAttribute('aria-labelledby', 'setup-heading');
  $('status').after(wizard);
  $('session-bar').hidden = false;
  $('refresh').hidden = true;
  const locked = $('locked').querySelector('p');
  const dashboardLockedMessage = Array.from(locked.childNodes);
  locked.replaceChildren('Run ', element('code', 'darkband setup'), ' with the same state directory to resume.');
  let active = true;
  let busy = false;
  let expiryTimer;
  let state;

  function message(value, error = false) {
    const status = $('status');
    status.textContent = value;
    status.classList.toggle('error', error);
    if (error) status.scrollIntoView({ block: 'nearest' });
  }

  function clear() {
    active = false;
    state = undefined;
    clearTimeout(expiryTimer);
    wizard.replaceChildren();
    wizard.remove();
    $('refresh').hidden = false;
  }

  async function run(action, body = {}, notice) {
    if (busy || !active) return;
    busy = true;
    const fields = wizard.querySelector('fieldset');
    if (fields) fields.disabled = true;
    wizard.setAttribute('aria-busy', 'true');
    message(notice ?? '');
    try {
      if (action === 'finish') {
        await finish(state.stage === 'restored');
        if (active) {
          locked.replaceChildren(...dashboardLockedMessage);
          clear();
        }
        return;
      }
      const payload = typeof body === 'function' ? await body() : body;
      if (!active) return;
      const result = await request(action, payload);
      if (!active) return;
      if (action === 'owner-invite') {
        download(result.invite);
        message('Save the invitation privately and remove the downloaded file after enrollment.');
      } else {
        render(result);
        message(action === 'replace' ? 'Replacement created. Forget the expired pending profile or use a fresh browser profile before importing the new invitation.' : '');
      }
    } catch (error) {
      if (!active) return;
      // A failed response can follow a completed operation. Read the durable stage before retrying.
      if (action !== 'setup' && action !== 'finish') {
        try {
          const latest = await request('setup');
          if (active) {
            const stage = state.stage === 'restore-upload' ? 'new' : state.stage;
            if (latest.stage !== stage || latest.instance !== state.instance) render(latest);
          }
        } catch {}
      }
      if (active) message(error.message || 'Unable to confirm the operation. Check the terminal and run darkband setup again to resume.', true);
    } finally {
      busy = false;
      if (active) {
        wizard.removeAttribute('aria-busy');
        if (fields) fields.disabled = false;
        if (state?.stage === 'enroll' && state.expiresAt * 1000 <= Date.now() && $('setup-download')) render(state);
      }
    }
  }

  function button(id, title, action, body, kind = 'primary', notice) {
    return element('button', title, { id, type: 'button', className: kind, onclick: () => run(action, body, notice) });
  }

  function submit(id, title) {
    return element('button', title, { id, className: 'primary', type: 'submit' });
  }

  function form(fields, callback) {
    const node = element('form', '', { autocomplete: 'off' });
    node.onsubmit = event => {
      event.preventDefault();
      callback();
    };
    node.append(fields);
    return node;
  }

  function organization(fields) {
    const label = element('input', '', { id: 'setup-label', required: true, maxLength: 60, placeholder: 'e.g. Research team' });
    const relay = element('input', '', { id: 'setup-relay', type: 'url', required: true, placeholder: 'https://relay.example.com', spellcheck: false });
    const owner = element('input', '', { id: 'setup-owner', required: true, pattern: ownerPattern, maxLength: 21, placeholder: 'e.g. alice', spellcheck: false, autocapitalize: 'none' });
    const provider = select('setup-provider', [['cloudflare', 'Cloudflare Workers'], ['standalone', 'Standalone relay']]);
    const policy = select('setup-policy', [['strict', 'Strict'], ['persistent', 'Persistent']]);
    const hosting = checkbox('setup-allow-cohosted', 'Allow co-hosted instances',
      'Choose this if one operator can access the private files of multiple participants.');
    const ownerHosting = checkbox('setup-cohosted', 'The first participant is co-hosted');
    const hostingInput = hosting.querySelector('input');
    const ownerHostingInput = ownerHosting.querySelector('input');
    const updateHosting = () => {
      ownerHostingInput.disabled = ownerHosting.hidden = !hostingInput.checked;
      if (!hostingInput.checked) ownerHostingInput.checked = false;
    };
    hostingInput.onchange = updateHosting;
    updateHosting();
    const grid = element('div', '', { className: 'form-grid' });
    grid.append(field('Organization name', label, 'Used locally in setup.'), field('First participant', owner, 'Use up to 21 lowercase letters, numbers and hyphens. Start with a letter.'),
      field('Hosting provider', provider), field('Relay address', relay, 'Use the permanent HTTPS origin without a path.'),
      field('Identity policy', policy));
    const policyHelp = element('p', '', { className: 'setup-note' });
    const updatePolicy = () => {
      policyHelp.textContent = policy.value === 'strict'
        ? 'Strict certificates expire and require renewal. The organization’s identity policy is fixed at creation.'
        : 'Persistent credentials have no scheduled expiry. If a relay conceals a revocation, a revoked participant could keep receiving new messages indefinitely.';
    };
    policy.onchange = updatePolicy;
    updatePolicy();
    const actions = element('div', '', { className: 'row setup-actions' });
    actions.append(submit('setup-initialize', 'Create organization'), element('button', 'Restore from backup', {
      id: 'setup-restore-start', type: 'button', className: 'secondary',
      onclick: () => { message(''); render({ ...state, stage: 'restore-upload' }); },
    }));
    fields.append(grid, policyHelp, hosting, ownerHosting, actions);
    return form(fields, () => run('initialize', {
      label: label.value.trim(), relay: relay.value.trim(), owner: owner.value.trim(), provider: provider.value, policy: policy.value,
      allowCoHosted: hostingInput.checked, coHosted: ownerHostingInput.checked,
    }, 'Creating the organization…'));
  }

  function restoreUpload(fields) {
    const input = element('input', '', { id: 'setup-restore-file', type: 'file', accept: '.dbak', required: true });
    const actions = element('div', '', { className: 'row setup-actions' });
    actions.append(submit('setup-restore-review', 'Review backup'), element('button', 'Back', {
      type: 'button', className: 'secondary',
      onclick: () => { message(''); render({ ...state, stage: 'new' }); },
    }));
    fields.append(field('Encrypted backup file', input, 'Choose a .dbak file up to 32 MiB.'), actions);
    return form(fields, () => {
      const file = input.files[0];
      if (!file?.size || file.size > maxBackupBytes || !/\.dbak$/i.test(file.name)) {
        message('Choose a nonempty .dbak file up to 32 MiB.', true);
        return;
      }
      void run('restore-review', () => readEncryptedBackup(file), 'Enter the recovery key in the administrator terminal when prompted…');
    });
  }

  function restoreReview(fields) {
    const fingerprint = element('input', '', { id: 'setup-restore-fingerprint', required: true, pattern: '[a-fA-F0-9]{64}',
      maxLength: 64, spellcheck: false, autocapitalize: 'none' });
    const minimum = element('input', '', { id: 'setup-restore-minimum', type: 'number', required: true,
      min: state.revision, max: Number.MAX_SAFE_INTEGER, step: 1, value: state.revision });
    const retired = checkbox('setup-restore-retired', 'I have retired all other administrator and signer copies.',
      'Confirm the previous hosts are offline and have no unpublished changes before continuing.');
    retired.querySelector('input').required = true;
    const actions = element('div', '', { className: 'row setup-actions' });
    actions.append(submit('setup-restore', 'Restore administrator'),
      button('setup-restore-cancel', 'Cancel', 'restore-cancel', {}, 'secondary'));
    const review = element('div', '', { className: 'setup-approval' });
    review.append(field('Trusted organization fingerprint', fingerprint, 'Enter the fingerprint from an independent, trusted record.'),
      field('Minimum directory revision', minimum, 'Raise this to the latest revision from a trusted record, if known.'),
      retired, actions);
    fields.append(facts([
      ['Backup ID', state.id],
      ['Backup created', date.format(state.createdAt * 1000)],
      ['Backup revision', state.revision],
      ['Relay address', state.relay],
      ['Organization fingerprint', state.masterHash, 'setup-master-hash'],
      ['Restore location', state.workspace],
    ]), review);
    return form(fields, () => run('restore', { id: state.id, fingerprint: fingerprint.value.toLowerCase(),
      minimum: minimum.valueAsNumber, retired: true }, 'Checking the current signed directory and restoring administrator state…'));
  }

  function backup(fields) {
    const check = checkbox('setup-backup-confirmed', 'I moved the master key to encrypted offline storage');
    check.querySelector('input').required = true;
    fields.append(facts([['Master key file', state.workspace + '/master.json'],
      ['Organization fingerprint', state.masterHash, 'setup-master-hash']]), check,
      submit('setup-backup', 'Confirm backup'));
    return form(fields, () => run('backup', { confirmed: true }));
  }

  function deployment(fields) {
    const cloudflare = state.provider === 'cloudflare';
    const details = [
      ['Relay address', state.relay],
      ['Organization fingerprint', state.masterHash, 'setup-master-hash'],
    ];
    if (cloudflare) {
      details.splice(1, 0, ['Worker name', state.worker]);
      if (state.accountSuffix) details.splice(2, 0, ['Account ID ends with', state.accountSuffix]);
    }
    fields.append(facts(details));
    if (cloudflare) {
      fields.append(element('p', 'Deploying creates the listed Worker and its storage. Use an existing DNS zone for a custom domain.', { className: 'setup-note' }));
      if (!state.credentials) {
        const credentials = element('p', '', { className: 'setup-note' });
        credentials.append('To deploy from setup, relaunch with ', element('code', 'CLOUDFLARE_ACCOUNT_ID'), ' and ', element('code', 'CLOUDFLARE_API_TOKEN'), ' set in your terminal.');
        fields.append(credentials);
      }
    } else {
      const config = element('pre', 'DARKBAND_RELAY_ORIGIN=' + state.relay + '\nDARKBAND_MASTER_SHA256=' + state.masterHash, { className: 'setup-config' });
      fields.append(element('p', 'Install the standalone relay on your server, configure HTTPS, and set these values in its service environment.', { className: 'setup-note' }), config);
    }
    const actions = element('div', '', { className: 'row setup-actions' });
    if (cloudflare && state.credentials) {
      const confirm = checkbox('setup-deploy-confirmed', 'I confirm deployment to the Cloudflare account shown above.',
        'Cloudflare usage charges may apply.');
      const check = confirm.querySelector('input');
      const deploy = element('button', 'Deploy Worker', { id: 'setup-deploy', type: 'button', className: 'primary', disabled: true });
      check.onchange = () => { deploy.disabled = !check.checked; };
      deploy.onclick = () => {
        if (check.checked) void run('deploy', { relay: state.relay, confirmed: true }, 'Deploying the Worker. Progress appears in the terminal…');
      };
      fields.append(confirm);
      actions.append(deploy);
    }
    actions.append(button('setup-verify', 'Verify relay', 'verify', {}, cloudflare && state.credentials ? 'secondary' : 'primary', 'Checking relay health and the web inbox…'),
      link(cloudflare ? 'Cloudflare guide' : 'Standalone guide', relayGuides[state.provider], 'setup-guide'));
    fields.append(actions);
  }

  function enrollment(fields) {
    const remaining = state.expiresAt * 1000 - Date.now();
    fields.append(facts([
      ['Organization fingerprint', state.masterHash, 'setup-master-hash'],
      ['Instance ID', state.instance, 'setup-instance'],
      ['Invitation expires', date.format(state.expiresAt * 1000)],
    ]));
    if (remaining <= 0) {
      fields.append(element('p', 'The invitation expired. Replace it and import the new file in the inbox. If you already created a pending profile for this expired invitation, lock it and choose Forget this profile, or use a fresh browser profile.', { className: 'setup-note' }),
        button('setup-replace', 'Replace expired invitation', 'replace', { instance: state.instance }));
      return fields;
    }
    expiryTimer = setTimeout(() => { if (active && !busy) render(state); }, remaining + 1);
    const actions = element('div', '', { className: 'row setup-actions' });
    actions.append(button('setup-download', 'Download invitation', 'owner-invite', {}, 'secondary'),
      link('Open web inbox', state.relay + '/web/', 'setup-inbox'));
    fields.append(actions);
    const fingerprint = element('input', '', { id: 'setup-fingerprint', required: true, pattern: '[a-fA-F0-9]{64}', maxLength: 64,
      spellcheck: false, autocapitalize: 'none' });
    const approval = element('div', '', { className: 'setup-approval' });
    approval.append(element('p', 'Import the invitation and enter the organization fingerprint in the inbox. After creating a passkey, match the displayed instance ID above and copy the enrollment key fingerprint from that tab.'),
      field('Enrollment key fingerprint', fingerprint), submit('setup-approve', 'Approve owner'));
    fields.append(approval);
    return form(fields, () => run('approve-owner', { instance: state.instance, fingerprint: fingerprint.value.trim().toLowerCase() },
      'Verifying the enrollment and publishing the directory…'));
  }

  function render(next) {
    clearTimeout(expiryTimer);
    const stepChanged = next.stage !== state?.stage;
    state = next;
    wizard.dataset.stage = state.stage;
    const [title, intro] = headings[state.stage];
    const recovering = restoreSteps.some(([stage]) => stage === state.stage);
    const flow = recovering ? restoreSteps : steps;
    const current = flow.findIndex(([stage]) => stage === (state.stage === 'publish' ? 'enroll' : state.stage));
    const progress = element('ol', '', { className: recovering ? 'setup-progress restore-progress' : 'setup-progress' });
    progress.setAttribute('aria-label', 'Setup progress');
    for (const [index, [, label]] of flow.entries()) {
      const item = element('li', label);
      if (index === current) item.setAttribute('aria-current', 'step');
      if (index < current) item.className = 'complete';
      progress.append(item);
    }
    const header = element('header', '', { className: 'setup-header' });
    const heading = element('h1', title, { id: 'setup-heading', tabIndex: -1 });
    header.append(progress, heading, element('p', intro));
    const panel = element('div', '', { className: 'panel setup-panel' });
    const fields = element('fieldset', '');
    switch (state.stage) {
      case 'new': panel.append(organization(fields)); break;
      case 'restore-upload': panel.append(restoreUpload(fields)); break;
      case 'restore': panel.append(restoreReview(fields)); break;
      case 'restored':
        fields.append(facts([
          ['Relay address', state.relay],
          ['Organization fingerprint', state.masterHash, 'setup-master-hash'],
          ['Directory revision', state.revision],
          ['Administrator state', state.workspace],
        ]), element('p', 'Create a fresh encrypted backup from Security after opening administration.',
          { className: 'setup-note' }), button('setup-finish', 'Open administration', 'finish'));
        panel.append(fields);
        break;
      case 'backup': panel.append(backup(fields)); break;
      case 'deploy': deployment(fields); panel.append(fields); break;
      case 'enroll': panel.append(enrollment(fields)); break;
      case 'publish':
        fields.append(button('setup-publish', 'Retry publication', 'publish', {}, 'primary', 'Publishing the signed directory…'));
        panel.append(fields);
        break;
      case 'ready': {
        fields.append(facts([['Organization', state.label], ['First participant', state.owner], ['Relay address', state.relay]]));
        const actions = element('div', '', { className: 'row setup-actions' });
        actions.append(button('setup-finish', 'Open invitations', 'finish'),
          link('Open web inbox', state.relay + '/web/', 'setup-inbox'));
        fields.append(actions, element('p', 'In the inbox, choose Check approval. Remove downloaded copies of the invitation after enrollment.', { className: 'setup-note' }));
        panel.append(fields);
        break;
      }
    }
    const resume = element('p', '', { className: 'setup-resume' });
    resume.append('To resume after closing this tab, run ', element('code', 'darkband setup'), ' with the same state directory.');
    wizard.replaceChildren(header, panel, resume);
    if (stepChanged) heading.focus();
  }

  void run('setup', {}, 'Reading setup state…');
  return clear;
}
