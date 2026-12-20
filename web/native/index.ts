import { AccessDenied, StaleDirectory, forget, hasProfile, inspectInvite, prepareRegistration, unlock, type Access } from './access.ts';
import { createClient, refreshProfile } from './messages.ts';

const $ = (id: string) => document.getElementById(id)!;
const button = (id: string) => $(id) as HTMLButtonElement;
const views = ['import-invitation', 'invitation-review', 'approval-pending', 'unlock-profile', 'forget-warning', 'retry-profile-view'];

export function setupNativeGate({ begin, check, review, lock }: {
  begin: (controller: AbortController) => void;
  check: (signal: AbortSignal) => void;
  review: (data: unknown, request: ReturnType<typeof createClient>) => void;
  lock: (message?: string) => void;
}) {
  const form = $('import-invitation') as HTMLFormElement;
  const fileInput = $('invite-file') as HTMLInputElement;
  const fingerprintInput = $('org-fingerprint') as HTMLInputElement;
  let controller = new AbortController();
  let invitation: { value: unknown; pin: string } | undefined;
  let verify: ((signal: AbortSignal) => Promise<Access>) | undefined;
  let access: Access | undefined;
  let approvalTimer: ReturnType<typeof setTimeout> | undefined;
  let delay = 5000;

  function report(message = '') {
    $('native-error').textContent = message;
  }

  function show(view: string, title: string, message: string) {
    $('native-gate').hidden = false;
    $('gate-title').textContent = title;
    $('gate-message').textContent = message;
    for (const id of views) $(id).hidden = id !== view;
    report();
  }

  function clearInvitation() {
    invitation = undefined;
    verify = undefined;
    button('create-passkey').hidden = false;
    button('verify-passkey').hidden = true;
    form.reset();
    for (const id of ['invitation-name', 'invitation-instance', 'invitation-relay', 'invitation-pin']) $(id).textContent = '';
  }

  function clearEnrollment() {
    $('enrollment-fingerprint').textContent = '';
    $('enrollment-instance').textContent = '';
  }

  async function profile(message?: string) {
    const signal = controller.signal;
    show('', 'Darkband', 'Checking this browser for a saved profile…');
    try {
      const saved = await hasProfile();
      if (signal.aborted) return;
      if (saved) {
        show('unlock-profile', 'Darkband is locked', message ?? 'Unlock this browser’s profile with your passkey.');
        button('unlock-passkey').focus();
      } else {
        show('import-invitation', 'Join Darkband', 'Choose the signed invitation from your administrator.');
        if (message) report(message);
      }
    } catch {
      if (!signal.aborted) show('retry-profile-view', 'Profile unavailable', 'Darkband could not open this browser’s profile storage.');
    }
  }

  function reset(message?: string, suspended = false) {
    const previous = controller;
    controller = new AbortController();
    previous.abort();
    clearTimeout(approvalTimer);
    access = undefined;
    clearInvitation();
    clearEnrollment();
    for (const id of ['review-invitation', 'create-passkey', 'verify-passkey', 'cancel-invitation', 'unlock-passkey', 'forget-profile', 'confirm-forget', 'cancel-forget', 'check-approval']) button(id).disabled = false;
    if (suspended) show('', 'Darkband is locked', 'Unlock this browser’s profile with your passkey.');
    else void profile(message);
  }

  async function run(ids: string[], operation: (signal: AbortSignal) => Promise<void>) {
    const signal = controller.signal;
    const buttons = ids.map(button);
    if (buttons.some(({ disabled }) => disabled)) return;
    for (const item of buttons) item.disabled = true;
    report();
    try {
      await operation(signal);
    } catch (error) {
      if (signal.aborted) return;
      const message = error instanceof Error ? error.message : 'Darkband could not complete this action.';
      if (access && error instanceof AccessDenied) lock(message);
      else report(message);
    } finally {
      if (!signal.aborted) for (const item of buttons) item.disabled = false;
    }
  }

  async function approve() {
    clearTimeout(approvalTimer);
    const activeAccess = access;
    if (!activeAccess) return;
    await run(['check-approval'], async (signal) => {
      check(signal);
      try {
        const context = await refreshProfile(activeAccess).finally(() => check(signal));
        if (!context) {
          show('approval-pending', 'Waiting for approval', 'Share this fingerprint and instance ID with your administrator for approval. You can lock this profile and check again later.');
          $('enrollment-details').hidden = false;
          button('check-approval').textContent = 'Check approval';
          return;
        }
        const client = createClient(activeAccess);
        const request: typeof client = async (action, input) => {
          try {
            return await client(action, input);
          } catch (error) {
            if (!signal.aborted && error instanceof AccessDenied) lock(error.message);
            throw error;
          }
        };
        const data = await client('rooms', {}).finally(() => check(signal));
        if (!data || !('self' in data) || data.self !== activeAccess.instance || !data.rooms[0]?.members.some(({ id }) => id === data.self)) {
          throw new AccessDenied('Darkband could not verify this browser’s room access.');
        }
        $('native-gate').hidden = true;
        clearEnrollment();
        review(data, request);
      } catch (error) {
        // Only the closed gate can wait for freshness with the vault open.
        if (!(error instanceof StaleDirectory) || $('native-gate').hidden) throw error;
        if (!signal.aborted) report(error.message + ' Checking again automatically.');
      } finally {
        if (!signal.aborted && !$('native-gate').hidden) {
          approvalTimer = setTimeout(approve, delay);
          delay = Math.min(delay * 2, 60000);
        }
      }
    });
  }

  function startApproval(saved: Access, signal: AbortSignal, enrolling = false) {
    signal.throwIfAborted();
    access = saved;
    signal.addEventListener('abort', () => queueMicrotask(() => {
      if (controller.signal === signal) lock('The profile has locked. Unlock with your passkey to continue.');
    }), { once: true });
    begin(controller);
    delay = 5000;
    clearInvitation();
    show('approval-pending', 'Checking access', 'Checking the relay for your enrollment…');
    $('enrollment-details').hidden = !enrolling;
    button('check-approval').textContent = 'Check access';
    $('enrollment-fingerprint').textContent = access.fingerprint;
    $('enrollment-instance').textContent = access.instance;
    $('gate-title').focus();
    void approve();
  }

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    void run(['review-invitation'], async (signal) => {
      const file = fileInput.files?.[0];
      if (!file || file.size > 64 * 1024) throw new Error('Choose a signed invitation JSON file under 64 KB.');
      const pin = fingerprintInput.value.trim().toLowerCase();
      if (!/^[0-9a-f]{64}$/.test(pin)) throw new Error('Enter a 64-character organization fingerprint.');
      let parsed: unknown;
      try {
        parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer()));
      } catch {
        throw new Error('The invitation file must contain valid JSON.');
      }
      signal.throwIfAborted();
      const inspected = await inspectInvite(parsed, pin);
      signal.throwIfAborted();
      invitation = { value: parsed, pin };
      $('invitation-name').textContent = inspected.name + (inspected.coHosted ? ' · Co-hosted human' : ' · Human');
      $('invitation-instance').textContent = inspected.instance;
      $('invitation-relay').textContent = location.origin;
      $('invitation-pin').textContent = pin;
      show('invitation-review', 'Review invitation', 'Check these details before creating a passkey for this browser.');
      button('create-passkey').focus();
    });
  });
  $('cancel-invitation').addEventListener('click', () => {
    clearInvitation();
    show('import-invitation', 'Join Darkband', 'Choose the signed invitation from your administrator.');
    fileInput.focus();
  });
  $('create-passkey').addEventListener('click', () => {
    const reviewed = invitation;
    if (reviewed) void run(['create-passkey', 'cancel-invitation'], async (signal) => {
      const pending = await prepareRegistration(reviewed.value, reviewed.pin, signal);
      signal.throwIfAborted();
      verify = pending;
      button('create-passkey').hidden = true;
      button('verify-passkey').hidden = false;
      show('invitation-review', 'Verify your passkey', 'Use the passkey you just created to confirm it can unlock this browser profile.');
      button('verify-passkey').focus();
    });
  });
  $('verify-passkey').addEventListener('click', () => {
    const pending = verify;
    if (pending) void run(['verify-passkey', 'cancel-invitation'], async (signal) => {
      startApproval(await pending(signal), signal, true);
    });
  });
  $('unlock-passkey').addEventListener('click', () => {
    void run(['unlock-passkey', 'forget-profile'], async (signal) => startApproval(await unlock(signal), signal));
  });
  $('check-approval').addEventListener('click', () => { void approve(); });
  $('lock-pending').addEventListener('click', () => lock());
  $('retry-profile').addEventListener('click', () => { void profile(); });
  $('forget-profile').addEventListener('click', () => {
    show('forget-warning', 'Forget this profile?', 'This choice is permanent.');
    button('cancel-forget').focus();
  });
  $('cancel-forget').addEventListener('click', () => { void profile(); });
  $('confirm-forget').addEventListener('click', () => {
    void run(['confirm-forget', 'cancel-forget'], async (signal) => {
      await forget();
      signal.throwIfAborted();
      reset();
    });
  });

  void profile();
  return { lock: reset, resume: () => void profile() };
}
