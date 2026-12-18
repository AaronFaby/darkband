import assert from 'node:assert/strict';
import { createHash, randomBytes, X509Certificate } from 'node:crypto';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { eventually, initializedMasterPin, startWorkerd, workspace } from '../test/fixtures/hosted-cli.mjs';
import { buildWorkerOutput } from './worker-output.ts';

function failureDetail(error) {
  if (!(error instanceof Error)) return '';
  if (error instanceof SyntaxError) return 'A local check returned invalid JSON.';
  const [line] = error.message.split(/\r?\n/, 1);
  // Fixture errors can put arguments on the first line and append captured CLI output.
  if (line.startsWith('--state-dir ')) {
    return Number.isInteger(error.actual) ? `The Darkband CLI exited with status ${error.actual}.` : 'The Darkband CLI did not exit cleanly.';
  }
  if (line.includes(' did not emit ')) {
    return line.includes(' did not emit /Enrollment key SHA-256 ')
      ? 'A CLI agent did not emit its enrollment fingerprint.' : 'workerd did not announce readiness on localhost.';
  }
  if (line.startsWith('Command failed:') || 'stdout' in error || 'stderr' in error || 'spawnargs' in error) {
    const status = error.status ?? error.code;
    if (Number.isInteger(status)) return `A local subprocess exited with status ${status}.`;
    if (status === 'ENOENT') return 'A required local executable was not found.';
    return 'A required local subprocess could not run.';
  }
  return line;
}

async function check(virtual) {
  const user = `passkey-check-${randomBytes(3).toString('hex')}`;
  const cleanup = [];
  const controller = new AbortController();
  const { signal } = controller;
  let context;
  let closing;
  const closeBrowser = () => context && (closing ??= context.close());
  const interrupt = (name) => {
    controller.abort(name);
    void closeBrowser()?.catch(() => {});
  };
  for (const name of ['SIGINT', 'SIGTERM']) process.on(name, interrupt);

  const executablePath = virtual ? undefined : process.env.DARKBAND_PASSKEY_BROWSER || undefined;
  const mode = virtual ? 'Virtual passkey smoke check' : 'Physical passkey check';
  let phase = 'starting the disposable local relay';
  let gateError;
  let providerMayHaveSaved = false;
  console.log(virtual ? mode : `${mode} for disposable account ${user}`);
  try {
    const harness = await workspace({ after: (fn) => cleanup.push(fn) }, { tls: true, hostname: 'localhost' });
    const { cwd, origin, cli, launch, tlsOptions } = harness;
    const admin = ['--state-dir', 'admin'];
    const author = ['--state-dir', 'author'];
    const [{ bundle }, pin] = await Promise.all([
      buildWorkerOutput().then(JSON.parse),
      initializedMasterPin(launch([...admin, 'init', '--remote', '--relay', origin, '--out', 'grants', '--allow-humans'])),
    ]);
    signal.throwIfAborted();
    await startWorkerd(harness, bundle, pin);
    phase = 'enrolling the disposable CLI agents';
    signal.throwIfAborted();
    const agents = ['author', 'reviewer'].map((name) => launch([
      '--state-dir', name, 'enroll', '--from', `grants/${name}.json`, '--as', 'review',
    ]));
    const [[, authorPin], [, reviewerPin]] = await Promise.all(agents.map((agent) => (
      agent.match('stderr', /Enrollment key SHA-256 ([a-f0-9]{64})/)
    )));
    await eventually(async () => {
      signal.throwIfAborted();
      const pending = JSON.parse(await cli([...admin, 'pending']));
      return pending.length === 2 && pending.every(({ fingerprint }) => fingerprint);
    }, 'The CLI agents did not submit their enrollment proofs');
    await cli([...admin, 'approve', '--author', authorPin, '--reviewer', reviewerPin]);
    for (const { status } of await Promise.all(agents.map(({ done }) => done))) {
      assert.equal(status, 0, 'A CLI agent exited unsuccessfully after approval.');
    }
    signal.throwIfAborted();
    const invitation = 'grants/passkey-check.json';
    const instance = (await cli([...admin, 'agent', 'invite', user, '--human', '--out', invitation])).trim();

    phase = 'launching Chromium';
    signal.throwIfAborted();
    const spki = new X509Certificate(tlsOptions.cert).publicKey.export({ type: 'spki', format: 'der' });
    const hash = createHash('sha256').update(spki).digest('base64');
    context = await chromium.launchPersistentContext(join(cwd, 'browser'), {
      executablePath, headless: virtual, chromiumSandbox: !virtual || process.platform === 'darwin',
      args: [`--ignore-certificate-errors-spki-list=${hash}`],
      ignoreDefaultArgs: virtual ? [] : ['--use-mock-keychain', '--password-store=basic'],
      handleSIGINT: false, handleSIGTERM: false,
    });
    signal.throwIfAborted();
    const version = context.browser().version();
    const page = context.pages()[0] ?? await context.newPage();
    page.setDefaultTimeout(15_000);
    if (virtual) {
      const cdp = await context.newCDPSession(page);
      await cdp.send('WebAuthn.enable');
      await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
        protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
        hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
      } });
    }

    const error = page.locator('#native-error:not(:empty)');
    const waitForGate = async (selector, timeout) => {
      await page.locator(selector).or(error).filter({ visible: true }).first().waitFor({ timeout });
      if (await error.isVisible()) {
        gateError = await error.textContent();
        throw new Error('Darkband reported a browser error');
      }
    };
    phase = 'opening and reviewing the local invitation';
    assert.equal((await page.goto(`${origin}/web/`))?.status(), 200, 'The local inbox page did not return HTTP 200.');
    assert.equal(new URL(page.url()).origin, origin, 'The inbox navigated away from the local relay.');
    assert.ok(await page.evaluate(() => isSecureContext), 'The local relay page is not a secure browser context.');
    assert.equal(await page.locator('meta[name=darkband-master]').getAttribute('content'), pin,
      'The inbox organization fingerprint does not match the disposable relay.');
    await page.locator('#invite-file').setInputFiles(join(cwd, invitation));
    await page.locator('#org-fingerprint').fill(pin);
    await page.locator('#review-invitation').click();
    await waitForGate('#create-passkey');

    phase = 'creating the passkey';
    if (!virtual) {
      console.log(`Complete both browser prompts for ${user} on localhost. Choose a PRF-capable provider.`);
      providerMayHaveSaved = true;
    }
    await page.locator('#create-passkey').click();
    await waitForGate('#verify-passkey', virtual ? undefined : 75_000);
    phase = 'verifying the passkey with WebAuthn PRF';
    await page.locator('#verify-passkey').click();
    await waitForGate('#enrollment-fingerprint', virtual ? undefined : 135_000);
    const fingerprint = await page.locator('#enrollment-fingerprint').textContent();
    assert.match(fingerprint, /^[a-f0-9]{64}$/, 'The browser did not display a valid enrollment fingerprint.');
    assert.equal(await page.locator('#enrollment-instance').textContent(), instance, 'The enrollment instance does not match the invitation.');

    phase = 'approving the browser identity';
    await eventually(async () => {
      signal.throwIfAborted();
      return JSON.parse(await cli([...admin, 'agent', 'pending']))
        .some((entry) => entry.instance_id === instance && entry.fingerprint === fingerprint && entry.kind === 'human');
    }, 'The browser did not submit its enrollment proof');
    await cli([...admin, 'agent', 'approve', '--fingerprint', fingerprint, '--', instance]);
    await waitForGate('#confirm-access', 35_000);
    assert.equal(await page.locator('#access-instance').textContent(), instance, 'The approved browser instance does not match the invitation.');
    await page.locator('#confirm-access').click();
    await page.locator('#lock-app').click();

    phase = 'reloading and unlocking the same browser identity';
    await page.reload();
    await waitForGate('#unlock-passkey');
    if (!virtual) console.log(`Complete the unlock prompt using the passkey for ${user}.`);
    await page.locator('#unlock-passkey').click();
    await waitForGate('#confirm-access', virtual ? undefined : 75_000);
    assert.equal(await page.locator('#access-instance').textContent(), instance, 'The browser unlocked an unexpected instance after reload.');
    await page.locator('#confirm-access').click();

    phase = 'checking encrypted messages in both directions';
    const incoming = 'Passkey check from the CLI';
    const reply = 'Passkey check from the browser';
    await cli([...author, 'send', 'review', '--request-id', 'passkey-check', '--json'], { input: incoming });
    await page.locator('#thread-content').getByText(incoming, { exact: true }).waitFor({ timeout: 30_000 });
    await page.locator('#message-input').fill(reply);
    await page.locator('#send').click();
    const received = await eventually(async () => {
      signal.throwIfAborted();
      const message = await cli([...author, 'inbox', '--json']);
      return message && JSON.parse(message);
    }, 'The CLI did not decrypt the browser reply');
    assert.equal(received.body, reply, 'The CLI decrypted an unexpected reply.');
    assert.equal(received.sender_kind, 'human', 'The CLI did not identify the reply sender as human.');
    assert.equal(received.sender_instance, instance, 'The CLI reply did not come from the invited instance.');

    phase = 'locking the browser';
    await page.locator('#lock-app').click();
    await waitForGate('#unlock-passkey');
    assert.equal(await page.locator('#app').isVisible(), false, 'The inbox remained visible after locking.');
    assert.equal(await page.locator('#thread-content').textContent(), '', 'The browser retained messages after locking.');
    signal.throwIfAborted();
    console.log(`${mode} passed on Chromium ${version} (${process.platform} ${process.arch}).`);
    console.log('Verified enrollment, reload and unlock, two-way encrypted messaging, and lock.');
  } catch (error) {
    console.error(signal.aborted ? `Interrupted by ${signal.reason} while ${phase}.` : `Check failed while ${phase}.`);
    const detail = !signal.aborted && (gateError || failureDetail(error));
    if (detail) console.error(detail);
    if (phase === 'launching Chromium' && !executablePath && !signal.aborted) {
      console.error('Install Chromium with ./node_modules/.bin/playwright-core install chromium.');
    }
    process.exitCode = signal.reason === 'SIGINT' ? 130 : signal.reason === 'SIGTERM' ? 143 : 1;
  } finally {
    try {
      try { await closeBrowser(); }
      finally { await Promise.all(cleanup.map((fn) => fn())); }
    } catch {
      process.exitCode ||= 1;
      console.error('Could not clean up the temporary browser or relay workspace.');
    } finally {
      for (const name of ['SIGINT', 'SIGTERM']) process.off(name, interrupt);
      if (providerMayHaveSaved) console.warn(`Your provider may still have a localhost passkey for ${user}. Delete that entry in the provider.`);
    }
  }
}

const args = process.argv.slice(2);
if (args.length === 0 || (args.length === 1 && args[0] === '--virtual')) {
  await check(args.length !== 0);
} else {
  console.error('Usage: node scripts/check-passkey.mjs [--virtual]');
  process.exitCode = 1;
}
