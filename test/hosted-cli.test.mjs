import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, closeSync, cpSync, mkdtempSync, openSync, readFileSync, readdirSync, rmSync, unlinkSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { directoryVersion, verifyDirectory } from '../src/directory.ts';

const source = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));
const relayScript = fileURLToPath(new URL('../relay/serve.mjs', import.meta.url));
const seconds = () => Math.floor(Date.now() / 1000);

function childProcess(command, args, options, input, stdout = 'pipe') {
  const child = spawn(command, args, { ...options, stdio: ['pipe', stdout, 'pipe'] });
  const logs = { stdout: '', stderr: '' };
  for (const name of ['stdout', 'stderr']) child[name]?.setEncoding('utf8').on('data', (chunk) => { logs[name] += chunk; });
  child.stdin.on('error', () => {});
  child.stdin.end(input);
  const done = once(child, 'close').then(([status, signal]) => ({ status, signal, ...logs }));
  return {
    done,
    async match(name, pattern) {
      for (let i = 0; i < 200; i++) {
        const match = logs[name].match(pattern);
        if (match) return match;
        if (child.exitCode !== null || child.signalCode !== null) break;
        await sleep(50);
      }
      throw new Error(`${command} ${args.join(' ')} did not emit ${pattern}\n${logs.stdout}\n${logs.stderr}`);
    },
    async stop(signal = 'SIGTERM') {
      child.kill(signal);
      const timer = setTimeout(() => child.kill('SIGKILL'), 2500).unref();
      try { await done; }
      finally { clearTimeout(timer); }
    },
  };
}

test('hosted CLI resumes enrollment, delivers across renewal, and denies serialized revocations', { timeout: 70000 }, async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-hosted-cli-'));
  const binary = process.env.DARKBAND_BIN;
  const command = binary ? join(cwd, 'darkband') : process.execPath;
  const launchOptions = {
    cwd, ...(binary && { env: { ...process.env, PATH: cwd, NODE_PATH: '', NODE_OPTIONS: '' } }),
  };
  if (binary) cpSync(binary, command);
  const children = new Set();
  function track(child) {
    children.add(child);
    child.done.then(() => children.delete(child), () => children.delete(child));
    return child;
  }
  function launch(args, input, stdout) {
    return track(childProcess(command, [...(binary ? [] : [source]), ...args], launchOptions, input, stdout));
  }
  async function cli(args, { input, failure, stdout } = {}) {
    const result = await launch(args, input, stdout).done;
    const diagnostic = `${args.join(' ')}\n${result.stdout}\n${result.stderr}`;
    if (failure) {
      assert.equal(result.status, 1, diagnostic);
      assert.equal(result.stdout, '', diagnostic);
      assert.match(result.stderr, failure);
    } else assert.equal(result.status, 0, diagnostic);
    return result.stdout;
  }
  let replay;
  t.after(async () => {
    try {
      await Promise.all([...children].map((child) => child.stop()));
      if (replay) await new Promise((resolve) => replay.close(resolve));
    } finally {
      rmSync(cwd, { force: true, recursive: true });
    }
  });

  // Use an unused port for bootstrap, which is intentionally independent of the relay.
  const reservation = createServer().listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const port = String(reservation.address().port);
  const origin = 'http://127.0.0.1:' + port;
  await new Promise((resolve) => reservation.close(resolve));
  const admin = ['--state-dir', 'admin'];
  const author = ['--state-dir', 'author'];
  const reviewer = ['--state-dir', 'reviewer'];
  const initArgs = [...admin, 'init', '--remote', '--relay', origin, '--out', 'grants'];
  const init = launch(initArgs);
  const [, pin] = await init.match('stderr', /Organization master key SHA-256 ([a-f0-9]{64})/);
  assert.equal((await init.done).status, 0);
  const authorInviteFile = join(cwd, 'grants/author.json');
  const reviewerInviteFile = join(cwd, 'grants/reviewer.json');
  const original = readFileSync(authorInviteFile);
  const authorInvite = JSON.parse(original);
  const reviewerInvite = JSON.parse(readFileSync(reviewerInviteFile));
  const masterSecret = JSON.parse(readFileSync(join(cwd, 'admin/master.json'))).masterSeed;
  unlinkSync(join(cwd, 'admin/master.json'));
  await cli(initArgs);
  assert.deepEqual(readFileSync(authorInviteFile), original);
  function startRelay() {
    return track(childProcess(process.execPath, [relayScript, '--port', port, '--data-dir', 'relay', '--master-sha256', pin], { cwd }));
  }
  let relay = startRelay();
  await relay.match('stdout', new RegExp(port + '$', 'm'));

  const fingerprint = /Enrollment key SHA-256 ([a-f0-9]{64})/;
  const authEnroll = [...author, 'enroll', '--from', authorInviteFile, '--as', 'review'];
  const revEnroll = [...reviewer, 'enroll', '--from', reviewerInviteFile, '--as', 'review'];
  const authorFirst = launch(authEnroll);
  const [, authorFingerprint] = await authorFirst.match('stderr', fingerprint);
  async function waitProofs(count) {
    for (let i = 0; i < 25; i++) {
      const entries = JSON.parse(await cli([...admin, 'pending']));
      if (entries.filter((entry) => entry.fingerprint).length === count) return entries;
      await sleep(100);
    }
    assert.fail('Enrollment proofs did not arrive');
  }
  assert.equal((await waitProofs(1))[0].fingerprint, authorFingerprint);
  await authorFirst.stop('SIGKILL');
  const authorResumed = launch(authEnroll);
  assert.equal((await authorResumed.match('stderr', fingerprint))[1], authorFingerprint);
  await cli(['--state-dir', 'different-key', 'enroll', '--from', authorInviteFile], { failure: /grant_claimed/ });
  chmodSync(reviewerInviteFile, 0o644);
  await cli(revEnroll, { failure: /0600/ });
  chmodSync(reviewerInviteFile, 0o600);
  const reviewerProcess = launch(revEnroll);
  const [, reviewerFingerprint] = await reviewerProcess.match('stderr', fingerprint);
  const entries = await waitProofs(2);
  assert.deepEqual(entries.map(({ fingerprint }) => fingerprint), [authorFingerprint, reviewerFingerprint]);
  const approval = [...admin, 'approve', '--author', authorFingerprint, '--reviewer', reviewerFingerprint];
  await cli([...approval.slice(0, -1), '0'.repeat(64)], { failure: /fingerprint does not match/ });
  await cli(approval);
  for (const enrollment of [authorResumed, reviewerProcess]) {
    const finished = await enrollment.done;
    assert.equal(finished.status, 0, finished.stderr);
  }
  await cli(approval);
  unlinkSync(authorInviteFile);
  unlinkSync(reviewerInviteFile);
  function query(state, sql, ...params) {
    const db = new DatabaseSync(join(cwd, state, 'state.sqlite'), { readOnly: true });
    try { return db.prepare(sql).get(...params); }
    finally { db.close(); }
  }
  function meta(state, key) {
    return JSON.parse(query(state, 'SELECT value FROM metadata WHERE name = ?', key).value);
  }
  const initial = meta('admin', 'hosted:admin-directory');
  assert.equal(directoryVersion(initial), 1);
  const authorState = meta('author', 'hosted:enrollment');
  const reviewerState = meta('reviewer', 'hosted:enrollment');
  for (const state of [authorState, reviewerState]) assert.ok(!Object.hasOwn(state, 'invite'));
  const send = (state, id) => [...state, 'send', 'review', '--request-id', id, '--json'];
  const inbox = (state) => [...state, 'inbox', '--json'];
  const firstBody = 'Queued before both certificates changed';
  const firstReceipt = JSON.parse(await cli(send(author, 'before-renewal'), { input: firstBody }));
  assert.equal(firstReceipt.seq, 1);
  assert.equal(firstReceipt.recipients[0].instance_id, reviewerInvite.grant.instanceId);

  await relay.stop();
  const renewAuthor = [...admin, 'renew', 'author', '--out', 'author-renewal.json'];
  await cli(renewAuthor, { failure: /fetch failed/ });
  assert.equal(directoryVersion(meta('admin', 'hosted:admin-directory')), 2);
  relay = startRelay();
  await relay.match('stdout', new RegExp(port + '$', 'm'));
  await cli([...admin, 'publish']);
  await cli(renewAuthor);
  const firstPackagePath = join(cwd, 'author-renewal.json');
  const firstPackage = readFileSync(firstPackagePath);
  await cli(renewAuthor);
  assert.deepEqual(readFileSync(firstPackagePath), firstPackage);
  const install = (state, path) => [...state, 'cert', 'install', '--from', path];
  await cli(install(reviewer, firstPackagePath), { failure: /another instance/ });
  await cli(inbox(author), { failure: /cert install/ });
  await cli(install(author, firstPackagePath));
  await cli([...admin, 'renew', 'reviewer', '--out', 'reviewer-renewal.json']);
  await cli(install(reviewer, 'reviewer-renewal.json'));
  const first = JSON.parse(await cli(inbox(reviewer)));
  assert.equal(first.body, firstBody);
  assert.equal(first.msg_id, firstReceipt.msg_id);
  assert.equal(first.sender_instance, authorInvite.grant.instanceId);
  assert.equal(first.co_hosted, false);
  assert.equal(await cli(inbox(reviewer)), '');
  const reply = 'Reply after installing the renewed chains';
  await cli(send(reviewer, 'reply'), { input: reply });
  assert.equal(JSON.parse(await cli(inbox(author))).body, reply);

  const afterReply = meta('admin', 'hosted:admin-directory');
  await cli([...admin, 'renew', 'author', '--out', 'author-next.json']);
  await cli(install(author, 'author-next.json'));
  await cli(install(author, firstPackagePath), { failure: /roll back/ });
  const pendingBody = 'The interrupted output must be removed once its sender is revoked';
  const pendingReceipt = JSON.parse(await cli(send(reviewer, 'pending-output'), { input: pendingBody }));
  const unwritable = openSync('/dev/null', 'r');
  try {
    await cli(inbox(author), { stdout: unwritable, failure: /EBADF/i });
  } finally {
    closeSync(unwritable);
  }
  assert.equal(query('author', 'SELECT seq FROM pending_output').seq, pendingReceipt.seq);
  const beforeRevocation = meta('admin', 'hosted:admin-directory');
  await relay.stop();
  await cli([...admin, 'renew', 'reviewer', '--out', 'reviewer-next.json'], { failure: /fetch failed/ });
  await cli([...admin, 'revoke', 'reviewer'], { failure: /fetch failed/ });
  await cli([...admin, 'renew', 'reviewer', '--out', 'reviewer-denied.json'], { failure: /denied instance/ });
  const stagedRevocation = meta('admin', 'hosted:admin-directory');
  assert.equal(directoryVersion(stagedRevocation), directoryVersion(beforeRevocation) + 2);
  const checked = await verifyDirectory(stagedRevocation, pin, seconds(), beforeRevocation);
  assert.equal(checked.trust.revocations.revokedSerials.length, 3);
  relay = startRelay();
  await relay.match('stdout', new RegExp(port + '$', 'm'));
  await cli([...admin, 'publish']);
  await cli(inbox(reviewer), { failure: /revoked/i });
  await cli(send(author, 'recipient-revoked'), { input: 'Cannot reach the revoked reviewer', failure: /revoked/i });
  assert.equal(await cli(inbox(author)), '');
  assert.equal(query('author', 'SELECT seq FROM pending_output'), undefined);
  assert.equal(query('author', 'SELECT cursor FROM rooms').cursor, pendingReceipt.seq);
  assert.ok(!readFileSync(join(cwd, 'author/state.sqlite')).includes(pendingBody));
  assert.equal(directoryVersion(meta('reviewer', 'hosted:accepted-directory')), directoryVersion(stagedRevocation));
  await cli([...admin, 'revoke', 'author']);
  await cli([...admin, 'renew', 'author', '--out', 'author-denied.json'], { failure: /denied instance/ });

  await relay.stop();
  const adminState = meta('admin', 'hosted:admin');
  const seeds = [masterSecret, adminState.adminSeed, adminState.revokerSeed, authorState.seed, reviewerState.seed];
  const secrets = [firstBody, reply, pendingBody, ...seeds, ...seeds.map((seed) => Buffer.from(seed, 'base64url'))];
  for (const entry of readdirSync(join(cwd, 'relay'), { recursive: true, withFileTypes: true })) {
    if (!entry.isFile()) continue;
    const contents = readFileSync(join(entry.parentPath, entry.name));
    for (const secret of secrets) assert.ok(!contents.includes(secret), 'Relay retained a private seed or plaintext');
  }

  replay = createServer((request, response) => {
    assert.equal(request.url, '/v1/hosted/directory');
    response.end(JSON.stringify({ directory: afterReply }));
  }).listen(Number(port), '127.0.0.1');
  await once(replay, 'listening');
  await cli(inbox(reviewer), { failure: /directory revision rollback/i });
});
