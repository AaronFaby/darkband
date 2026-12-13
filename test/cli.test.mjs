import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { chmodSync, closeSync, copyFileSync, mkdtempSync, openSync, readFileSync, rmSync, statSync, unlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const source = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));
const relayScript = fileURLToPath(new URL('../relay/serve.mjs', import.meta.url));

function launch(command, args, options) {
  const child = spawn(command, args, { ...options, stdio: ['ignore', 'pipe', 'pipe'] });
  const closed = once(child, 'close');
  const lines = createInterface({ input: child.stdout });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
  const line = Promise.race([
    once(lines, 'line', { signal: AbortSignal.timeout(10000) }).then(([line]) => line),
    closed.then(([code, signal]) => { throw new Error(`${command} exited (${code ?? signal})\n${stderr}`); }),
  ]).finally(() => lines.close());
  return {
    line,
    async stop() {
      child.kill('SIGTERM');
      const deadline = setTimeout(() => child.kill('SIGKILL'), 3000).unref();
      try { await closed; }
      finally { clearTimeout(deadline); }
    },
  };
}

test('separate CLI agents hand off and reply through a persistent relay', { timeout: 60000 }, async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'darkband-cli-'));
  let relay;
  let follower;
  t.after(async () => {
    try { await Promise.all([follower?.stop(), relay?.stop()]); }
    finally { rmSync(cwd, { recursive: true, force: true }); }
  });

  const binary = process.env.DARKBAND_BIN;
  const command = binary ? join(cwd, 'darkband') : process.execPath;
  const prefix = binary ? [] : [source];
  const options = { cwd };
  if (binary) {
    copyFileSync(binary, command);
    options.env = { ...process.env, PATH: cwd, NODE_PATH: '', NODE_OPTIONS: '' };
  }

  function cli(args, { input, failure, stdoutFd = 'pipe' } = {}) {
    const result = spawnSync(command, [...prefix, ...args], {
      ...options, input, encoding: 'utf8', timeout: 8000, killSignal: 'SIGKILL',
      stdio: ['pipe', stdoutFd, 'pipe'],
    });
    const { status, stdout, stderr } = result;
    assert.ifError(result.error);
    if (failure) {
      assert.ok(status > 0, `${args.join(' ')} should fail\n${stdout}${stderr}`);
      assert.equal(stdout, stdoutFd === 'pipe' ? '' : null);
      assert.match(stderr, failure);
    } else {
      assert.equal(status, 0, `${args.join(' ')} failed\n${stdout}${stderr}`);
    }
    return stdout;
  }

  function startRelay(port) {
    relay = launch(process.execPath, [relayScript, '--port', port, '--data-dir', 'relay'], { cwd });
    return relay.line;
  }

  assert.match(cli(['--help']), /darkband/i);
  assert.match(cli(['inbox', '--help']), /untrusted/i);
  const listening = await startRelay('0');
  const address = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:(\d+))$/.exec(listening);
  assert.ok(address, listening);
  const [, origin, port] = address;

  cli(['init', '--state-dir', 'admin', '--relay', origin, '--out', 'grants']);
  const authorGrant = 'grants/author.json';
  const reviewerGrant = 'grants/reviewer.json';
  const authorProof = 'author-proof.json';
  const reviewerProof = 'reviewer-proof.json';
  const manifest = 'room.json';
  const author = ['--state-dir', 'author'];
  const reviewer = ['--state-dir', 'reviewer'];
  const enrollAuthor = ['enroll', ...author, '--from', authorGrant, '--out', authorProof];
  cli(enrollAuthor);
  chmodSync(join(cwd, reviewerGrant), 0o644);
  const enrollReviewer = ['enroll', ...reviewer, '--from', reviewerGrant, '--out', reviewerProof];
  cli(enrollReviewer, { failure: /0600/ });
  chmodSync(join(cwd, reviewerGrant), 0o600);
  cli(enrollReviewer);
  const approve = ['approve', '--state-dir', 'admin', '--author', authorProof, '--reviewer', reviewerProof, '--out', manifest];
  cli(approve);
  const documents = [authorGrant, reviewerGrant, authorProof, reviewerProof, manifest].map((path) => join(cwd, path));
  const originals = documents.map((path) => readFileSync(path));
  cli(enrollAuthor);
  cli(enrollReviewer);
  cli(approve);
  assert.deepEqual(documents.map((path) => readFileSync(path)), originals);
  const [authorId, reviewerId] = originals.slice(0, 2).map((data) => JSON.parse(data.toString('utf8')));
  for (const state of [author, reviewer]) {
    cli(['room', 'accept', ...state, '--from', manifest, '--as', 'code-review']);
  }
  for (const path of ['admin', 'author', 'reviewer', 'grants']) {
    assert.equal(statSync(join(cwd, path)).mode & 0o777, 0o700, path);
  }
  for (const path of [...documents, ...['admin', 'author', 'reviewer'].map((state) => join(cwd, state, 'state.sqlite'))]) {
    assert.equal(statSync(path).mode & 0o777, 0o600, path);
  }
  for (const path of documents) unlinkSync(path);
  chmodSync(join(cwd, 'author'), 0o755);
  cli(['inbox', ...author, '--json'], { failure: /0700/ });
  chmodSync(join(cwd, 'author'), 0o700);

  const message = 'Review PR 42 at commit abc123.\n';
  const send = ['send', 'code-review', ...author, '--request-id', 'pr42-request', '--json'];
  const retry = ['send', 'code-review', ...author, '--retry', 'pr42-request', '--json'];
  const receipt = JSON.parse(cli(send, { input: message }));
  assert.equal(receipt.request_id, 'pr42-request');
  assert.equal(receipt.seq, 1);
  assert.equal(receipt.status, 'accepted');
  assert.deepEqual(receipt.recipients, [{ instance_id: reviewerId.instanceId, status: 'queued' }]);
  cli(send, { input: message, failure: /request/i });
  cli(retry, { input: 'Different review\n', failure: /content changed/i });

  await relay.stop();
  assert.equal(await startRelay(port), listening);
  assert.deepEqual(JSON.parse(cli(retry, { input: message })), receipt);

  const reviewerInbox = ['inbox', ...reviewer, '--json'];
  const readOnlyStdout = openSync('/dev/null', 'r');
  try {
    cli(reviewerInbox, { stdoutFd: readOnlyStdout, failure: /EBADF/i });
  } finally {
    closeSync(readOnlyStdout);
  }
  const reviewerDb = new DatabaseSync(join(cwd, 'reviewer/state.sqlite'), { readOnly: true });
  let recovered;
  try {
    const pendingOutput = reviewerDb.prepare('SELECT seq, line FROM pending_output');
    const room = reviewerDb.prepare('SELECT cursor FROM rooms');
    const pending = pendingOutput.all();
    assert.equal(pending.length, 1);
    assert.equal(pending[0].seq, receipt.seq);
    assert.equal(room.get().cursor, 0);
    recovered = cli(reviewerInbox);
    assert.equal(recovered, pending[0].line + '\n');
    assert.equal(room.get().cursor, receipt.seq);
    assert.equal(pendingOutput.get(), undefined);
  } finally {
    reviewerDb.close();
  }
  const request = JSON.parse(recovered);
  assert.equal(request.record_type, 'message');
  assert.equal(request.type, 'text/plain');
  assert.equal(request.body, message);
  assert.equal(request.seq, receipt.seq);
  assert.equal(request.msg_id, receipt.msg_id);
  assert.equal(request.sender_agent, authorId.agentId);
  assert.equal(request.sender_instance, authorId.instanceId);
  assert.equal(cli(reviewerInbox), '');

  const reply = 'Reviewed abc123. The new test passes.\n';
  const replySend = ['send', 'code-review', ...reviewer, '--request-id', 'pr42-reply', '--json'];
  const replyRetry = ['send', 'code-review', ...reviewer, '--retry', 'pr42-reply', '--json'];
  await relay.stop();
  cli(replySend, { input: reply, failure: /fetch failed/i });
  assert.equal(await startRelay(port), listening);
  const replyReceipt = JSON.parse(cli(replyRetry, { input: reply }));
  assert.equal(replyReceipt.seq, 2);
  assert.deepEqual(replyReceipt.recipients, [{ instance_id: authorId.instanceId, status: 'queued' }]);
  const authorInbox = ['inbox', ...author, '--json'];
  follower = launch(command, [...prefix, ...authorInbox, '--follow'], options);
  const response = JSON.parse(await follower.line);
  assert.equal(response.body, reply);
  assert.equal(response.seq, replyReceipt.seq);
  assert.equal(response.msg_id, replyReceipt.msg_id);
  assert.equal(response.sender_agent, reviewerId.agentId);
  assert.equal(response.sender_instance, reviewerId.instanceId);
  cli(authorInbox, { failure: /inbox.*already running/i });
  await follower.stop();
  assert.equal(cli(authorInbox), '');
  assert.ok(!readFileSync(join(cwd, 'author/state.sqlite')).includes(reply.trim()));
});
