import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

const cliPath = fileURLToPath(new URL('../cli/darkband.ts', import.meta.url));
const relayPath = fileURLToPath(new URL('../relay/serve.mjs', import.meta.url));
const alias = 'mcp-probe';
const message = 'Synthetic Darkband MCP delivery probe.';
const timeoutMs = 15_000;

export async function startFixture(signal, onDelivery) {
  signal.throwIfAborted();
  const root = await mkdtemp(join(tmpdir(), 'darkband-mcp-'));
  const lifetime = new AbortController();
  const active = new Set();
  const onAbort = () => { stop(new Error('MCP fixture stopped')); };
  let cleanup;

  function stop(error) {
    if (cleanup) return cleanup;
    lifetime.abort(error);
    signal.removeEventListener('abort', onAbort);
    cleanup = (async () => {
      try {
        await Promise.all([...active].map(async ({ child, closed, group }) => {
          function terminate(terminationSignal) {
            try {
              if (group && child.pid) process.kill(-child.pid, terminationSignal);
              else child.kill(terminationSignal);
            } catch (error) {
              if (error.code !== 'ESRCH') throw error;
            }
          }
          terminate('SIGTERM');
          const timer = setTimeout(() => terminate('SIGKILL'), 3_000);
          try { await closed; }
          finally { clearTimeout(timer); }
        }));
      } finally {
        await rm(root, { recursive: true, force: true });
      }
    })();
    // A shutdown initiated by an event handler has no awaiting caller.
    void cleanup.catch(() => {});
    return cleanup;
  }

  function launch(stage, args, stdio, { persistent = false, group = false } = {}) {
    lifetime.signal.throwIfAborted();
    const child = spawn(process.execPath, args, {
      cwd: root,
      env: { PATH: process.env.PATH, TMPDIR: root },
      stdio,
      detached: group,
    });
    const closed = new Promise((resolve) => child.once('close', resolve));
    const processState = { child, closed, group };
    active.add(processState);
    void closed.then(() => active.delete(processState));
    child.once('error', () => { stop(new Error(`MCP fixture could not start ${stage}`)); });
    if (persistent) child.once('exit', () => { stop(new Error(`MCP fixture ${stage} exited`)); });
    return { child, closed };
  }

  async function cli(role, args, input) {
    const stage = `${role} ${args[0]}`;
    const { child, closed } = launch(stage, [cliPath, ...args, '--state-dir', join(root, role)],
      [input === undefined ? 'ignore' : 'pipe', input === undefined ? 'ignore' : 'pipe', 'pipe']);
    let stderr = '';
    child.stderr.setEncoding('utf8').on('data', chunk => { stderr = (stderr + chunk).slice(-4096); });
    const failure = reason => new Error(`MCP fixture ${stage} ${reason}: ${stderr.trim() || 'no stderr'}`);
    const timer = setTimeout(() => stop(failure('timed out')), timeoutMs);
    let output = '';
    if (child.stdin) {
      child.stdin.on('error', () => {});
      child.stdin.end(input);
      child.stdout.setEncoding('utf8').on('data', (chunk) => { output += chunk; });
    }
    try {
      const code = await closed;
      lifetime.signal.throwIfAborted();
      if (code !== 0) throw failure(`failed (exit ${code})`);
      return output;
    } finally {
      clearTimeout(timer);
    }
  }

  function startupSignal() {
    return AbortSignal.any([lifetime.signal, AbortSignal.timeout(timeoutMs)]);
  }

  try {
    signal.addEventListener('abort', onAbort, { once: true });
    if (signal.aborted) onAbort();

    const { child: relay } = launch('relay', [relayPath, '--port', '0', '--data-dir', join(root, 'relay')],
      ['ignore', 'pipe', 'ignore'], { persistent: true, group: true });
    const relayLines = createInterface({ input: relay.stdout });
    let origin;
    try {
      const [line] = await once(relayLines, 'line', { signal: startupSignal() });
      origin = /^Darkband relay listening on (http:\/\/127\.0\.0\.1:[1-9]\d{0,4})$/.exec(line)?.[1];
      if (!origin) throw new Error('MCP fixture relay did not advertise a loopback port');
    } finally {
      relayLines.close();
      relay.stdout.resume();
    }

    await cli('admin', ['init', '--relay', origin, '--out', 'grants']);
    for (const role of ['author', 'reviewer']) {
      await cli(role, ['enroll', '--from', `grants/${role}.json`, '--out', `${role}-proof.json`]);
    }
    await cli('admin', ['approve', '--author', 'author-proof.json', '--reviewer', 'reviewer-proof.json', '--out', 'room.json']);
    for (const role of ['author', 'reviewer']) {
      await cli(role, ['room', 'accept', '--from', 'room.json', '--as', alias]);
    }

    const { child: inbox } = launch('inbox follower', [cliPath, 'inbox', '--follow', '--json', '--state-dir', join(root, 'reviewer')],
      ['ignore', 'pipe', 'ignore'], { persistent: true });
    const inboxLines = createInterface({ input: inbox.stdout });
    let acceptedId;
    let receivedId;
    let delivered = false;
    function notify() {
      if (lifetime.signal.aborted || delivered || !acceptedId || acceptedId !== receivedId) return;
      delivered = true;
      try { onDelivery(); }
      catch { stop(new Error('MCP fixture delivery callback failed')); }
    }
    inboxLines.on('line', (line) => {
      let record;
      try { record = JSON.parse(line); }
      catch { return; }
      if (record?.record_type !== 'message' || record.type !== 'text/plain' || record.body !== message) return;
      receivedId = record.msg_id;
      notify();
    });
    await once(inbox, 'spawn', { signal: startupSignal() });

    let sending;
    async function send() {
      try {
        const output = await cli('author', ['send', alias, '--request-id', alias, '--json'], message);
        let receipt;
        try { receipt = JSON.parse(output); }
        catch { throw new Error('MCP fixture send returned an invalid receipt'); }
        if (receipt?.status !== 'accepted' || typeof receipt.msg_id !== 'string' || !receipt.msg_id) {
          throw new Error('MCP fixture send returned an invalid receipt');
        }
        acceptedId = receipt.msg_id;
        notify();
      } catch (error) {
        await stop(error);
        throw error;
      }
    }
    return () => (sending ??= send());
  } catch (error) {
    const failure = lifetime.signal.reason ?? error;
    await stop(failure);
    throw failure;
  }
}
